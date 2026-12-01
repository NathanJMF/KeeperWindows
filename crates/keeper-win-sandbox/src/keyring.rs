//! Keyring storage abstraction backed by Windows DPAPI + Credential Manager on Windows
//! and an in-memory zeroizing backend for cross-platform tests.

use std::collections::HashMap;

use parking_lot::Mutex;
use zeroize::Zeroizing;

use crate::{Result, SandboxError};

/// Windows Credential Manager target prefix (`Keeper/Vault/<item_id>`).
pub const CRED_TARGET_PREFIX: &str = "Keeper/Vault/";

/// Windows Credential Manager wildcard filter (`Keeper/Vault/*`).
pub const CRED_ENUM_FILTER: &str = "Keeper/Vault/*";

/// DPAPI per-item optional entropy prefix (`keeper-vault-v1:<item_id>`).
pub const DPAPI_ENTROPY_PREFIX: &str = "keeper-vault-v1:";

/// Maximum length accepted for keyring `item_id` values.
const MAX_ITEM_ID_LEN: usize = 256;

/// Validates a keyring `item_id`, rejecting wildcards, slashes, whitespace, and NUL bytes.
pub fn validate_item_id(item_id: &str) -> Result<&str> {
    if item_id.is_empty() || item_id.len() > MAX_ITEM_ID_LEN {
        return Err(SandboxError::Keyring(
            "keyring item_id length is out of bounds".into(),
        ));
    }
    if !item_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(SandboxError::Keyring(
            "keyring item_id contains disallowed characters".into(),
        ));
    }
    Ok(item_id)
}

/// Formats the Credential Manager target name (`Keeper/Vault/<item_id>`).
pub fn credential_target_name(item_id: &str) -> Result<String> {
    let id = validate_item_id(item_id)?;
    Ok(format!("{CRED_TARGET_PREFIX}{id}"))
}

/// Formats the DPAPI optional entropy string (`keeper-vault-v1:<item_id>`).
pub fn dpapi_entropy_bytes(item_id: &str) -> Result<Zeroizing<Vec<u8>>> {
    let id = validate_item_id(item_id)?;
    Ok(Zeroizing::new(
        format!("{DPAPI_ENTROPY_PREFIX}{id}").into_bytes(),
    ))
}

/// Cross-platform keyring trait matching Linux `SystemKeyring` (`keyring.py`).
pub trait KeyringBackend: Send + Sync {
    /// Stores `password` for `item_id`.
    fn remember(&self, item_id: &str, password: &str) -> Result<()>;

    /// Retrieves the stored password for `item_id` inside a zeroizing buffer.
    fn retrieve(&self, item_id: &str) -> Result<Zeroizing<String>>;

    /// Deletes any stored entry for `item_id` (idempotent when already absent).
    fn remove(&self, item_id: &str) -> Result<()>;

    /// Removes all Keeper vault credentials and returns the number of entries deleted.
    fn remove_all(&self) -> Result<usize>;
}

/// Thread-safe in-memory keyring that scrubs secrets via `Zeroizing<String>` on drop/removal.
#[derive(Debug, Default)]
pub struct InMemoryKeyring {
    entries: Mutex<HashMap<String, Zeroizing<String>>>,
}

impl InMemoryKeyring {
    /// Creates an empty in-memory keyring.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of entries currently stored (for tests).
    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    /// Returns `true` when no credentials are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }
}

impl KeyringBackend for InMemoryKeyring {
    fn remember(&self, item_id: &str, password: &str) -> Result<()> {
        let id = validate_item_id(item_id)?.to_owned();
        let mut guard = self.entries.lock();
        guard.insert(id, Zeroizing::new(password.to_owned()));
        Ok(())
    }

    fn retrieve(&self, item_id: &str) -> Result<Zeroizing<String>> {
        let id = validate_item_id(item_id)?;
        let guard = self.entries.lock();
        guard
            .get(id)
            .map(|pw| Zeroizing::new(pw.as_str().to_owned()))
            .ok_or_else(|| {
                SandboxError::Keyring(
                    "The saved password is unavailable. Retry or enter it manually.".into(),
                )
            })
    }

    fn remove(&self, item_id: &str) -> Result<()> {
        let id = validate_item_id(item_id)?;
        let mut guard = self.entries.lock();
        guard.remove(id);
        Ok(())
    }

    fn remove_all(&self) -> Result<usize> {
        let mut guard = self.entries.lock();
        let count = guard.len();
        guard.clear();
        Ok(count)
    }
}

#[cfg(windows)]
pub mod windows_keyring {
    //! Windows DPAPI (`CryptProtectData`/`CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`)
    //! wrapped in Windows Credential Manager (`CRED_TYPE_GENERIC`, `CRED_PERSIST_LOCAL_MACHINE`).

    use std::ffi::c_void;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, ERROR_NOT_FOUND, HLOCAL, WIN32_ERROR};
    use windows::Win32::Security::Credentials::{
        CredDeleteW, CredEnumerateW, CredFree, CredReadW, CredWriteW, CREDENTIALW,
        CRED_ENUMERATE_FLAGS, CRED_FLAGS, CRED_MAX_CREDENTIAL_BLOB_SIZE,
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::{
        credential_target_name, dpapi_entropy_bytes, KeyringBackend, CRED_ENUM_FILTER,
        CRED_TARGET_PREFIX,
    };
    use crate::{Result, SandboxError};

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct CryptBlobGuard {
        blob: CRYPT_INTEGER_BLOB,
        zeroize_on_drop: bool,
    }

    impl Drop for CryptBlobGuard {
        fn drop(&mut self) {
            if !self.blob.pbData.is_null() {
                if self.zeroize_on_drop && self.blob.cbData > 0 {
                    let slice = unsafe {
                        std::slice::from_raw_parts_mut(self.blob.pbData, self.blob.cbData as usize)
                    };
                    slice.zeroize();
                }
                unsafe {
                    let _ = LocalFree(HLOCAL(self.blob.pbData.cast::<c_void>()));
                }
            }
        }
    }

    struct CredFreeGuard(*const c_void);

    impl Drop for CredFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CredFree(self.0);
                }
            }
        }
    }

    /// Keyring backed by Windows DPAPI + Credential Manager (`CRED_PERSIST_LOCAL_MACHINE`).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinCredDpapiKeyring;

    impl WinCredDpapiKeyring {
        /// Creates a new Windows DPAPI + Credential Manager keyring handle.
        pub fn new() -> Self {
            Self
        }
    }

    impl KeyringBackend for WinCredDpapiKeyring {
        fn remember(&self, item_id: &str, password: &str) -> Result<()> {
            let target = credential_target_name(item_id)?;
            let entropy = dpapi_entropy_bytes(item_id)?;
            let mut plain_bytes = Zeroizing::new(password.as_bytes().to_vec());

            let data_in = CRYPT_INTEGER_BLOB {
                cbData: u32::try_from(plain_bytes.len()).map_err(|_| {
                    SandboxError::Keyring("password exceeds DPAPI size limit".into())
                })?,
                pbData: plain_bytes.as_mut_ptr(),
            };
            let entropy_blob = CRYPT_INTEGER_BLOB {
                cbData: entropy.len() as u32,
                pbData: entropy.as_ptr() as *mut u8,
            };
            let descr_w = to_wide_null("Keeper vault password");
            let mut cipher_blob = CRYPT_INTEGER_BLOB::default();

            if let Err(err) = unsafe {
                CryptProtectData(
                    &data_in,
                    PCWSTR(descr_w.as_ptr()),
                    Some(&entropy_blob),
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut cipher_blob,
                )
            } {
                tracing::warn!(error_code = err.code().0, "CryptProtectData failed");
                return Err(SandboxError::Keyring(
                    "The password was not saved. Retry or finish without remembering it.".into(),
                ));
            }
            let _cipher_guard = CryptBlobGuard {
                blob: cipher_blob,
                zeroize_on_drop: false,
            };

            if cipher_blob.cbData > CRED_MAX_CREDENTIAL_BLOB_SIZE {
                return Err(SandboxError::Keyring(
                    "The password was not saved. Encrypted payload exceeds Credential Manager limit."
                        .into(),
                ));
            }

            let mut target_w = to_wide_null(&target);
            let mut user_w = to_wide_null("Keeper");
            let cred = CREDENTIALW {
                Flags: CRED_FLAGS(0),
                Type: CRED_TYPE_GENERIC,
                TargetName: PWSTR(target_w.as_mut_ptr()),
                Comment: PWSTR::null(),
                LastWritten: Default::default(),
                CredentialBlobSize: cipher_blob.cbData,
                CredentialBlob: cipher_blob.pbData,
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                AttributeCount: 0,
                Attributes: std::ptr::null_mut(),
                TargetAlias: PWSTR::null(),
                UserName: PWSTR(user_w.as_mut_ptr()),
            };

            if let Err(err) = unsafe { CredWriteW(&cred, 0) } {
                tracing::warn!(error_code = err.code().0, "CredWriteW failed");
                return Err(SandboxError::Keyring(
                    "The password was not saved. Retry or finish without remembering it.".into(),
                ));
            }
            Ok(())
        }

        fn retrieve(&self, item_id: &str) -> Result<Zeroizing<String>> {
            let target = credential_target_name(item_id)?;
            let entropy = dpapi_entropy_bytes(item_id)?;
            let target_w = to_wide_null(&target);

            let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
            if let Err(err) = unsafe {
                CredReadW(
                    PCWSTR(target_w.as_ptr()),
                    CRED_TYPE_GENERIC,
                    0,
                    &mut cred_ptr,
                )
            } {
                tracing::warn!(error_code = err.code().0, "CredReadW failed");
                return Err(SandboxError::Keyring(
                    "The saved password is unavailable. Retry or enter it manually.".into(),
                ));
            }
            let _cred_guard = CredFreeGuard(cred_ptr.cast::<c_void>());
            let cred = unsafe { &*cred_ptr };
            if cred.CredentialBlob.is_null() {
                return Err(SandboxError::Keyring(
                    "The saved password is unavailable. Retry or enter it manually.".into(),
                ));
            }

            let cipher_blob = CRYPT_INTEGER_BLOB {
                cbData: cred.CredentialBlobSize,
                pbData: cred.CredentialBlob,
            };
            let entropy_blob = CRYPT_INTEGER_BLOB {
                cbData: entropy.len() as u32,
                pbData: entropy.as_ptr() as *mut u8,
            };
            let mut plain_blob = CRYPT_INTEGER_BLOB::default();

            if let Err(err) = unsafe {
                CryptUnprotectData(
                    &cipher_blob,
                    None,
                    Some(&entropy_blob),
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut plain_blob,
                )
            } {
                tracing::warn!(error_code = err.code().0, "CryptUnprotectData failed");
                return Err(SandboxError::Keyring(
                    "The saved password is unavailable. Retry or enter it manually.".into(),
                ));
            }
            let _plain_guard = CryptBlobGuard {
                blob: plain_blob,
                zeroize_on_drop: true,
            };

            let raw_slice = if plain_blob.cbData == 0 || plain_blob.pbData.is_null() {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(plain_blob.pbData, plain_blob.cbData as usize) }
            };
            let raw_copy = Zeroizing::new(raw_slice.to_vec());
            let decoded = std::str::from_utf8(&raw_copy).map_err(|_| {
                SandboxError::Keyring(
                    "The saved password is unavailable. Retry or enter it manually.".into(),
                )
            })?;
            Ok(Zeroizing::new(decoded.to_owned()))
        }

        fn remove(&self, item_id: &str) -> Result<()> {
            let target = credential_target_name(item_id)?;
            let target_w = to_wide_null(&target);
            match unsafe { CredDeleteW(PCWSTR(target_w.as_ptr()), CRED_TYPE_GENERIC, 0) } {
                Ok(()) => Ok(()),
                Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_NOT_FOUND) => Ok(()),
                Err(err) => {
                    tracing::warn!(error_code = err.code().0, "CredDeleteW failed");
                    Err(SandboxError::Keyring("Keyring cleanup is pending.".into()))
                }
            }
        }

        fn remove_all(&self) -> Result<usize> {
            let filter_w = to_wide_null(CRED_ENUM_FILTER);
            let mut count: u32 = 0;
            let mut creds_ptr: *mut *mut CREDENTIALW = std::ptr::null_mut();

            match unsafe {
                CredEnumerateW(
                    PCWSTR(filter_w.as_ptr()),
                    CRED_ENUMERATE_FLAGS(0),
                    &mut count,
                    &mut creds_ptr,
                )
            } {
                Ok(()) => {}
                Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_NOT_FOUND) => {
                    return Ok(0);
                }
                Err(err) => {
                    tracing::warn!(error_code = err.code().0, "CredEnumerateW failed");
                    return Err(SandboxError::Keyring("Keyring cleanup is pending.".into()));
                }
            }
            let _enum_guard = CredFreeGuard(creds_ptr.cast::<c_void>());

            let mut removed = 0usize;
            for idx in 0..count as usize {
                let item_ptr = unsafe { *creds_ptr.add(idx) };
                if item_ptr.is_null() {
                    continue;
                }
                let cred = unsafe { &*item_ptr };
                if cred.Type != CRED_TYPE_GENERIC || cred.TargetName.is_null() {
                    continue;
                }
                let Ok(name) = (unsafe { cred.TargetName.to_string() }) else {
                    continue;
                };
                if !name.starts_with(CRED_TARGET_PREFIX) {
                    continue;
                }
                match unsafe { CredDeleteW(PCWSTR(cred.TargetName.0), CRED_TYPE_GENERIC, 0) } {
                    Ok(()) => removed += 1,
                    Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_NOT_FOUND) => {}
                    Err(err) => {
                        tracing::warn!(
                            error_code = err.code().0,
                            "CredDeleteW failed during remove_all"
                        );
                        return Err(SandboxError::Keyring("Keyring cleanup is pending.".into()));
                    }
                }
            }
            Ok(removed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_item_ids_and_formats_targets() {
        assert_eq!(
            credential_target_name("vault-01_uuid:a.b").unwrap(),
            "Keeper/Vault/vault-01_uuid:a.b"
        );
        assert_eq!(
            &*dpapi_entropy_bytes("vault-01").unwrap(),
            b"keeper-vault-v1:vault-01"
        );

        for bad in ["", "*", "a*", "a/b", r"a\b", "id with space", "bad\0id"] {
            assert!(
                validate_item_id(bad).is_err(),
                "expected failure for {bad:?}"
            );
        }
    }

    #[test]
    fn in_memory_keyring_crud_and_zeroize_behavior() {
        let keyring = InMemoryKeyring::new();
        assert!(keyring.is_empty());

        keyring.remember("vault-a", "s3cr3t-pw-A").unwrap();
        keyring.remember("vault-b", "s3cr3t-pw-B").unwrap();
        assert_eq!(keyring.len(), 2);

        let retrieved = keyring.retrieve("vault-a").unwrap();
        assert_eq!(&*retrieved, "s3cr3t-pw-A");

        // Overwrite works cleanly.
        keyring.remember("vault-a", "rotated-pw-A").unwrap();
        assert_eq!(&*keyring.retrieve("vault-a").unwrap(), "rotated-pw-A");

        // Idempotent remove.
        keyring.remove("vault-a").unwrap();
        keyring.remove("vault-a").unwrap();
        assert!(keyring.retrieve("vault-a").is_err());
        assert_eq!(keyring.len(), 1);

        let removed = keyring.remove_all().unwrap();
        assert_eq!(removed, 1);
        assert!(keyring.is_empty());
        assert_eq!(keyring.remove_all().unwrap(), 0);
    }

    #[test]
    fn in_memory_keyring_error_never_leaks_secret_or_missing_id() {
        let keyring = InMemoryKeyring::new();
        keyring.remember("vault-a", "top-secret-value").unwrap();
        let err = keyring.retrieve("missing-vault").unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains("top-secret-value"));
        assert!(!msg.contains("missing-vault"));
    }
}
