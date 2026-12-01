//! KDBX 3.1/4 read/edit engine, credential revision hashing, and isolated
//! `keeper-vault-worker` subprocess coordination.

pub mod error;
pub mod kdbx;
mod kdbx_attachments;
pub mod revision;
pub mod secret;
pub mod worker;

pub use error::{VaultError, VaultResult};
pub use kdbx::{
    AttachmentMeta, CatalogEntry, CatalogGroup, CreateEntryInput, EditCommitOutcome, EntrySnapshot,
    FileStamp, GroupSnapshot, GroupTreeNode, KdbxVault, OwnerSnapshot, RecycleBinInfo,
    ScopedEntryListing, SshCredentials, StagedEdit, TotpSettings, UpdateEntryInput, VaultCatalog,
    VaultEditSpec, MAX_FIELD_CHARS, RESPONSE_LIMIT,
};
pub use revision::{
    bytes_fingerprint, credential_revision, credential_revision_uuids, file_fingerprint,
    CREDENTIAL_REVISION_PREFIX,
};
pub use secret::{SecretBytes, SecretText};
pub use worker::{
    resolve_worker_executable, run_worker_stdio, serve_worker_io, validate_strict_json,
    SecretPayload, SecretPurpose, UnlockInfo, VaultWorkerClient, VaultWorkerConfig, WorkerRequest,
    WorkerResponse, EDIT_LIMIT, EDIT_TIMEOUT, UNLOCK_TIMEOUT, WORKER_TIMEOUT,
};

/// Crate identifier for vault worker diagnostics.
pub const VAULT_CRATE_NAME: &str = "keeper-vault";

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use keepass::config::DatabaseVersion;
    use tempfile::tempdir;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::*;

    fn create_sample_vault_file(
        dir: &std::path::Path,
        filename: &str,
        password: &str,
        recycle_enabled: bool,
    ) -> (std::path::PathBuf, Uuid, Uuid) {
        let path = dir.join(filename);
        let mut vault = KdbxVault::create_new(
            "Test Vault",
            KdbxVault::fast_test_config(),
            Zeroizing::new(password.to_string()),
            None,
            recycle_enabled,
        )
        .expect("create_new");

        let work_group = vault.create_group(None, "Work").expect("create Work group");
        let entry_id = vault
            .create_entry(
                work_group,
                CreateEntryInput {
                    title: "GitHub".to_string(),
                    username: "alice".to_string(),
                    url: "https://github.com".to_string(),
                    notes: Some("primary account".to_string()),
                    password: Some(Zeroizing::new("S3cr3t!Pass#1".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .expect("create entry");
        vault.save_to_new_file(&path).expect("save_to_new_file");
        (path, work_group, entry_id)
    }

    #[test]
    fn vault_crate_smoke() {
        assert_eq!(VAULT_CRATE_NAME, "keeper-vault");
    }

    #[test]
    fn credential_revision_matches_linux_sha256_vector() {
        // Exact formula: sha256("Keeper credential-use revision v1\0" + epoch + "\0" + entry_uuid + "\0" + nonce)
        let epoch = "11111111-1111-4111-8111-111111111111";
        let entry = "22222222-2222-4222-8222-222222222222";
        let nonce = "33333333-3333-4333-8333-333333333333";

        let rev1 = credential_revision(epoch, entry, nonce);
        assert_eq!(rev1.len(), 64);
        assert!(rev1.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));

        // Known SHA-256 vector computed directly via sha2::Sha256
        use sha2::{Digest, Sha256};
        let expected = hex::encode(Sha256::digest(
            format!("Keeper credential-use revision v1\0{epoch}\0{entry}\0{nonce}").as_bytes(),
        ));
        assert_eq!(rev1, expected);

        // Typed Uuid helper normalizes uppercase to lowercase hyphenated matching Python uuid_text
        let rev_uuid = credential_revision_uuids(
            Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
            Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
            Some(Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap()),
        );
        assert_eq!(rev_uuid, expected);

        // Empty nonce variant
        let rev_empty_nonce = credential_revision(epoch, entry, "");
        let rev_none_nonce = credential_revision_uuids(
            Uuid::parse_str(epoch).unwrap(),
            Uuid::parse_str(entry).unwrap(),
            None,
        );
        assert_eq!(rev_empty_nonce, rev_none_nonce);
        assert_ne!(rev_empty_nonce, rev1);
    }

    #[test]
    fn open_unlock_wrong_password_and_keyfile() {
        let dir = tempdir().unwrap();
        let kf_path = dir.path().join("test.keyx");
        std::fs::write(&kf_path, b"super-secret-keyfile-material-32").unwrap();

        let kdbx_path = dir.path().join("vault.kdbx");
        let mut vault = KdbxVault::create_new(
            "Keyfile Vault",
            KdbxVault::fast_test_config(),
            Zeroizing::new("master-pw".to_string()),
            Some(&kf_path),
            true,
        )
        .unwrap();
        let gid = vault.create_group(None, "General").unwrap();
        let eid = vault
            .create_entry(
                gid,
                CreateEntryInput {
                    title: "Bank".to_string(),
                    username: "bob".to_string(),
                    url: "https://bank.example".to_string(),
                    notes: None,
                    password: Some(Zeroizing::new("hunter2-secret".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        let fp = vault.save_to_new_file(&kdbx_path).unwrap();
        assert_eq!(fp, file_fingerprint(&kdbx_path).unwrap());

        // Wrong password rejected
        let wrong_pw = KdbxVault::open(
            &kdbx_path,
            Zeroizing::new("wrong-pw".to_string()),
            Some(&kf_path),
            false,
        );
        assert!(matches!(wrong_pw, Err(VaultError::InvalidCredentials)));

        // Missing keyfile rejected with InvalidCredentials
        let no_kf = KdbxVault::open(
            &kdbx_path,
            Zeroizing::new("master-pw".to_string()),
            None,
            false,
        );
        assert!(matches!(no_kf, Err(VaultError::InvalidCredentials)));

        // Correct password + keyfile unlocks
        let opened = KdbxVault::open(
            &kdbx_path,
            Zeroizing::new("master-pw".to_string()),
            Some(&kf_path),
            false,
        )
        .unwrap();
        assert_eq!(opened.fingerprint(), fp);
        assert_eq!(
            opened.entry_password(eid).unwrap().as_str(),
            "hunter2-secret"
        );
    }

    #[test]
    fn owner_snapshot_never_exposes_passwords_or_secrets_in_json_or_debug() {
        let dir = tempdir().unwrap();
        let (path, _gid, eid) = create_sample_vault_file(dir.path(), "secret.kdbx", "pw123", true);

        let vault =
            KdbxVault::open(&path, Zeroizing::new("pw123".to_string()), None, false).unwrap();
        let snap = vault.owner_snapshot();

        let snap_json = serde_json::to_string(&snap).unwrap();
        let snap_debug = format!("{snap:?}");
        let vault_debug = format!("{vault:?}");

        assert!(!snap_json.contains("S3cr3t!Pass#1"));
        assert!(!snap_debug.contains("S3cr3t!Pass#1"));
        assert!(!vault_debug.contains("S3cr3t!Pass#1"));
        assert!(!vault_debug.contains("pw123"));
        assert!(!snap_debug.contains("primary account")); // notes length only in Debug

        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].id, eid);
        assert_eq!(snap.entries[0].title, "GitHub");
        assert_eq!(snap.entries[0].username, "alice");
        assert_eq!(snap.entries[0].url, "https://github.com");
        assert_eq!(snap.entries[0].notes, "primary account");
        assert_eq!(snap.entries[0].group_path, vec!["Work"]);
        assert!(snap.entries[0].created.is_some());
        assert!(snap.entries[0].modified.is_some());

        // Hierarchical tree helper check
        let tree = snap.group_tree().expect("root group tree");
        assert_eq!(tree.groups.len(), 1);
        assert_eq!(tree.groups[0].name, "Work");
        assert_eq!(tree.groups[0].entry_ids, vec![eid]);

        // Password only via explicit secret-scoped API
        let pw = vault.entry_password(eid).unwrap();
        assert_eq!(pw.as_str(), "S3cr3t!Pass#1");
    }

    #[test]
    fn duplicate_uuid_detection_rejects_duplicate_entries_and_groups() {
        use keepass::db::{Entry, Group};
        use keepass::{Database, DatabaseKey};

        let dup_entry_uuid = Uuid::new_v4();
        let mut db_dup_entry = Database::new(KdbxVault::fast_test_config());
        let mut g1 = Group::new("G1");
        let mut e1 = Entry::new();
        e1.uuid = dup_entry_uuid;
        let mut e2 = Entry::new();
        e2.uuid = dup_entry_uuid;
        g1.entries.push(e1);
        g1.entries.push(e2);
        db_dup_entry.root.groups.push(g1);

        let mut raw_bytes = Vec::new();
        db_dup_entry
            .save(&mut raw_bytes, DatabaseKey::new().with_password("pw"))
            .unwrap();
        let err = KdbxVault::open_bytes(
            &raw_bytes,
            Some(Zeroizing::new("pw".to_string())),
            None,
            false,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            VaultError::DuplicateUuid { kind: "entry", uuid } if uuid == dup_entry_uuid
        ));

        let dup_group_uuid = Uuid::new_v4();
        let mut db_dup_group = Database::new(KdbxVault::fast_test_config());
        let mut ga = Group::new("GA");
        ga.uuid = dup_group_uuid;
        let mut gb = Group::new("GB");
        gb.uuid = dup_group_uuid;
        db_dup_group.root.groups.push(ga);
        db_dup_group.root.groups.push(gb);

        let mut raw_bytes2 = Vec::new();
        db_dup_group
            .save(&mut raw_bytes2, DatabaseKey::new().with_password("pw"))
            .unwrap();
        let err2 = KdbxVault::open_bytes(
            &raw_bytes2,
            Some(Zeroizing::new("pw".to_string())),
            None,
            false,
        )
        .unwrap_err();
        assert!(matches!(
            err2,
            VaultError::DuplicateUuid { kind: "group", uuid } if uuid == dup_group_uuid
        ));
    }

    #[test]
    fn kdbx4_save_renews_seeds_and_ivs_on_every_save() {
        let dir = tempdir().unwrap();
        let (path, _gid, _eid) = create_sample_vault_file(dir.path(), "renew.kdbx", "pw", true);
        let vault = KdbxVault::open(&path, Zeroizing::new("pw".to_string()), None, true).unwrap();

        let bytes1 = vault.save_to_vec().unwrap();
        let bytes2 = vault.save_to_vec().unwrap();
        assert_ne!(bytes1, bytes2);
        assert_ne!(bytes_fingerprint(&bytes1), bytes_fingerprint(&bytes2));

        // Verify the outer KDBX4 header fields (master_seed tag=4, encryption_iv tag=7)
        // themselves changed between save 1 and save 2.
        fn extract_outer_header_field(kdbx: &[u8], wanted_tag: u8) -> Vec<u8> {
            let mut pos = 12usize; // magic (4) + format (4) + minor (2) + major (2)
            while pos + 5 <= kdbx.len() {
                let tag = kdbx[pos];
                let len = u32::from_le_bytes(kdbx[pos + 1..pos + 5].try_into().unwrap()) as usize;
                let data = &kdbx[pos + 5..pos + 5 + len];
                pos += 5 + len;
                if tag == wanted_tag {
                    return data.to_vec();
                }
                if tag == 0 {
                    break;
                }
            }
            panic!("header tag {wanted_tag} not found");
        }
        assert_ne!(
            extract_outer_header_field(&bytes1, 4),
            extract_outer_header_field(&bytes2, 4),
            "master_seed must be renewed on every KDBX4 save"
        );
        assert_ne!(
            extract_outer_header_field(&bytes1, 7),
            extract_outer_header_field(&bytes2, 7),
            "outer encryption_iv must be renewed on every KDBX4 save"
        );

        // Both bytes1 and bytes2 still decrypt cleanly with the same password
        let v1 =
            KdbxVault::open_bytes(&bytes1, Some(Zeroizing::new("pw".to_string())), None, false)
                .unwrap();
        let v2 =
            KdbxVault::open_bytes(&bytes2, Some(Zeroizing::new("pw".to_string())), None, false)
                .unwrap();
        assert_eq!(v1.owner_snapshot(), v2.owner_snapshot());
    }

    #[test]
    fn totp_settings_custom_attrs_and_ssh_credentials_never_leak_into_snapshot() {
        let dir = tempdir().unwrap();
        let (path, work_id, entry_id) =
            create_sample_vault_file(dir.path(), "totp.kdbx", "pw-totp", true);
        let mut vault =
            KdbxVault::open(&path, Zeroizing::new("pw-totp".to_string()), None, true).unwrap();

        vault
            .set_entry_custom_attribute(
                entry_id,
                "otp",
                "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256",
                true,
            )
            .unwrap();
        vault
            .set_entry_custom_attribute(entry_id, "api_token", "tok_super_secret", true)
            .unwrap();

        let ssh_entry_id = vault
            .create_entry(
                work_id,
                CreateEntryInput {
                    title: "Prod SSH".to_string(),
                    username: "deploy".to_string(),
                    url: "ssh://prod.example".to_string(),
                    notes: None,
                    password: Some(Zeroizing::new("passphrase-1".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        vault
            .set_entry_custom_attribute(
                ssh_entry_id,
                "ssh_private_key",
                "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
                true,
            )
            .unwrap();
        vault.save().unwrap();

        let reopened =
            KdbxVault::open(&path, Zeroizing::new("pw-totp".to_string()), None, false).unwrap();
        let snap = reopened.owner_snapshot();
        let snap_json = serde_json::to_string(&snap).unwrap();

        // Snapshot MUST NOT contain TOTP seed, custom attribute secret, or SSH key/password
        assert!(!snap_json.contains("JBSWY3DPEHPK3PXP"));
        assert!(!snap_json.contains("tok_super_secret"));
        assert!(!snap_json.contains("OPENSSH PRIVATE KEY"));
        assert!(!snap_json.contains("passphrase-1"));

        let gh_row = snap.entries.iter().find(|e| e.id == entry_id).unwrap();
        assert!(gh_row.has_totp);
        let totp = gh_row.totp_settings.as_ref().unwrap();
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.period, 60);
        assert_eq!(totp.algorithm, "SHA256");
        assert_eq!(gh_row.custom_attribute_keys, vec!["api_token"]);

        // Secret-scoped APIs retrieve values cleanly
        let (raw_totp, _) = reopened.entry_totp_secret(entry_id).unwrap();
        assert!(raw_totp.contains("JBSWY3DPEHPK3PXP"));
        let attr_val = reopened
            .entry_custom_attribute(entry_id, "api_token")
            .unwrap();
        assert_eq!(attr_val.as_str(), "tok_super_secret");
        assert!(reopened.entry_custom_attribute(entry_id, "otp").is_err());

        let ssh = reopened
            .ssh_credentials(ssh_entry_id, Some(entry_id), None)
            .unwrap();
        assert_eq!(ssh.username, "deploy");
        assert_eq!(ssh.password.as_str(), "passphrase-1");
        assert!(ssh
            .private_key
            .as_ref()
            .unwrap()
            .contains("OPENSSH PRIVATE KEY"));
        assert_eq!(
            ssh.sudo_password.as_ref().unwrap().as_str(),
            "S3cr3t!Pass#1"
        );
        let ssh_dbg = format!("{ssh:?}");
        assert!(!ssh_dbg.contains("passphrase-1"));
        assert!(!ssh_dbg.contains("OPENSSH PRIVATE KEY"));
        assert!(!ssh_dbg.contains("S3cr3t!Pass#1"));
    }

    #[test]
    fn crud_history_recycle_bin_and_atomic_save_roundtrip() {
        let dir = tempdir().unwrap();
        let (path, work_id, entry_id) =
            create_sample_vault_file(dir.path(), "crud.kdbx", "pw-crud", false);

        // Open with RecycleBin disabled -> recycle operations must fail
        let mut vault =
            KdbxVault::open(&path, Zeroizing::new("pw-crud".to_string()), None, true).unwrap();
        assert_eq!(vault.entry_history_count(entry_id).unwrap(), 0);
        assert!(matches!(
            vault.recycle_entry(entry_id),
            Err(VaultError::RecycleBinDisabled)
        ));
        assert!(matches!(
            vault.recycle_group(work_id),
            Err(VaultError::RecycleBinDisabled)
        ));

        // Create second group, rename it, move entry into it, update entry & replace password
        let sub_id = vault.create_group(Some(work_id), "Staging").unwrap();
        vault.rename_group(sub_id, "Production").unwrap();
        assert!(matches!(
            vault.move_group(work_id, Some(sub_id)),
            Err(VaultError::Cycle)
        ));

        vault.move_entry(entry_id, sub_id).unwrap();
        vault
            .update_entry(
                entry_id,
                UpdateEntryInput {
                    title: Some("GitHub Enterprise".to_string()),
                    username: Some("alice.corp".to_string()),
                    url: Some("https://ghe.internal".to_string()),
                    notes: Some("updated notes".to_string()),
                    password: None,
                    generate_password: false,
                },
            )
            .unwrap();
        assert_eq!(vault.entry_history_count(entry_id).unwrap(), 1);
        vault
            .replace_password(entry_id, Zeroizing::new("N3wP@ssw0rd!".to_string()))
            .unwrap();
        assert_eq!(vault.entry_history_count(entry_id).unwrap(), 2);

        let fp_after_edit = vault.save().unwrap();
        assert_eq!(fp_after_edit, file_fingerprint(&path).unwrap());

        // Reopen and verify persisted edits + history count
        let mut reopened =
            KdbxVault::open(&path, Zeroizing::new("pw-crud".to_string()), None, true).unwrap();
        assert_eq!(reopened.fingerprint(), fp_after_edit);
        assert_eq!(reopened.entry_history_count(entry_id).unwrap(), 2);
        let snap = reopened.owner_snapshot();
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].title, "GitHub Enterprise");
        assert_eq!(snap.entries[0].username, "alice.corp");
        assert_eq!(snap.entries[0].group_path, vec!["Work", "Production"]);
        assert_eq!(
            reopened.entry_password(entry_id).unwrap().as_str(),
            "N3wP@ssw0rd!"
        );

        // Enable RecycleBin and recycle entry + group
        reopened.set_recycle_bin_enabled(true).unwrap();
        reopened.recycle_entry(entry_id).unwrap();
        assert!(reopened.owner_snapshot().entries.is_empty());
        assert!(matches!(
            reopened.entry_password(entry_id),
            Err(VaultError::NotFound(_))
        ));

        reopened.recycle_group(sub_id).unwrap();
        reopened.save().unwrap();

        let reopened2 =
            KdbxVault::open(&path, Zeroizing::new("pw-crud".to_string()), None, false).unwrap();
        let snap2 = reopened2.owner_snapshot();
        assert!(snap2.recycle_bin.enabled);
        assert_eq!(snap2.groups.len(), 2); // Root + Work (Production recycled!)
        assert!(snap2.entries.is_empty());
    }

    #[test]
    fn external_file_change_detected_before_save() {
        let dir = tempdir().unwrap();
        let (path, work_id, _eid) =
            create_sample_vault_file(dir.path(), "race.kdbx", "pw-race", true);

        let mut v1 =
            KdbxVault::open(&path, Zeroizing::new("pw-race".to_string()), None, true).unwrap();
        let mut v2 =
            KdbxVault::open(&path, Zeroizing::new("pw-race".to_string()), None, true).unwrap();

        v1.create_group(None, "FromV1").unwrap();
        v1.save().unwrap();

        v2.create_group(Some(work_id), "FromV2").unwrap();
        assert!(matches!(v2.save(), Err(VaultError::VaultChanged)));
    }

    #[test]
    fn attachment_xml_scanner_parses_active_binary_refs_and_ignores_history() {
        use base64::Engine as _;
        let entry_id = Uuid::new_v4();
        let hist_id = Uuid::new_v4();
        let entry_b64 = base64::engine::general_purpose::STANDARD.encode(entry_id.as_bytes());
        let hist_b64 = base64::engine::general_purpose::STANDARD.encode(hist_id.as_bytes());

        let xml = format!(
            r#"<KeePassFile><Root><Group>
                <Entry>
                    <UUID>{entry_b64}</UUID>
                    <Binary><Key>id_ed25519</Key><Value Ref="0"/></Binary>
                    <History>
                        <Entry>
                            <UUID>{hist_b64}</UUID>
                            <Binary><Key>old_key</Key><Value Ref="1"/></Binary>
                        </Entry>
                    </History>
                </Entry>
            </Group></Root></KeePassFile>"#
        );

        let parsed = kdbx::parse_entry_binary_refs(&xml);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, entry_id);
        assert_eq!(
            parsed[0].1,
            vec![("id_ed25519".to_string(), "0".to_string())]
        );
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_and_trailing_data() {
        assert!(validate_strict_json(br#"{"a":1,"b":{"c":2}}"#, 16).is_ok());
        assert!(validate_strict_json(br#"{"a":1,"a":2}"#, 16).is_err());
        assert!(validate_strict_json(br#"{"a":{"b":1,"b":2}}"#, 16).is_err());
        assert!(validate_strict_json(br#"{"a":1} trailing"#, 16).is_err());
        assert!(validate_strict_json(br#"[[[1]]]"#, 2).is_err());
    }

    #[test]
    fn kdbx_version_type_smoke() {
        assert_eq!(DatabaseVersion::KDB4(0).to_string(), "KDBX4.0");
    }

    #[test]
    fn stdio_server_handles_all_frames_in_memory() {
        let dir = tempdir().unwrap();
        let (path, _work_id, entry_id) =
            create_sample_vault_file(dir.path(), "inmem.kdbx", "pw", true);

        let input = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n",
            serde_json::to_string(&WorkerRequest::Ping).unwrap(),
            serde_json::to_string(&WorkerRequest::Unlock {
                database: path,
                key_file: None,
                password: Some(SecretText::new("pw")),
                writable: false,
            })
            .unwrap(),
            serde_json::to_string(&WorkerRequest::DiscoverCatalog).unwrap(),
            serde_json::to_string(&WorkerRequest::SecretForAction {
                entry_id,
                purpose: SecretPurpose::Notes,
            })
            .unwrap(),
            r#"{"operation":"ping","operation":"ping"}"#,
            serde_json::to_string(&WorkerRequest::Lock).unwrap(),
        );

        let mut output = Vec::new();
        serve_worker_io(Cursor::new(input.as_bytes()), &mut output).unwrap();
        let lines: Vec<&str> = std::str::from_utf8(&output).unwrap().lines().collect();
        assert_eq!(lines.len(), 6);
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[0]).unwrap(),
            WorkerResponse::Ping {
                unlocked: false,
                ..
            }
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[1]).unwrap(),
            WorkerResponse::Unlocked {
                writable: false,
                ..
            }
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[2]).unwrap(),
            WorkerResponse::Catalog { .. }
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[3]).unwrap(),
            WorkerResponse::Secret { .. }
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[4]).unwrap(),
            WorkerResponse::Error { ref code, .. } if code == "invalid"
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[5]).unwrap(),
            WorkerResponse::Locked { locked: true }
        ));
    }
}
