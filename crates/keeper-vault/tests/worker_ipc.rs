//! Integration test exercising the live `keeper-vault-worker` child process over stdin/stdout pipes.

use std::path::PathBuf;

use keeper_vault::{
    file_fingerprint, CreateEntryInput, KdbxVault, SecretPayload, SecretPurpose, SecretText,
    VaultEditSpec, VaultError, VaultWorkerClient, VaultWorkerConfig,
};
use tempfile::tempdir;
use uuid::Uuid;
use zeroize::Zeroizing;

fn worker_config() -> VaultWorkerConfig {
    VaultWorkerConfig {
        executable: Some(PathBuf::from(env!("CARGO_BIN_EXE_keeper-vault-worker"))),
        ..Default::default()
    }
}

fn create_test_vault(
    dir: &std::path::Path,
    filename: &str,
    password: &str,
    recycle_enabled: bool,
) -> (PathBuf, Uuid, Uuid) {
    let path = dir.join(filename);
    let mut vault = KdbxVault::create_new(
        "Worker Test Vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new(password.to_string()),
        None,
        recycle_enabled,
    )
    .expect("create_new");

    let work_id = vault.create_group(None, "Work").expect("create_group");
    let entry_id = vault
        .create_entry(
            work_id,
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
        .expect("create_entry");
    vault
        .set_entry_custom_attribute(
            entry_id,
            "otp",
            "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&digits=6&period=30&algorithm=SHA1",
            true,
        )
        .unwrap();
    vault
        .set_entry_custom_attribute(entry_id, "api_key", "key_live_12345", true)
        .unwrap();

    vault.save_to_new_file(&path).expect("save_to_new_file");
    (path, work_id, entry_id)
}

#[tokio::test]
async fn live_worker_subprocess_ipc_lifecycle_and_staged_edits() {
    let dir = tempdir().unwrap();
    let (path, work_id, entry_id) = create_test_vault(dir.path(), "worker.kdbx", "worker-pw", true);

    let worker = VaultWorkerClient::spawn(worker_config())
        .await
        .expect("spawn keeper-vault-worker");

    // 1. Initial ping before unlock
    let (unlocked, vault_id, _) = worker.ping().await.unwrap();
    assert!(!unlocked);
    assert!(vault_id.is_none());

    // 2. Unlock
    let info = worker
        .unlock(
            &path,
            Some(Zeroizing::new("worker-pw".to_string())),
            None,
            true,
        )
        .await
        .expect("unlock");
    assert!(info.writable);
    assert_eq!(info.fingerprint, file_fingerprint(&path).unwrap());

    let (unlocked2, vault_id2, fp2) = worker.ping().await.unwrap();
    assert!(unlocked2);
    assert_eq!(vault_id2, Some(info.vault_id));
    assert_eq!(fp2.as_deref(), Some(info.fingerprint.as_str()));

    // 3. Snapshot & discover_catalog (no secrets leaked)
    let snap = worker.snapshot().await.unwrap();
    assert_eq!(snap.entries.len(), 1);
    assert_eq!(snap.entries[0].title, "GitHub");
    assert!(snap.entries[0].has_totp);
    let snap_json = serde_json::to_string(&snap).unwrap();
    assert!(!snap_json.contains("S3cr3t!Pass#1"));
    assert!(!snap_json.contains("JBSWY3DPEHPK3PXP"));
    assert!(!snap_json.contains("key_live_12345"));

    let catalog = worker.discover_catalog().await.unwrap();
    assert_eq!(catalog.entries.len(), 1);
    assert_eq!(catalog.entries[0].id, entry_id);

    // 4. secret_for_action across Password, Notes, Totp, CustomAttribute
    match worker
        .secret_for_action(entry_id, SecretPurpose::Password)
        .await
        .unwrap()
    {
        SecretPayload::Password { username, password } => {
            assert_eq!(username, "alice");
            assert_eq!(password.as_str(), "S3cr3t!Pass#1");
        }
        other => panic!("unexpected password payload: {other:?}"),
    }

    match worker
        .secret_for_action(entry_id, SecretPurpose::Totp)
        .await
        .unwrap()
    {
        SecretPayload::Totp {
            totp_secret,
            settings,
        } => {
            assert!(totp_secret.contains("JBSWY3DPEHPK3PXP"));
            assert_eq!(settings.unwrap().digits, 6);
        }
        other => panic!("unexpected totp payload: {other:?}"),
    }

    match worker
        .secret_for_action(
            entry_id,
            SecretPurpose::CustomAttribute {
                name: "api_key".to_string(),
            },
        )
        .await
        .unwrap()
    {
        SecretPayload::CustomAttribute { name, value } => {
            assert_eq!(name, "api_key");
            assert_eq!(value.as_str(), "key_live_12345");
        }
        other => panic!("unexpected attr payload: {other:?}"),
    }

    // 5. owner_edit staged abort leaves vault and disk untouched
    let abort_res = worker
        .owner_edit_staged(
            VaultEditSpec::RenameGroup {
                group_id: work_id,
                name: "ShouldNotStick".to_string(),
            },
            || async { false },
        )
        .await;
    assert!(matches!(abort_res, Err(VaultError::Cancelled)));
    assert_eq!(file_fingerprint(&path).unwrap(), info.fingerprint);

    // 6. owner_edit staged commit persists cleanly
    let commit_res = worker
        .owner_edit_staged(
            VaultEditSpec::ReplacePassword {
                entry_id,
                password: Some(SecretText::new("Rotated!Pw#2")),
                generate_password: false,
            },
            || async { true },
        )
        .await
        .expect("staged commit");
    assert!(commit_res.durable);
    assert!(commit_res.credential_rotated);
    assert_ne!(commit_res.fingerprint, info.fingerprint);
    assert_eq!(file_fingerprint(&path).unwrap(), commit_res.fingerprint);

    // 7. agent_edit forbids placing entry directly under root
    let root_err = worker
        .agent_edit(
            Uuid::new_v4(),
            VaultEditSpec::CreateEntry {
                parent_id: info.vault_id,
                title: "RootBad".to_string(),
                username: "u".to_string(),
                url: String::new(),
                notes: None,
                password: None,
                generate_password: true,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(root_err, VaultError::ChooseEntryGroup));

    // 8. agent_edit under named group succeeds
    let agent_create = worker
        .agent_edit(
            Uuid::new_v4(),
            VaultEditSpec::CreateEntry {
                parent_id: work_id,
                title: "AgentGenerated".to_string(),
                username: "svc".to_string(),
                url: "https://api.example".to_string(),
                notes: Some("created by agent".to_string()),
                password: None,
                generate_password: true,
            },
        )
        .await
        .expect("agent_edit create_entry");
    assert_eq!(agent_create.snapshot.entries.len(), 2);

    // 9. Fresh reopen verifies persisted password & entries
    let reopened =
        KdbxVault::open(&path, Zeroizing::new("worker-pw".to_string()), None, false).unwrap();
    assert_eq!(
        reopened.entry_password(entry_id).unwrap().as_str(),
        "Rotated!Pw#2"
    );

    // 10. Lock clears worker state; snapshot rejected afterwards
    worker.lock().await.unwrap();
    let (unlocked_after_lock, _, _) = worker.ping().await.unwrap();
    assert!(!unlocked_after_lock);
    assert!(worker.snapshot().await.is_err());

    worker.shutdown().await;
}

#[tokio::test]
async fn live_worker_rejects_wrong_password_and_recycle_when_disabled() {
    let dir = tempdir().unwrap();
    let (path, _work_id, entry_id) =
        create_test_vault(dir.path(), "disabled.kdbx", "good-pw", false);

    // Wrong password over IPC
    let worker1 = VaultWorkerClient::spawn(worker_config()).await.unwrap();
    let bad = worker1
        .unlock(
            &path,
            Some(Zeroizing::new("bad-pw".to_string())),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert!(matches!(bad, VaultError::InvalidCredentials));
    worker1.shutdown().await;

    // Recycle disabled check over IPC
    let worker2 = VaultWorkerClient::spawn(worker_config()).await.unwrap();
    worker2
        .unlock(
            &path,
            Some(Zeroizing::new("good-pw".to_string())),
            None,
            true,
        )
        .await
        .unwrap();
    let recycle_err = worker2
        .owner_edit(VaultEditSpec::RecycleEntry { entry_id })
        .await
        .unwrap_err();
    assert!(matches!(recycle_err, VaultError::RecycleBinDisabled));
    worker2.shutdown().await;
}
