use std::sync::Arc;
use std::time::Duration;

use keeper_broker::scoped::{BrokerRequestContext, CallerIdentity};
use keeper_core::totp::compute_totp;
use keeper_policy::{ActivityStore, Approval, ApprovalOutcome, Attribution};
use keeper_ui::{
    is_allowed_navigation_url, AccessSettingsDto, ActivityFilter, AgentStatusDto, GrantStatus,
    LiveWorkspaceConfig, LiveWorkspaceService, ReviewDecisionInput, ReviewKind,
    ReviewSecurityError, ServiceError, SettingsUpdateDto, WorkspaceService, DEFAULT_UPSTREAM_REPO,
};
use keeper_vault::{CreateEntryInput, KdbxVault};
use keeper_win_sandbox::session::{MockSessionLockMonitor, SessionLockState};
use serde_json::json;
use tempfile::tempdir;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(not(windows))]
use keeper_core::protocol::{encode_ndjson_frame, REQUEST_LIMIT};
#[cfg(not(windows))]
use keeper_ui::start_broker_server;
#[cfg(not(windows))]
use keeper_win_sandbox::ipc::mock_pipe::UnixLocalTransportClient;
#[cfg(not(windows))]
use keeper_win_sandbox::ipc::LocalTransportClient;
#[cfg(not(windows))]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const MASTER_PW: &str = "MasterVault!Pass#2026";
const WRONG_PW: &str = "WrongAttempt!Pw#999";
const ENTRY_PW: &str = "ghp_RealVaultPass987!#";
const TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";
const AGENT_TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct TempVaultFixture {
    _dir: tempfile::TempDir,
    data_dir: std::path::PathBuf,
    vault_path: std::path::PathBuf,
    vault_id: Uuid,
    group_id: Uuid,
    entry_id: Uuid,
}

fn create_temp_kdbx4_fixture() -> TempVaultFixture {
    let dir = tempdir().expect("create tempdir");
    let data_dir = dir.path().join("keeper-data");
    let vault_path = dir.path().join("work-vault.kdbx");

    let mut vault = KdbxVault::create_new(
        "Work Vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create temporary KDBX4 vault");

    let group_id = vault.create_group(None, "Cloud").expect("create Cloud group");
    let entry_id = vault
        .create_entry(
            group_id,
            CreateEntryInput {
                title: "GitHub Release Token".to_owned(),
                username: "release-bot".to_owned(),
                url: "https://github.com/NathanJMF/KeeperWindows".to_owned(),
                notes: Some("Release automation credential".to_owned()),
                password: Some(Zeroizing::new(ENTRY_PW.to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("create entry");
    vault
        .set_entry_custom_attribute(entry_id, "TOTP Seed", TOTP_SEED, true)
        .expect("set TOTP Seed");
    vault
        .set_entry_custom_attribute(entry_id, "TOTP Settings", "30;6", false)
        .expect("set TOTP Settings");
    vault
        .set_entry_custom_attribute(entry_id, "Environment", "production", false)
        .expect("set custom attr");
    vault
        .save_to_new_file(&vault_path)
        .expect("save KDBX4 file");

    let vault_id = vault.root_uuid();
    TempVaultFixture {
        _dir: dir,
        data_dir,
        vault_path,
        vault_id,
        group_id,
        entry_id,
    }
}

fn mouse_decision(request_id: &str, decision: &str) -> ReviewDecisionInput {
    ReviewDecisionInput {
        request_id: request_id.to_owned(),
        decision: decision.to_owned(),
        pointer_origin: true,
        is_trusted: true,
        pointer_type: "mouse".to_owned(),
        button: Some(0),
        selected_resource_ids: Vec::new(),
        owner_password: None,
    }
}

fn test_caller() -> CallerIdentity {
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata("/proc/self")
            .map(|m| m.uid() as i64)
            .unwrap_or(0);
        CallerIdentity { uid, os_sid: None }
    }
    #[cfg(windows)]
    {
        CallerIdentity::default()
    }
}

#[tokio::test]
async fn live_vault_unlock_discovery_keyring_and_zero_secret_leak_in_dtos() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");

    let summary = svc
        .register_vault(
            Some(fixture.vault_id),
            "Work Vault",
            fixture.vault_path.clone(),
            None,
        )
        .expect("register vault");
    assert!(summary.locked);
    assert!(!summary.has_saved_password);

    let vault_id_str = fixture.vault_id.to_string();
    assert!(svc
        .list_groups(&vault_id_str)
        .await
        .expect("locked list_groups")
        .is_empty());
    assert!(svc
        .list_entries(&vault_id_str, None, None)
        .await
        .expect("locked list_entries")
        .is_empty());

    // Wrong password must fail cleanly and scrub attempted secret from error text.
    let err = svc
        .unlock_vault(&vault_id_str, Some(WRONG_PW.to_owned()), false)
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err, ServiceError::Validation(_)));
    assert!(!err.to_string().contains(WRONG_PW));

    // Unlock and save password in keyring.
    let unlocked = svc
        .unlock_vault(&vault_id_str, Some(MASTER_PW.to_owned()), true)
        .await
        .expect("unlock vault");
    assert!(!unlocked.locked);
    assert!(unlocked.has_saved_password);
    assert_eq!(unlocked.entry_count, 1);

    let groups = svc.list_groups(&vault_id_str).await.expect("list groups");
    assert_eq!(groups.len(), 1);
    let entries = svc
        .list_entries(&vault_id_str, Some(&fixture.group_id.to_string()), Some("github"))
        .await
        .expect("list entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].title, "GitHub Release Token");
    assert!(entries[0].has_password);
    assert!(entries[0].has_totp);

    let detail = svc
        .get_entry_detail(&vault_id_str, &fixture.entry_id.to_string())
        .await
        .expect("get entry detail");
    assert!(detail.totp_remaining_seconds.is_some());
    assert!(detail.custom_attribute_keys.contains(&"Environment".to_owned()));

    // Ensure zero plaintext secrets ever serialize across vault/group/entry DTOs.
    let dto_dump = format!(
        "{}\n{}\n{}\n{}",
        serde_json::to_string(&unlocked).unwrap(),
        serde_json::to_string(&groups).unwrap(),
        serde_json::to_string(&entries).unwrap(),
        serde_json::to_string(&detail).unwrap(),
    );
    assert!(!dto_dump.contains(MASTER_PW));
    assert!(!dto_dump.contains(ENTRY_PW));
    assert!(!dto_dump.contains(TOTP_SEED));

    // Lock and re-unlock via saved keyring credential (no plaintext password passed).
    let locked = svc.lock_vault(&vault_id_str).await.expect("lock vault");
    assert!(locked.locked);
    let relocked_open = svc
        .unlock_vault(&vault_id_str, None, false)
        .await
        .expect("unlock from keyring");
    assert!(!relocked_open.locked);

    // Forget saved credential -> unlock(None) now requires password again.
    svc.forget_saved_password(&vault_id_str)
        .expect("forget keyring credential");
    let _ = svc.lock_vault(&vault_id_str).await.expect("lock vault");
    let missing_pw_err = svc
        .unlock_vault(&vault_id_str, None, false)
        .await
        .expect_err("keyring entry removed");
    assert!(matches!(missing_pw_err, ServiceError::Validation(_)));
}

#[tokio::test]
async fn live_clipboard_privacy_flags_ttl_autoclear_and_zero_plaintext_in_receipts() {
    let fixture = create_temp_kdbx4_fixture();
    let mut cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    cfg.clipboard_ttl = Duration::from_millis(250);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");

    let vid = fixture.vault_id.to_string();
    let eid = fixture.entry_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");

    let pw_receipt = svc
        .copy_entry_password(&vid, &eid)
        .await
        .expect("copy password");
    let receipt_json = serde_json::to_string(&pw_receipt).expect("serialize receipt");
    assert!(!receipt_json.contains(ENTRY_PW));
    assert!(!receipt_json.contains(TOTP_SEED));
    assert!(svc.has_clipboard_secret());

    let clip_backend = svc.mock_clipboard_backend().expect("mock clipboard backend");
    assert_eq!(clip_backend.current_text().as_deref(), Some(ENTRY_PW));
    // Verify Windows exclusion privacy flags: CanIncludeInClipboardHistory = 0 & Cloud = 0.
    assert_eq!(clip_backend.privacy_flags(), (true, Some(0), Some(0)));

    // Wait past short test TTL -> background timer auto-clears clipboard.
    tokio::time::sleep(Duration::from_millis(380)).await;
    assert!(!svc.has_clipboard_secret());
    assert_eq!(clip_backend.current_text(), None);

    // Copy TOTP code and assert clipboard matches computed RFC 6238 code while receipt stays clean.
    let totp_receipt = svc.copy_entry_totp(&vid, &eid).await.expect("copy totp");
    let totp_json = serde_json::to_string(&totp_receipt).expect("serialize totp receipt");
    assert!(!totp_json.contains(TOTP_SEED));
    let expected_code = compute_totp(TOTP_SEED, None).expect("compute totp");
    assert!(!totp_json.contains(expected_code.as_str()));
    assert_eq!(
        clip_backend.current_text().as_deref(),
        Some(expected_code.as_str())
    );
}

#[tokio::test]
async fn live_desktop_lock_and_session_monitor_lock_vaults_and_clear_clipboard() {
    let fixture = create_temp_kdbx4_fixture();
    let monitor = Arc::new(MockSessionLockMonitor::new(SessionLockState::Unlocked));
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(
        cfg,
        Some(Arc::clone(&monitor) as Arc<dyn keeper_win_sandbox::session::SessionLockMonitor>),
    )
    .expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");

    let vid = fixture.vault_id.to_string();
    let eid = fixture.entry_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause agent");
    svc.copy_entry_password(&vid, &eid)
        .await
        .expect("copy password");
    assert!(svc.has_clipboard_secret());

    let locked_status: AgentStatusDto = svc.set_desktop_locked(true).await.expect("lock desktop");
    assert!(locked_status.desktop_locked);
    assert!(locked_status.agent_paused);
    assert_eq!(locked_status.unlocked_vault_count, 0);
    assert!(!svc.has_clipboard_secret());

    let copy_while_locked = svc
        .copy_entry_password(&vid, &eid)
        .await
        .expect_err("copy must fail when locked");
    assert!(matches!(copy_while_locked, ServiceError::Locked(_)));

    // Unlock desktop, re-unlock vault, then verify SessionLockMonitor transition locks everything.
    svc.set_desktop_locked(false).await.expect("unlock desktop");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("re-unlock");
    svc.copy_entry_password(&vid, &eid)
        .await
        .expect("copy password again");

    monitor.set_state(SessionLockState::Locked);
    let monitor_status = svc
        .sync_session_lock_from_monitor()
        .await
        .expect("sync session monitor");
    assert!(monitor_status.desktop_locked);
    assert_eq!(monitor_status.unlocked_vault_count, 0);
    assert!(!svc.has_clipboard_secret());
}

#[tokio::test]
async fn live_approval_queue_mouse_verification_denial_and_replay_rejection() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = Arc::new(LiveWorkspaceService::open_for_testing(cfg, None).expect("open live"));
    let approvals = svc.scoped_broker().approvals();

    // Ticket 1: test non-mouse rejection, mouse approval, and anti-replay rejection.
    let mut ticket1 = Approval::new(
        101,
        0,
        Attribution::default(),
        "Use password · HTTPS Bearer Token",
        vec!["GitHub Release Token".to_owned()],
        Some("https://api.github.com/repos/NathanJMF/KeeperWindows/releases".to_owned()),
        Duration::from_secs(30),
    );
    ticket1.identity = "codex-runner".to_owned();
    ticket1.project = "KeeperWindows".to_owned();
    ticket1.write_once = true;

    let approvals_wait = Arc::clone(&approvals);
    let waiter1 = tokio::spawn(async move { approvals_wait.wait_async(ticket1, || true).await });
    tokio::time::sleep(Duration::from_millis(25)).await;

    let pending = svc.list_pending_reviews().await.expect("list pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request_id, "usage:101");
    assert_eq!(pending[0].kind, ReviewKind::UsageApproval);

    svc.open_review_modal("usage:101")
        .await
        .expect("open usage modal");

    // Synthetic/untrusted and keyboard/non-mouse decisions MUST be rejected by require_mouse_decisions!
    let mut untrusted = mouse_decision("usage:101", "approve");
    untrusted.is_trusted = false;
    let untrusted_err = svc
        .submit_review_decision(untrusted)
        .await
        .expect_err("untrusted event must be rejected");
    assert!(matches!(
        untrusted_err,
        ServiceError::Security(ReviewSecurityError::UntrustedEvent)
    ));

    let mut spoofed = mouse_decision("usage:101", "approve");
    spoofed.pointer_origin = false;
    spoofed.pointer_type = "keyboard".to_owned();
    let spoof_err = svc
        .submit_review_decision(spoofed)
        .await
        .expect_err("non-mouse decision must be rejected");
    assert!(matches!(
        spoof_err,
        ServiceError::Security(ReviewSecurityError::NonPointerOrigin(_))
    ));

    // Authentic mouse click succeeds and resolves ApprovalQueue waiter.
    let valid_approve = mouse_decision("usage:101", "approve");
    let outcome = svc
        .submit_review_decision(valid_approve.clone())
        .await
        .expect("mouse approval succeeds");
    assert_eq!(outcome.validated.request_id, "usage:101");
    assert_eq!(
        waiter1.await.expect("join waiter1").expect("approval wait"),
        ApprovalOutcome::Approved
    );

    // Replaying the consumed decision MUST fail cleanly!
    let replay_err = svc
        .submit_review_decision(valid_approve)
        .await
        .expect_err("replay must be rejected");
    assert!(matches!(
        replay_err,
        ServiceError::Security(ReviewSecurityError::DuplicateRequestId(_))
    ));

    // Ticket 2: test mouse Denial resolves waiter to Declined.
    let mut ticket2 = Approval::new(
        102,
        0,
        Attribution::default(),
        "Run SSH Command",
        vec!["Bastion Host".to_owned()],
        Some("ssh://bastion.internal:22".to_owned()),
        Duration::from_secs(30),
    );
    ticket2.identity = "claude-code".to_owned();
    ticket2.project = "Infra".to_owned();
    let approvals_wait2 = Arc::clone(&approvals);
    let waiter2 = tokio::spawn(async move { approvals_wait2.wait_async(ticket2, || true).await });
    tokio::time::sleep(Duration::from_millis(25)).await;

    svc.open_review_modal("usage:102")
        .await
        .expect("open usage 102 modal");
    let deny_outcome = svc
        .submit_review_decision(mouse_decision("usage:102", "deny"))
        .await
        .expect("mouse deny succeeds");
    assert_eq!(deny_outcome.validated.request_id, "usage:102");
    assert_eq!(
        waiter2.await.expect("join waiter2").expect("denial wait"),
        ApprovalOutcome::Declined
    );
}

#[tokio::test]
async fn live_scoped_broker_request_routing_grant_edit_and_sqlite_activity_e2e() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = Arc::new(LiveWorkspaceService::open_for_testing(cfg, None).expect("open live"));
    let vid = fixture.vault_id.to_string();

    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock vault");
    svc.set_agent_paused(false).await.expect("unpause agent");

    // Verify Windows client setup & upstream KeeperWindows.git metadata defaults, and require
    // owner review for `update_entry` edits so agent edit requests surface in ReviewModal.
    let updated_settings: AccessSettingsDto = svc
        .update_settings(SettingsUpdateDto {
            retention_days: Some(45),
            toggle_review_action: Some(("update_entry".to_owned(), true)),
            ..Default::default()
        })
        .await
        .expect("update settings");
    assert_eq!(updated_settings.retention_days, 45);
    assert!(updated_settings
        .mcp_command
        .ends_with("keeper-connect.exe"));
    assert_eq!(updated_settings.agent_clients.len(), 5);
    assert_eq!(
        svc.installation_metadata().repository_url,
        DEFAULT_UPSTREAM_REPO
    );
    assert!(is_allowed_navigation_url("https://tauri.localhost/index.html", false));

    // 1. Agent submits request_access through BrokerService (same path as Named Pipe / socket).
    let caller = test_caller();
    let req_access = json!({
        "version": 1,
        "operation": "request_access",
        "token": AGENT_TOKEN,
        "request": {
            "identity": "claude-code",
            "project": "KeeperWindows",
            "items": [{
                "vault": fixture.vault_id,
                "entry": fixture.entry_id,
                "metadata": true,
                "username": true,
                "url": true,
                "notes": true,
                "edits": ["update_entry"]
            }]
        }
    });
    let enroll_resp = svc
        .broker_service()
        .dispatch(
            req_access,
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(enroll_resp["status"], "pending");

    // 2. Owner reviews & mouse-approves the access request in LiveWorkspaceService.
    let reviews = svc.list_pending_reviews().await.expect("list pending");
    assert_eq!(reviews.len(), 1);
    let access_req = &reviews[0];
    assert_eq!(access_req.kind, ReviewKind::AccessRequest);
    assert_eq!(access_req.resources.len(), 1);
    let selected_cand = access_req.resources[0]
        .selected_candidate_id
        .clone()
        .expect("resolved candidate");

    svc.open_review_modal(&access_req.request_id)
        .await
        .expect("open access review");
    let mut approve_access = mouse_decision(&access_req.request_id, "approve");
    approve_access.selected_resource_ids = vec![selected_cand];
    svc.submit_review_decision(approve_access)
        .await
        .expect("approve access request");

    let grants = svc.list_grants(Some("claude-code")).await.expect("list grants");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].status, GrantStatus::Active);

    // 3. On non-Windows, also verify real UnixLocalTransportServer IPC roundtrip via start_broker_server!
    #[cfg(not(windows))]
    {
        let running = start_broker_server(&svc).expect("start broker server");
        let client = UnixLocalTransportClient;
        let mut conn = client
            .connect(running.endpoint())
            .await
            .expect("connect to live broker server");
        let frame = encode_ndjson_frame(
            &json!({
                "version": 1,
                "operation": "access_status",
                "token": AGENT_TOKEN
            }),
            REQUEST_LIMIT,
        )
        .expect("encode request");
        conn.write_all(&frame).await.expect("write request");
        conn.flush().await.expect("flush request");

        let mut reader = BufReader::new(conn);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read response");
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("json response");
        assert_eq!(parsed["status"], "active");
        running.shutdown().await;
    }

    // 4. Agent submits a scoped update_entry edit request -> owner mouse-approves -> KDBX4 updates!
    let edit_req_id = Uuid::new_v4();
    let req_edit = json!({
        "version": 1,
        "operation": "request_edit",
        "token": AGENT_TOKEN,
        "request": {
            "id": edit_req_id,
            "operation": "update_entry",
            "vault": fixture.vault_id,
            "entry": fixture.entry_id,
            "fields": {
                "notes": "Updated via reviewed live broker flow"
            }
        }
    });
    let edit_resp = svc
        .broker_service()
        .dispatch(
            req_edit,
            BrokerRequestContext {
                caller,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(edit_resp["status"], "pending");

    let edit_reviews = svc.list_pending_reviews().await.expect("list edit review");
    let edit_item = edit_reviews
        .iter()
        .find(|r| r.kind == ReviewKind::EditRequest)
        .expect("pending edit review");
    svc.open_review_modal(&edit_item.request_id)
        .await
        .expect("open edit modal");
    svc.submit_review_decision(mouse_decision(&edit_item.request_id, "approve"))
        .await
        .expect("approve edit");

    // Verify entry notes updated inside unlocked snapshot AND persisted to the KDBX4 file on disk!
    let detail_after = svc
        .get_entry_detail(&vid, &fixture.entry_id.to_string())
        .await
        .expect("detail after edit");
    assert_eq!(detail_after.notes, "Updated via reviewed live broker flow");
    let reopened = KdbxVault::open_with_optional_key(
        &fixture.vault_path,
        Some(Zeroizing::new(MASTER_PW.to_owned())),
        None,
        false,
    )
    .expect("reopen KDBX4 file from disk");
    let disk_entry = reopened
        .owner_snapshot()
        .entries
        .into_iter()
        .find(|e| e.id == fixture.entry_id)
        .expect("entry on disk");
    assert_eq!(disk_entry.notes, "Updated via reviewed live broker flow");

    // 5. Real SQLite ActivityStore reflects enrollment, approval, and edit without secret leaks!
    let activity = svc
        .list_activity(&ActivityFilter::default())
        .await
        .expect("query SQLite activity");
    assert!(!activity.is_empty());
    let sqlite_store = ActivityStore::new(fixture.data_dir.join("activity.sqlite"));
    assert!(sqlite_store.count().expect("sqlite count") >= activity.len());
    let activity_json = serde_json::to_string(&activity).expect("serialize activity");
    assert!(!activity_json.contains(MASTER_PW));
    assert!(!activity_json.contains(ENTRY_PW));
    assert!(!activity_json.contains(TOTP_SEED));
}

#[tokio::test]
async fn live_add_and_remove_vault_persists_across_reopen() {
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let second_vault_path = dir.path().join("ExtraVault.kdbx");

    let mut extra_vault = KdbxVault::create_new(
        "Extra Vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new("ExtraMaster!".to_owned()),
        None,
        true,
    )
    .expect("create extra KDBX4");
    extra_vault
        .save_to_new_file(&second_vault_path)
        .expect("save extra KDBX4");

    let cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    let svc = LiveWorkspaceService::open_with_options(
        cfg.clone(),
        keeper_ui::LiveVaultMode::InProcess,
        None,
        None,
        None,
        true,
    )
    .expect("open service");

    // Adding a missing file is rejected with Validation.
    let missing_err = svc
        .add_vault(
            None,
            dir.path().join("Missing.kdbx").to_string_lossy().into_owned(),
            None,
        )
        .await
        .expect_err("missing db fails");
    assert!(matches!(missing_err, ServiceError::Validation(_)));

    // Adding the real .kdbx derives name when omitted.
    let added = svc
        .add_vault(
            None,
            second_vault_path.to_string_lossy().into_owned(),
            None,
        )
        .await
        .expect("add vault");
    assert_eq!(added.name, "ExtraVault");
    assert!(added.locked);

    // Duplicate registration of the same file is rejected cleanly.
    let dup_err = svc
        .add_vault(
            Some("Duplicate".into()),
            second_vault_path.to_string_lossy().into_owned(),
            None,
        )
        .await
        .expect_err("duplicate fails");
    assert!(matches!(dup_err, ServiceError::Conflict(_)));

    // Unlock works on the newly added vault.
    let unlocked = svc
        .unlock_vault(&added.id, Some("ExtraMaster!".into()), false)
        .await
        .expect("unlock added vault");
    assert!(!unlocked.locked);
    assert_eq!(svc.list_vaults().await.expect("list").len(), 1);

    // Removing shuts down the unlocked session and deletes registration across reopen.
    svc.remove_vault(&added.id).await.expect("remove vault");
    assert!(svc.list_vaults().await.expect("list empty").is_empty());

    let reopened = LiveWorkspaceService::open_with_options(
        cfg,
        keeper_ui::LiveVaultMode::InProcess,
        None,
        None,
        None,
        true,
    )
    .expect("reopen service");
    assert!(reopened.list_vaults().await.expect("list reopened").is_empty());
}
