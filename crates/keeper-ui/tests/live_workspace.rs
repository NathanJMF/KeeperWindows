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

    let group_id = vault
        .create_group(None, "Cloud")
        .expect("create Cloud group");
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
        .list_entries(
            &vault_id_str,
            Some(&fixture.group_id.to_string()),
            Some("github"),
        )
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
    assert!(detail
        .custom_attribute_keys
        .contains(&"Environment".to_owned()));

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
    let forgotten = svc
        .forget_saved_password(&vault_id_str)
        .await
        .expect("forget keyring credential");
    assert!(!forgotten.has_saved_password);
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

    let clip_backend = svc
        .mock_clipboard_backend()
        .expect("mock clipboard backend");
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

    // Verify Windows client setup & upstream KeeperWindows.git metadata defaults, and toggle
    // `update_entry` switch OFF (`false`) so owner review is required for agent edit requests.
    let updated_settings: AccessSettingsDto = svc
        .update_settings(SettingsUpdateDto {
            retention_days: Some(45),
            toggle_review_action: Some(("update_entry".to_owned(), false)),
            ..Default::default()
        })
        .await
        .expect("update settings");
    assert_eq!(updated_settings.retention_days, 45);
    assert!(
        updated_settings
            .review_actions
            .contains(&"update_entry".to_owned()),
        "UI switch OFF must require review (`update_entry` in review_actions)"
    );
    let update_entry_opt = updated_settings
        .action_options
        .iter()
        .find(|o| o.key == "update_entry")
        .expect("update_entry option");
    assert!(!update_entry_opt.enabled);

    // Verify `read_results` switch ON (`true`) enables auto-approve (`review_results == false`),
    // and switching it back OFF (`false`) restores owner review (`review_results == true`).
    let results_on = svc
        .update_settings(SettingsUpdateDto {
            toggle_review_action: Some(("read_results".to_owned(), true)),
            ..Default::default()
        })
        .await
        .expect("enable read_results auto-approve");
    assert!(!results_on.review_results);
    let results_off = svc
        .update_settings(SettingsUpdateDto {
            toggle_review_action: Some(("read_results".to_owned(), false)),
            ..Default::default()
        })
        .await
        .expect("disable read_results auto-approve");
    assert!(results_off.review_results);

    assert!(updated_settings.mcp_command.ends_with("keeper-connect.exe"));
    assert!(updated_settings
        .vscode_mcp_json_snippet
        .contains("\"servers\""));
    assert_eq!(updated_settings.agent_clients.len(), 6);
    assert!(updated_settings
        .agent_clients
        .iter()
        .any(|c| c.key == "antigravity" && c.id == "antigravity"));
    assert_eq!(
        svc.installation_metadata().repository_url,
        DEFAULT_UPSTREAM_REPO
    );
    assert!(is_allowed_navigation_url(
        "https://tauri.localhost/index.html",
        false
    ));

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

    let grants = svc
        .list_grants(Some("claude-code"))
        .await
        .expect("list grants");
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
            dir.path()
                .join("Missing.kdbx")
                .to_string_lossy()
                .into_owned(),
            None,
        )
        .await
        .expect_err("missing db fails");
    assert!(matches!(missing_err, ServiceError::Validation(_)));

    // Adding the real .kdbx derives name when omitted.
    let added = svc
        .add_vault(None, second_vault_path.to_string_lossy().into_owned(), None)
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
    assert!(reopened
        .list_vaults()
        .await
        .expect("list reopened")
        .is_empty());
}

#[tokio::test]
async fn live_desktop_unlock_preserves_manual_pause_and_resumes_when_previously_active() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");

    // Enable resume_on_desktop_unlock.
    svc.update_settings(SettingsUpdateDto {
        resume_on_desktop_unlock: Some(true),
        ..Default::default()
    })
    .await
    .expect("enable resume_on_desktop_unlock");

    // 1. Owner manually pauses Agent Access, locks desktop, then unlocks desktop -> MUST stay paused!
    let paused = svc.set_agent_paused(true).await.expect("manual pause");
    assert!(paused.agent_paused);

    let locked = svc.set_desktop_locked(true).await.expect("lock desktop");
    assert!(locked.desktop_locked);
    assert!(locked.agent_paused);

    let unlocked_still_paused = svc.set_desktop_locked(false).await.expect("unlock desktop");
    assert!(!unlocked_still_paused.desktop_locked);
    assert!(
        unlocked_still_paused.agent_paused,
        "desktop unlock MUST NEVER unpause Agent Access when owner manually paused it"
    );

    // 2. Owner resumes Agent Access, locks desktop (pauses immediately), then unlocks -> auto-resumes!
    let active = svc.set_agent_paused(false).await.expect("resume agent");
    assert!(!active.agent_paused);

    let locked2 = svc.set_desktop_locked(true).await.expect("lock desktop 2");
    assert!(locked2.desktop_locked);
    assert!(locked2.agent_paused);

    let unlocked_resumed = svc
        .set_desktop_locked(false)
        .await
        .expect("unlock desktop 2");
    assert!(!unlocked_resumed.desktop_locked);
    assert!(
        !unlocked_resumed.agent_paused,
        "desktop unlock should resume when resume_on_desktop_unlock is on and owner had not manually paused"
    );
}

#[tokio::test]
async fn live_ambiguous_candidates_require_explicit_selection_and_has_password_is_accurate() {
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("keeper-data");
    let vault_path = dir.path().join("ambig.kdbx");

    let mut vault = KdbxVault::create_new(
        "Ambiguous Vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create KDBX4");
    let group_id = vault.create_group(None, "Services").expect("create group");
    let entry_with_pw = vault
        .create_entry(
            group_id,
            CreateEntryInput {
                title: "Shared API Key".to_owned(),
                username: "prod-user".to_owned(),
                url: "https://prod.example.com".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("ProdSecret!123".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("create entry 1");
    let entry_without_pw = vault
        .create_entry(
            group_id,
            CreateEntryInput {
                title: "Shared API Key".to_owned(),
                username: "note-only-user".to_owned(),
                url: "https://staging.example.com".to_owned(),
                notes: Some("No password set on this entry".to_owned()),
                password: None,
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("create entry 2");
    vault.save_to_new_file(&vault_path).expect("save vault");
    let vault_id = vault.root_uuid();

    let cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");
    svc.register_vault(Some(vault_id), "Ambiguous Vault", vault_path, None)
        .expect("register");
    let vid = vault_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    // Verify `has_password` is true for entry_with_pw and false for entry_without_pw!
    let rows = svc
        .list_entries(&vid, None, None)
        .await
        .expect("list entries");
    let row_pw = rows
        .iter()
        .find(|r| r.id == entry_with_pw.to_string())
        .expect("row with pw");
    let row_no_pw = rows
        .iter()
        .find(|r| r.id == entry_without_pw.to_string())
        .expect("row without pw");
    assert!(row_pw.has_password);
    assert!(!row_no_pw.has_password);

    let detail_pw = svc
        .get_entry_detail(&vid, &entry_with_pw.to_string())
        .await
        .expect("detail pw");
    let detail_no_pw = svc
        .get_entry_detail(&vid, &entry_without_pw.to_string())
        .await
        .expect("detail no pw");
    assert!(detail_pw.has_password);
    assert!(!detail_no_pw.has_password);

    // Submit a label-based request matching BOTH "Shared API Key" entries.
    let resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": AGENT_TOKEN,
                "request": {
                    "identity": "antigravity",
                    "project": "KeeperWindows",
                    "items": [{
                        "label": "Shared API Key",
                        "metadata": true,
                        "username": true
                    }]
                }
            }),
            BrokerRequestContext {
                caller: test_caller(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(resp["status"], "pending");

    let reviews = svc.list_pending_reviews().await.expect("list pending");
    assert_eq!(reviews.len(), 1);
    assert_eq!(reviews[0].resources.len(), 1);
    assert_eq!(reviews[0].resources[0].candidates.len(), 2);
    assert_eq!(
        reviews[0].resources[0].selected_candidate_id, None,
        "ambiguous candidates must NOT auto-select first candidate"
    );

    // Approving without choosing a candidate must fail validation!
    svc.open_review_modal(&reviews[0].request_id)
        .await
        .expect("open modal");
    let missing_choice = svc
        .submit_review_decision(mouse_decision(&reviews[0].request_id, "approve"))
        .await
        .expect_err("ambiguous approval without explicit choice must fail");
    assert!(matches!(missing_choice, ServiceError::Validation(_)));

    // Re-open with a fresh request or choose explicitly on a second grant to verify explicit choice works.
    let chosen_id = reviews[0].resources[0].candidates[0].id.clone();
    let token2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let resp2 = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": token2,
                "request": {
                    "identity": "codex",
                    "project": "KeeperWindows",
                    "items": [{
                        "label": "Shared API Key",
                        "metadata": true,
                        "username": true
                    }]
                }
            }),
            BrokerRequestContext {
                caller: test_caller(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(resp2["status"], "pending");
    let reviews2 = svc.list_pending_reviews().await.expect("list pending 2");
    let second_review = reviews2
        .iter()
        .find(|r| r.identity == "codex")
        .expect("codex review");
    assert_eq!(second_review.resources[0].selected_candidate_id, None);
    svc.open_review_modal(&second_review.request_id)
        .await
        .expect("open modal 2");
    let mut approve2 = mouse_decision(&second_review.request_id, "approve");
    approve2.selected_resource_ids = vec![chosen_id];
    svc.submit_review_decision(approve2)
        .await
        .expect("explicit candidate selection approves cleanly");
}

#[tokio::test]
async fn live_access_display_statuses_and_activity_grouping_cap_and_search() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");
    let vid = fixture.vault_id.to_string();

    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    // 1. Enroll and approve an active grant, then submit a permission change -> "Permission Change Pending".
    let caller = test_caller();
    let enroll = svc
        .broker_service()
        .dispatch(
            json!({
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
                        "uses": ["https"],
                        "origins": ["https://api.github.com/"]
                    }]
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(enroll["status"], "pending");

    let reviews = svc.list_pending_reviews().await.expect("pending");
    let grant_review = &reviews[0];
    svc.open_review_modal(&grant_review.request_id)
        .await
        .expect("open");
    svc.submit_review_decision(mouse_decision(&grant_review.request_id, "approve"))
        .await
        .expect("approve");

    // Rotate credential nonce -> grant displays singular "Credential Changed".
    {
        let mut st = svc.scoped_broker().lock_state();
        st.workspace
            .registry
            .invalidate_entry_credentials(
                fixture.vault_id,
                fixture.entry_id,
                "old",
                "new",
                true,
                false,
            )
            .expect("invalidate credentials");
    }
    let stale_grants = svc.list_grants(None).await.expect("list stale grants");
    assert_eq!(stale_grants[0].display_status, "Credential Changed");

    // Re-approve credentials -> back to "Active".
    let reapproved = svc
        .reapprove_grant_credentials(&stale_grants[0].id)
        .await
        .expect("reapprove");
    assert_eq!(reapproved.display_status, "Active");

    // Submit an extension request -> "Extension Pending".
    let ext_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "extend_access",
                "token": AGENT_TOKEN,
                "days": 14
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(ext_resp["status"], "pending");
    let ext_grants = svc.list_grants(None).await.expect("list ext grants");
    assert_eq!(ext_grants[0].display_status, "Extension Pending");

    // Submit a permission change request -> "Permission Change Pending".
    let ch_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": AGENT_TOKEN,
                "request": {
                    "change_id": Uuid::new_v4(),
                    "mode": "add",
                    "items": [{
                        "vault": fixture.vault_id,
                        "entry": fixture.entry_id,
                        "metadata": true,
                        "username": true,
                        "url": true
                    }]
                }
            }),
            BrokerRequestContext {
                caller,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(ch_resp["status"], "pending");
    let ch_grants = svc.list_grants(None).await.expect("list ch grants");
    assert_eq!(ch_grants[0].display_status, "Permission Change Pending");

    // 2. Seed SQLite ActivityStore with workflow, edit, token, and operation events + >1000 rows
    //    to verify grouping keys, 1,000-row unfiltered cap, and destination/note/detail search!
    let store = ActivityStore::new(fixture.data_dir.join("activity.sqlite"));
    let tok_id = stale_grants[0].id.clone();
    let wf_id = Uuid::new_v4().to_string();
    let edit_id = Uuid::new_v4().to_string();
    let entry_id_str = fixture.entry_id.to_string();

    let op_ctx = Attribution {
        model: Some("claude-opus".to_owned()),
        chat: Some("Deploy".to_owned()),
        chat_id: Some("chat-1".to_owned()),
        note: Some("unique-release-note-xyz".to_owned()),
    };
    let op_event = store
        .begin(keeper_policy::BeginActivity {
            context: &op_ctx,
            action: "Use password · HTTPS Bearer Token",
            destination: Some("https://api.github.com/releases"),
            entry: Some(&entry_id_str),
            vault: Some("Work Vault"),
            vault_id: Some(&vid),
            token: Some(&tok_id),
            agent: Some("claude-code"),
            project: Some("KeeperWindows"),
            entry_title: Some("GitHub Release Token"),
            ..Default::default()
        })
        .expect("begin op");
    store
        .finish(
            op_event,
            keeper_policy::FinishActivity {
                outcome: "Succeeded",
                detail: Some("unique-detail-ok-777"),
                ..Default::default()
            },
        )
        .expect("finish op");

    let wf_event = store
        .begin(keeper_policy::BeginActivity {
            action: "Run workflow",
            agent: Some("claude-code"),
            token: Some(&tok_id),
            workflow_id: Some(&wf_id),
            workflow_step: Some("step-1"),
            ..Default::default()
        })
        .expect("begin workflow");
    store
        .finish(
            wf_event,
            keeper_policy::FinishActivity {
                outcome: "Succeeded",
                ..Default::default()
            },
        )
        .expect("finish workflow");

    store
        .begin(keeper_policy::BeginActivity {
            action: "Request edit · Update Entry",
            agent: Some("claude-code"),
            token: Some(&tok_id),
            edit_request_id: Some(&edit_id),
            ..Default::default()
        })
        .expect("begin edit");

    // Verify grouping keys!
    let dest_match = svc
        .list_activity(&ActivityFilter {
            action: Some("api.github.com/releases".to_owned()),
            ..Default::default()
        })
        .await
        .expect("filter by destination");
    assert_eq!(dest_match.len(), 1);
    assert_eq!(
        dest_match[0].group_key,
        format!(
            "operation:{tok_id}:Use password · HTTPS Bearer Token:{vid}:{}:https://api.github.com/releases",
            fixture.entry_id
        )
    );

    let note_match = svc
        .list_activity(&ActivityFilter {
            action: Some("unique-release-note-xyz".to_owned()),
            ..Default::default()
        })
        .await
        .expect("filter by note");
    assert_eq!(note_match.len(), 1);

    let detail_match = svc
        .list_activity(&ActivityFilter {
            outcome: Some("unique-detail-ok-777".to_owned()),
            ..Default::default()
        })
        .await
        .expect("filter by detail");
    assert_eq!(detail_match.len(), 1);

    let all_rows = svc
        .list_activity(&ActivityFilter::default())
        .await
        .expect("list all");
    let wf_row = all_rows
        .iter()
        .find(|r| r.action == "Run workflow")
        .expect("workflow row");
    assert_eq!(wf_row.group_key, format!("workflow:{tok_id}:{wf_id}"));
    assert_eq!(wf_row.group_title, "Workflow");

    let edit_row = all_rows
        .iter()
        .find(|r| r.edit_request_id.as_deref() == Some(edit_id.as_str()))
        .expect("edit row");
    assert_eq!(edit_row.group_key, format!("edit:{tok_id}:{edit_id}"));
    assert_eq!(edit_row.group_title, "Update Entry");

    let token_row = all_rows
        .iter()
        .find(|r| r.action == "Request token")
        .expect("token row");
    assert_eq!(token_row.group_key, format!("token:{tok_id}"));
    assert_eq!(token_row.group_title, "Access token");

    // Insert 1,010 additional rows -> unfiltered query caps at 1,000, filtered query finds older row!
    for i in 0..1_010 {
        let bulk_ctx = Attribution {
            chat_id: Some("chat-bulk".to_owned()),
            note: Some(format!("bulk-row-{i}")),
            ..Default::default()
        };
        let id = store
            .begin(keeper_policy::BeginActivity {
                context: &bulk_ctx,
                action: "Discover resources",
                ..Default::default()
            })
            .expect("begin bulk");
        store
            .finish(
                id,
                keeper_policy::FinishActivity {
                    outcome: "Succeeded",
                    ..Default::default()
                },
            )
            .expect("finish bulk");
    }
    let capped = svc
        .list_activity(&ActivityFilter::default())
        .await
        .expect("capped unfiltered");
    assert_eq!(capped.len(), 1_000);

    // Older row beyond the 1,000 cap is STILL found when a filter is supplied!
    let found_older = svc
        .list_activity(&ActivityFilter {
            action: Some("unique-release-note-xyz".to_owned()),
            ..Default::default()
        })
        .await
        .expect("filtered beyond cap");
    assert_eq!(found_older.len(), 1);
}

#[tokio::test]
async fn owner_vault_entry_and_group_crud_persists_to_kdbx() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");
    let vid = fixture.vault_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");

    // 1. Create group
    let created_group = svc
        .create_group(keeper_ui::CreateGroupInput {
            vault_id: vid.clone(),
            parent_id: None,
            name: "Owner Created Folder".to_owned(),
        })
        .await
        .expect("create group");
    assert_eq!(created_group.name, "Owner Created Folder");

    // 2. Create entry with generated password inside new folder
    let created = svc
        .create_entry(keeper_ui::CreateEntryInput {
            vault_id: vid.clone(),
            group_id: created_group.id.clone(),
            title: "Owner Service Credential".to_owned(),
            username: "owner-svc".to_owned(),
            url: "https://svc.internal.example".to_owned(),
            notes: "Created via desktop UI".to_owned(),
            password: None,
            generate_password: true,
        })
        .await
        .expect("create entry");
    assert_eq!(created.title, "Owner Service Credential");
    assert_eq!(created.username, "owner-svc");
    assert!(created.has_password);

    // 3. Update entry title + rotate password
    let updated = svc
        .update_entry(keeper_ui::UpdateEntryInput {
            vault_id: vid.clone(),
            entry_id: created.id.clone(),
            group_id: Some(created_group.id.clone()),
            title: Some("Owner Service Credential v2".to_owned()),
            username: Some("owner-svc-v2".to_owned()),
            url: Some("https://svc2.internal.example".to_owned()),
            notes: Some("Updated notes".to_owned()),
            password: Some(keeper_ui::SecretInput::new("Manual!Pass#987")),
            generate_password: false,
        })
        .await
        .expect("update entry");
    assert_eq!(updated.title, "Owner Service Credential v2");
    assert_eq!(updated.username, "owner-svc-v2");
    assert!(updated.has_password);

    // 4. Verify persisted on disk by reopening the KDBX file directly!
    let reopened_kdbx = KdbxVault::open_with_optional_key(
        &fixture.vault_path,
        Some(Zeroizing::new(MASTER_PW.to_owned())),
        None,
        true,
    )
    .expect("reopen persisted kdbx");
    let entry_uuid = Uuid::parse_str(&updated.id).expect("uuid");
    let secret = reopened_kdbx
        .entry_password(entry_uuid)
        .expect("read persisted password");
    assert_eq!(secret.as_str(), "Manual!Pass#987");

    // 5. Delete entry and group
    svc.delete_entry(&vid, &updated.id)
        .await
        .expect("delete entry");
    let remaining = svc.list_entries(&vid, None, None).await.expect("list");
    assert!(!remaining.iter().any(|e| e.id == updated.id));

    svc.delete_group(&vid, &created_group.id)
        .await
        .expect("delete group");
}

#[tokio::test]
async fn all_auto_approve_settings_enabled_produces_zero_popups() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");
    let vid = fixture.vault_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    // Turn ON every auto-approve toggle via the exact same `update_settings` path as SettingsModal.
    let current = svc.get_settings().await.expect("get settings");
    svc.update_settings(SettingsUpdateDto {
        request_popups: Some(true),
        review_usage: Some(false),
        token_auto_approval_acknowledged: Some(true),
        ..Default::default()
    })
    .await
    .expect("enable master + acknowledge");
    for opt in &current.action_options {
        svc.update_settings(SettingsUpdateDto {
            toggle_review_action: Some((opt.key.clone(), true)),
            ..Default::default()
        })
        .await
        .expect("enable action auto-approve");
    }
    for opt in &current.guest_options {
        svc.update_settings(SettingsUpdateDto {
            toggle_guest_action: Some((opt.key.clone(), true)),
            ..Default::default()
        })
        .await
        .expect("enable guest auto-approve");
    }
    for opt in &current.scoped_options {
        svc.update_settings(SettingsUpdateDto {
            toggle_scoped_action: Some((opt.key.clone(), true)),
            ..Default::default()
        })
        .await
        .expect("enable scoped auto-approve");
    }
    for key in keeper_ui::TOKEN_DANGER_KEYS {
        svc.update_settings(SettingsUpdateDto {
            toggle_token_danger: Some((key.to_owned(), true)),
            ..Default::default()
        })
        .await
        .expect("enable token danger auto-approve");
    }

    let updated_settings = svc.get_settings().await.expect("reload settings");
    assert!(!updated_settings.review_usage);
    assert!(updated_settings.action_options.iter().all(|o| o.enabled));
    assert!(updated_settings.guest_options.iter().all(|o| o.enabled));
    assert!(updated_settings
        .scoped_options
        .iter()
        .all(|o| o.enabled && o.available));
    assert!(updated_settings.token_auto_approval_acknowledged);
    assert!(updated_settings
        .token_danger_options
        .iter()
        .all(|o| o.enabled));

    let caller = CallerIdentity {
        uid: 1000,
        os_sid: Some("S-1-5-21-1000-2000-3000-1001".to_owned()),
    };
    let bearer = "a".repeat(64);
    let entry_id = fixture.entry_id.to_string();

    // 1. Request new token with credential uses -> auto-approved, zero pending reviews!
    let enroll_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "request_access",
                "token": bearer,
                "request": {
                    "identity": "auto-agent",
                    "project": "KeeperWindows",
                    "items": [{
                        "vault": vid,
                        "entry": entry_id,
                        "metadata": true,
                        "username": true,
                        "uses": ["https", "https_results", "ssh_exec"],
                        "origins": ["https://api.github.com", "ssh://bastion.internal:22"]
                    }]
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(enroll_resp["status"], "active");
    assert!(svc
        .list_pending_reviews()
        .await
        .expect("pending")
        .is_empty());

    // 2. Permission change (add mode) -> auto-approved, zero pending reviews!
    let change_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "request_access",
                "token": bearer,
                "request": {
                    "mode": "add",
                    "change_id": Uuid::new_v4().to_string(),
                    "items": [{
                        "vault": vid,
                        "entry": entry_id,
                        "metadata": true,
                        "url": true,
                        "notes": true
                    }]
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(change_resp["status"], "active", "change_resp={change_resp}");
    assert!(svc
        .list_pending_reviews()
        .await
        .expect("pending")
        .is_empty());

    // 3. Extend access beyond default lifespan (30 days > default 3 days) -> auto-approved!
    let extend_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "extend_access",
                "token": bearer,
                "days": 30,
                "extension_id": Uuid::new_v4().to_string()
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(extend_resp["status"], "active", "extend_resp={extend_resp}");
    assert!(svc
        .list_pending_reviews()
        .await
        .expect("pending")
        .is_empty());

    // 4. List vaults & list entries -> auto-approved, zero pending reviews!
    let vaults_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "list_vaults",
                "token": bearer
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(vaults_resp["vaults"].as_array().map(Vec::len), Some(1));

    let entries_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "list_entries",
                "token": bearer,
                "vault": vid,
                "fields": ["username", "url"]
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(entries_resp["entries"].as_array().map(Vec::len), Some(1));

    // 5. Unscoped vault edit (create_entry with generate_password) -> auto-applied, zero pending reviews!
    let edit_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "request_edit",
                "token": bearer,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "create_entry",
                    "vault": vid,
                    "parent": fixture.group_id.to_string(),
                    "fields": {
                        "title": "Auto-Approved Agent Entry",
                        "username": "bot"
                    },
                    "password_source": "generate"
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(edit_resp["status"], "applied", "edit_resp={edit_resp}");
    assert!(svc
        .list_pending_reviews()
        .await
        .expect("pending")
        .is_empty());
}

#[tokio::test]
async fn live_agent_vault_edits_notify_ui_subscribers_and_update_views_immediately() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");
    let vid = fixture.vault_id.to_string();

    svc.register_vault(
        Some(fixture.vault_id),
        "Passwords",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    // Enable auto-approve for tokens and unscoped/scoped edits (matching the reported workflow
    // where approved agent edits apply immediately without queueing a review modal).
    svc.update_settings(SettingsUpdateDto {
        review_usage: Some(false),
        token_auto_approval_acknowledged: Some(true),
        ..Default::default()
    })
    .await
    .expect("enable auto-approve");
    for key in ["auto_approve_tokens", "auto_approve_unscoped_edits"] {
        svc.update_settings(SettingsUpdateDto {
            toggle_token_danger: Some((key.to_owned(), true)),
            ..Default::default()
        })
        .await
        .expect("enable token danger auto-approve");
    }
    let current_settings = svc.get_settings().await.expect("get settings");
    for opt in &current_settings.scoped_options {
        svc.update_settings(SettingsUpdateDto {
            toggle_scoped_action: Some((opt.key.clone(), true)),
            ..Default::default()
        })
        .await
        .expect("enable scoped auto-approve");
    }

    let caller = test_caller();
    let bearer = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let enroll = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": bearer,
                "request": {
                    "identity": "builder-agent",
                    "project": "BuilderHubDojo",
                    "items": [{
                        "vault": vid,
                        "entry": fixture.entry_id.to_string(),
                        "metadata": true,
                        "edits": ["update_entry", "move_entry", "recycle_entry", "replace_password"]
                    }]
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(enroll["status"], "active", "enroll={enroll}");

    let mut change_rx = svc
        .subscribe_state_changes()
        .expect("LiveWorkspaceService exposes change receiver");
    let _ = *change_rx.borrow_and_update();

    let status_before = svc.get_status().await.expect("status before");
    let rev_before = svc.state_revision();

    // Read-only discover must NOT spuriously bump state_revision.
    let discover_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "discover",
                "token": bearer
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert!(
        discover_resp.get("error").is_none(),
        "discover={discover_resp}"
    );
    assert_eq!(svc.state_revision(), rev_before);
    assert!(!change_rx.has_changed().expect("watch open"));

    // 1. Agent creates group "Ronin Games" under Root.
    let create_group_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_edit",
                "token": bearer,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "create_group",
                    "vault": vid,
                    "parent": fixture.vault_id.to_string(),
                    "fields": {
                        "name": "Ronin Games"
                    }
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        create_group_resp["status"], "applied",
        "create_group_resp={create_group_resp}"
    );
    let ronin_group_id = create_group_resp["result"]
        .as_str()
        .expect("new group id")
        .to_owned();

    // Status counters did NOT change (still 0 pending, same active token count), yet
    // state_revision MUST advance and wake subscribe_state_changes() immediately!
    let status_after_group = svc.get_status().await.expect("status after group");
    assert_eq!(
        status_after_group.pending_count,
        status_before.pending_count
    );
    assert_eq!(
        status_after_group.active_token_count,
        status_before.active_token_count
    );
    assert!(change_rx
        .has_changed()
        .expect("watch changed after create_group"));
    let rev_after_group = *change_rx.borrow_and_update();
    assert!(rev_after_group > rev_before);

    let groups = svc.list_groups(&vid).await.expect("list groups");
    assert!(
        groups
            .iter()
            .any(|g| g.id == ronin_group_id && g.name == "Ronin Games"),
        "list_groups should immediately show Ronin Games: {groups:?}"
    );

    // 2. Agent moves entry into "Ronin Games".
    let move_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_edit",
                "token": bearer,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "move_entry",
                    "vault": vid,
                    "entry": fixture.entry_id.to_string(),
                    "parent": ronin_group_id
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(move_resp["status"], "applied", "move_resp={move_resp}");
    assert!(change_rx
        .has_changed()
        .expect("watch changed after move_entry"));
    let rev_after_move = *change_rx.borrow_and_update();
    assert!(rev_after_move > rev_after_group);

    let moved_entries = svc
        .list_entries(&vid, Some(&ronin_group_id), None)
        .await
        .expect("list entries in Ronin Games");
    assert_eq!(moved_entries.len(), 1);
    assert_eq!(moved_entries[0].id, fixture.entry_id.to_string());
    assert_eq!(moved_entries[0].group_path, vec!["Ronin Games".to_owned()]);

    // 3. Agent renames entry title via update_entry.
    let update_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_edit",
                "token": bearer,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "update_entry",
                    "vault": vid,
                    "entry": fixture.entry_id.to_string(),
                    "fields": {
                        "title": "Ronin Studio Cloud Key"
                    }
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        update_resp["status"], "applied",
        "update_resp={update_resp}"
    );
    assert!(change_rx
        .has_changed()
        .expect("watch changed after update_entry"));
    let rev_after_update = *change_rx.borrow_and_update();
    assert!(rev_after_update > rev_after_move);

    let detail = svc
        .get_entry_detail(&vid, &fixture.entry_id.to_string())
        .await
        .expect("get updated detail");
    assert_eq!(detail.title, "Ronin Studio Cloud Key");
    assert_eq!(detail.group_path, vec!["Ronin Games".to_owned()]);

    // 4. Agent renames group via rename_group.
    let rename_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_edit",
                "token": bearer,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "rename_group",
                    "vault": vid,
                    "group": ronin_group_id,
                    "fields": {
                        "name": "Ronin Studios"
                    }
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        rename_resp["status"], "applied",
        "rename_resp={rename_resp}"
    );
    assert!(change_rx
        .has_changed()
        .expect("watch changed after rename_group"));
    let rev_after_rename = *change_rx.borrow_and_update();
    assert!(rev_after_rename > rev_after_update);

    let renamed_groups = svc.list_groups(&vid).await.expect("list renamed groups");
    assert!(
        renamed_groups
            .iter()
            .any(|g| g.id == ronin_group_id && g.name == "Ronin Studios"),
        "list_groups should reflect renamed folder: {renamed_groups:?}"
    );
}
