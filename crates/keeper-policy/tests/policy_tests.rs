use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use keeper_core::protocol::ErrorCode;
use keeper_core::usage::{CredentialUse, EditOperation, EditRequest, PasswordSource};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use uuid::Uuid;

use keeper_policy::{
    verifier, write_private_json, AccessSettings, AccessStore, ActionType, ActivityQueryFilter,
    ActivityStore, Approval, ApprovalOutcome, ApprovalQueue, Attribution, AutoApprovalTarget,
    BeginActivity, ChangeMode, ClaimOutcome, DesktopNotificationsStore, DiscoveryCatalog,
    DiscoveryEntry, DiscoveryGroup, EditPolicy, EnrollRequest, ExtensionStatus, FinishActivity,
    GrantStatus, GrantStore, Item, PolicyError, RecycleBinInfo, SavedAction, Scope,
    UnlockedEntrySnapshot, UnlockedVaultSnapshot, VaultTarget, Workspace, WorkspaceRegistry,
    APPROVAL_TIMEOUT_DURATION, CREDENTIAL_REVIEW_ACTIONS, DEFAULT_RETENTION_DAYS,
    DEFAULT_TOKEN_LIFESPAN_DAYS, ENTRY_EDITS, GROUP_EDITS, MAX_ITEMS, TOKEN_AUTO_APPROVAL_OPTIONS,
    WRITE_RECEIPTS_PER_TOKEN,
};

fn test_credential(seed: u8) -> (String, String) {
    let raw = [seed; 32];
    let cred = hex::encode(raw);
    let ver = hex::encode(Sha256::digest(raw));
    (cred, ver)
}

fn setup_workspace_with_vault(
    dir: &std::path::Path,
) -> (Workspace, ActivityStore, Uuid, Uuid, Uuid, Uuid, Uuid) {
    let mut workspace = Workspace::open(dir).unwrap();
    workspace.pause(false, true).unwrap();

    let activity = ActivityStore::new(dir.join("activity.sqlite"));
    activity.recover(DEFAULT_RETENTION_DAYS).unwrap();

    let vault_id = Uuid::new_v4();
    let root_id = Uuid::new_v4();
    let group_a = Uuid::new_v4();
    let group_b = Uuid::new_v4();
    let entry_1 = Uuid::new_v4();

    let reg = keeper_policy::Registration {
        id: vault_id,
        name: "Primary Vault".to_owned(),
        target: VaultTarget {
            database: dir.join("primary.kdbx"),
            key_file: None,
        },
        identity: Some(vault_id),
        item: Some("cred-item-1".to_owned()),
        bindings: Vec::new(),
        fingerprint: Some("a".repeat(64)),
        credential_epoch: None,
        credential_nonces: BTreeMap::new(),
    };
    workspace.registry.upsert(reg).unwrap();

    let groups = vec![
        DiscoveryGroup {
            id: root_id,
            name: "Root".to_owned(),
            parent: None,
        },
        DiscoveryGroup {
            id: group_a,
            name: "Infra".to_owned(),
            parent: Some(root_id),
        },
        DiscoveryGroup {
            id: group_b,
            name: "ProdDB".to_owned(),
            parent: Some(group_a),
        },
    ];
    let entries = vec![UnlockedEntrySnapshot {
        id: entry_1,
        title: "GitHub API".to_owned(),
        group: group_b,
        group_path: vec!["Infra".to_owned(), "ProdDB".to_owned()],
        username: "octocat".to_owned(),
        url: "https://api.github.com".to_owned(),
        has_totp: true,
        custom_attribute_keys: vec!["org".to_owned()],
        attachments: vec!["id_ed25519".to_owned()],
        created: Some(1_700_000_000),
        modified: Some(1_700_000_100),
    }];
    let snap = UnlockedVaultSnapshot::new(
        groups,
        entries,
        Some(RecycleBinInfo {
            enabled: true,
            path: vec!["Root".to_owned(), "Recycle Bin".to_owned()],
        }),
    );
    workspace.set_unlocked_session(vault_id, snap);

    (
        workspace, activity, vault_id, root_id, group_a, group_b, entry_1,
    )
}

#[test]
fn settings_defaults_legacy_expansion_danger_gate_and_prerequisites() {
    let dir = tempdir().unwrap();
    let access_path = dir.path().join("access.json");
    let store = AccessStore::new(&access_path);

    // Defaults when file is absent.
    let defaults = store.read().unwrap();
    assert!(defaults.agent_paused);
    assert!(!defaults.review_usage);
    assert!(defaults.review_actions.is_empty());
    assert!(defaults.review_results);
    assert!(!defaults.token_auto_approval_acknowledged);
    assert!(!defaults.any_token_auto_approval_enabled());
    assert_eq!(defaults.token_lifespan_days, DEFAULT_TOKEN_LIFESPAN_DAYS);
    assert_eq!(defaults.token_lifespan_days, 3);
    assert_eq!(defaults.retention_days, DEFAULT_RETENTION_DAYS);
    assert_eq!(defaults.retention_days, 30);
    assert!(defaults.start_unlocked);
    assert!(!defaults.unlock_on_desktop_unlock);
    assert!(!defaults.resume_on_desktop_unlock);
    assert!(defaults.requires_review("read_results"));

    // Legacy "use_password" expands on read into all 6 CREDENTIAL_REVIEW_ACTIONS,
    // and omitted review_results defaults to true (never auto-enabled).
    fs::write(
        &access_path,
        r#"{
            "mode": "Review all",
            "retention_days": 30,
            "review_actions": ["use_password", "list_vaults"],
            "vaults": {}
        }"#,
    )
    .unwrap();
    let expanded = store.read().unwrap();
    assert!(expanded.review_results);
    assert!(expanded.review_actions.contains("list_vaults"));
    for cred_action in CREDENTIAL_REVIEW_ACTIONS {
        assert!(
            expanded.review_actions.contains(cred_action),
            "missing expanded action {cred_action}"
        );
    }
    assert!(!expanded.review_actions.contains("use_password"));

    // Writing strips "read_results" from review_actions while persisting review_results bool.
    let mut to_save = expanded;
    to_save.set_review_action("read_results", false).unwrap();
    to_save.review_actions.insert("read_results".to_owned());
    store.write(&to_save).unwrap();
    let raw_saved = fs::read_to_string(&access_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw_saved).unwrap();
    let arr = parsed["review_actions"].as_array().unwrap();
    assert!(!arr.iter().any(|v| v == "read_results"));
    assert_eq!(parsed["review_results"], false);

    // Danger gate: cannot enable any of the 9 options without acknowledgement;
    // toggling off resets all 9 TOKEN_AUTO_APPROVAL_OPTIONS to false.
    let mut gated = AccessSettings::default();
    assert!(gated
        .set_token_auto_approval("auto_approve_tokens", true)
        .is_err());
    assert!(!gated.set_token_auto_approval_acknowledged(true));
    assert!(!gated.any_token_auto_approval_enabled());
    for key in TOKEN_AUTO_APPROVAL_OPTIONS {
        gated.set_token_auto_approval(key, true).unwrap();
        assert!(gated.token_auto_approval_enabled(key));
    }
    assert!(gated.set_token_auto_approval_acknowledged(false));
    assert!(!gated.token_auto_approval_acknowledged);
    assert!(!gated.any_token_auto_approval_enabled());
    for key in TOKEN_AUTO_APPROVAL_OPTIONS {
        assert_eq!(gated.get_token_auto_approval_flag(key), Some(false));
        assert!(!gated.token_auto_approval_enabled(key));
    }

    // Scoped auto-approval transport prerequisites (fresh workspace defaults).
    let fresh_dir = dir.path().join("ws_fresh");
    let mut ws = Workspace::open(&fresh_dir).unwrap();
    ws.set_scoped_auto_approval("tls_first_pin", true).unwrap();
    ws.set_scoped_auto_approval("ssh_first_pin", true).unwrap();
    ws.set_scoped_auto_approval("ssh_reuse", true).unwrap();
    ws.set_scoped_auto_approval("https_write_once", true)
        .unwrap();
    ws.set_scoped_auto_approval("workflow", true).unwrap();

    // use_https requires review blocks tls_first_pin; read_results starts ON (true) so https_write_once is blocked.
    ws.set_review_action("use_https", true).unwrap();
    assert!(!ws.scoped_auto_approval_available("tls_first_pin"));
    assert!(!ws.scoped_auto_approval_enabled("tls_first_pin"));
    assert!(!ws.scoped_auto_approval_available("https_write_once"));
    assert!(ws.scoped_auto_approval_enabled("ssh_first_pin"));
    assert!(ws.scoped_auto_approval_enabled("ssh_reuse"));

    // Turning off use_https review enables tls_first_pin, still blocks https_write_once until read_results=false.
    ws.set_review_action("use_https", false).unwrap();
    assert!(ws.scoped_auto_approval_enabled("tls_first_pin"));
    assert!(!ws.scoped_auto_approval_available("https_write_once"));
    assert!(!ws.scoped_auto_approval_enabled("workflow"));

    ws.set_review_action("read_results", false).unwrap();
    assert!(ws.scoped_auto_approval_enabled("https_write_once"));
    assert!(ws.scoped_auto_approval_enabled("workflow"));

    // SSH pin needs at least one of use_ssh or use_ssh_sftp not requiring review.
    ws.set_review_action("use_ssh", true).unwrap();
    assert!(ws.scoped_auto_approval_available("ssh_first_pin"));
    ws.set_review_action("use_ssh_sftp", true).unwrap();
    assert!(!ws.scoped_auto_approval_available("ssh_first_pin"));
    assert!(ws.scoped_auto_approval_available("ssh_reuse"));

    // review_usage overrides EVERYTHING.
    ws.set_review_usage(true).unwrap();
    assert!(!ws.scoped_auto_approval_enabled("ssh_reuse"));
    assert!(!ws.scoped_auto_approval_enabled("https_write_once"));
    assert!(!ws.scoped_auto_approval_enabled("tls_first_pin"));

    // Desktop notifications store defaults true & roundtrips.
    let notif = DesktopNotificationsStore::new(dir.path().join("desktop-notifications.json"));
    assert!(notif.read().unwrap());
    notif.write(false).unwrap();
    assert!(!notif.read().unwrap());

    // write_private_json atomicity & Unix 0o600 permissions & no leftover .tmp files.
    let priv_path = dir.path().join("private.json");
    write_private_json(&priv_path, &serde_json::json!({"ok": 1})).unwrap();
    write_private_json(&priv_path, &serde_json::json!({"ok": 2})).unwrap();
    let entries: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!entries.iter().any(|n| n.ends_with(".tmp")));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn sqlite_wal_schema_recovery_pruning_and_512_receipt_cap() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("activity.sqlite");
    let store = ActivityStore::new(&db_path);
    store.recover(30).unwrap();

    // Verify PRAGMAs, exact 5 tables, exact 27 columns on activity, and indexes.
    {
        let conn: Connection = store.open_connection().unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        let fk: i64 = conn
            .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fk, 1);
        let timeout: i64 = conn
            .query_row("PRAGMA busy_timeout;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(timeout, 250);

        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap();
        let tables: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            tables,
            vec![
                "activity",
                "edit_requests",
                "reviewed_workflows",
                "sessions",
                "write_receipts"
            ]
        );

        let mut col_stmt = conn.prepare("PRAGMA table_info(activity)").unwrap();
        let activity_cols: Vec<String> = col_stmt
            .query_map([], |r| r.get(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(activity_cols.len(), 27);

        let mut idx_stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='index' ORDER BY name")
            .unwrap();
        let indexes: Vec<String> = idx_stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(indexes.iter().any(|n| n == "activity_requested"));
        assert!(indexes.iter().any(|n| n == "edit_requests_status"));
    }

    let now = 2_000_000_000.0;
    let old = now - 35.0 * 86_400.0;
    let attr = Attribution {
        model: Some("claude-opus".to_owned()),
        chat: Some("session".to_owned()),
        chat_id: Some("chat-1".to_owned()),
        note: Some("testing".to_owned()),
    };

    // Uncompleted Dispatching vs Pending, old completed row, and NULL os_sid uniqueness.
    let ev_dispatching = store
        .begin_at(
            BeginActivity {
                uid: 1000,
                os_sid: Some("S-1-5-21-100"),
                context: &attr,
                action: "Use password",
                ..Default::default()
            },
            now - 10.0,
        )
        .unwrap();
    store.authorize(ev_dispatching, "Approved once").unwrap();
    store.dispatched(ev_dispatching).unwrap();

    let ev_pending = store
        .begin_at(
            BeginActivity {
                uid: 1000,
                os_sid: Some("S-1-5-21-100"),
                context: &attr,
                action: "List entries",
                ..Default::default()
            },
            now - 5.0,
        )
        .unwrap();

    let ev_old = store
        .begin_at(
            BeginActivity {
                uid: 9999,
                os_sid: None,
                context: &Attribution::default(),
                action: "Old event",
                ..Default::default()
            },
            old,
        )
        .unwrap();
    store
        .finish(
            ev_old,
            FinishActivity {
                outcome: "Succeeded",
                detail: Some("\x1b[31merr\x1b[0m\tmsg"),
                ..Default::default()
            },
        )
        .unwrap();

    // Seed write_receipts (pending & dispatching) + edit_requests (applying, dispatched, old applied).
    assert_eq!(
        store
            .claim_write("tok-1", "rcpt-pending", 1, "v", "e", "rev", "dig-1", None)
            .unwrap(),
        ClaimOutcome::Claimed
    );
    assert_eq!(
        store
            .claim_write("tok-1", "rcpt-disp", 1, "v", "e", "rev", "dig-2", None)
            .unwrap(),
        ClaimOutcome::Claimed
    );
    store
        .advance_write("tok-1", "rcpt-disp", "pending", "dispatching", None, None)
        .unwrap();

    store
        .insert_edit_request(
            "tok-1",
            "edit-applying",
            1,
            "dig-a",
            br#"{"id":"edit-applying"}"#,
            br#"{"note":"secret"}"#,
            now - 10.0,
            "agent-1",
            "proj-1",
        )
        .unwrap();
    store
        .transition_edit_request("tok-1", "edit-applying", "pending", "applying", None)
        .unwrap();

    store
        .insert_edit_request(
            "tok-1",
            "edit-disp",
            1,
            "dig-d",
            br#"{"id":"edit-disp"}"#,
            br#"{"note":"secret2"}"#,
            now - 10.0,
            "agent-1",
            "proj-1",
        )
        .unwrap();
    store
        .transition_edit_request("tok-1", "edit-disp", "pending", "applying", None)
        .unwrap();
    store
        .transition_edit_request("tok-1", "edit-disp", "applying", "dispatched", None)
        .unwrap();

    store
        .insert_edit_request(
            "tok-1",
            "edit-old",
            1,
            "dig-old-preserve",
            br#"{"id":"edit-old"}"#,
            br#"{"note":"old"}"#,
            old,
            "agent-old",
            "proj-old",
        )
        .unwrap();
    store
        .transition_edit_request("tok-1", "edit-old", "pending", "applying", None)
        .unwrap();
    store
        .transition_edit_request("tok-1", "edit-old", "applying", "applied", Some("new-id"))
        .unwrap();

    let summary = store.recover_at(30, now).unwrap();
    assert_eq!(summary.recovered_activity_interrupted, 1);
    assert_eq!(summary.recovered_activity_revoked, 1);
    assert_eq!(summary.recovered_receipts_not_sent, 1);
    assert_eq!(summary.recovered_receipts_uncertain, 1);
    assert_eq!(summary.recovered_edits_stale, 1);
    assert_eq!(summary.recovered_edits_interrupted, 1);
    assert_eq!(summary.pruned_activity, 1);
    assert_eq!(summary.pruned_sessions, 1);
    assert_eq!(summary.scrubbed_edit_requests, 1);

    let rows = store.rows(&ActivityQueryFilter::default()).unwrap();
    assert_eq!(rows.len(), 2);
    let r_disp = rows.iter().find(|r| r.id == ev_dispatching).unwrap();
    assert_eq!(r_disp.outcome, "Interrupted · outcome unknown");
    assert_eq!(r_disp.os_sid.as_deref(), Some("S-1-5-21-100"));
    let r_pend = rows.iter().find(|r| r.id == ev_pending).unwrap();
    assert_eq!(r_pend.outcome, "Revoked");

    assert_eq!(
        store
            .write_receipt("tok-1", "rcpt-pending")
            .unwrap()
            .unwrap()
            .stage,
        "not_sent"
    );
    assert_eq!(
        store
            .write_receipt("tok-1", "rcpt-disp")
            .unwrap()
            .unwrap()
            .stage,
        "uncertain"
    );

    let applying_row = store
        .get_edit_request("tok-1", "edit-applying")
        .unwrap()
        .unwrap();
    assert_eq!(applying_row.status, "stale");
    assert!(applying_row.payload.is_none());
    assert!(applying_row.context.is_none());

    let disp_row = store
        .get_edit_request("tok-1", "edit-disp")
        .unwrap()
        .unwrap();
    assert_eq!(disp_row.status, "interrupted");
    assert!(disp_row.payload.is_none());
    assert!(disp_row.context.is_none());

    // Pruned old edit_requests scrubs identity/project/blobs while preserving digest & status!
    let old_row = store
        .get_edit_request("tok-1", "edit-old")
        .unwrap()
        .unwrap();
    assert_eq!(old_row.status, "applied");
    assert_eq!(old_row.digest, "dig-old-preserve");
    assert!(old_row.identity.is_empty());
    assert!(old_row.project.is_empty());
    assert!(old_row.payload.is_none());
    assert!(old_row.context.is_none());

    // 512 write_receipts cap per token.
    for idx in 0..WRITE_RECEIPTS_PER_TOKEN {
        let id = format!("r-{idx:04}");
        let res = store
            .claim_write("tok-cap", &id, 1, "v", "e", "rev", "dig", None)
            .unwrap();
        assert_eq!(res, ClaimOutcome::Claimed);
    }
    assert_eq!(
        store
            .claim_write("tok-cap", "r-overflow", 1, "v", "e", "rev", "dig", None)
            .unwrap(),
        ClaimOutcome::Rejected(ErrorCode::ReceiptLimit)
    );
    assert_eq!(
        store
            .claim_write("tok-cap", "r-0000", 1, "v", "e", "rev", "different", None)
            .unwrap(),
        ClaimOutcome::Rejected(ErrorCode::ReceiptConflict)
    );
    assert_eq!(
        store
            .claim_write("tok-cap", "r-0000", 1, "v", "e", "rev", "dig", None)
            .unwrap(),
        ClaimOutcome::Rejected(ErrorCode::ReceiptExists)
    );
    // Marking r-0000 failed lets it be retried even while at 512 capacity!
    store
        .advance_write("tok-cap", "r-0000", "pending", "failed", Some(500), None)
        .unwrap();
    assert_eq!(
        store
            .claim_write("tok-cap", "r-0000", 2, "v", "e", "rev", "dig", None)
            .unwrap(),
        ClaimOutcome::Claimed
    );
}

#[test]
fn grants_additive_merge_revocation_gen_pins_expiry_extend_release_and_auto_approve() {
    let dir = tempdir().unwrap();
    let (mut ws, activity, vault_id, _root_id, group_a, _group_b, entry_1) =
        setup_workspace_with_vault(dir.path());
    let entry_2 = Uuid::new_v4();
    // Add second entry so we can test mode: "add" up to 32 items and release_entry.
    let mut snap = ws.session(vault_id).unwrap().clone();
    snap.entries.push(UnlockedEntrySnapshot {
        id: entry_2,
        title: "SSH Bastion".to_owned(),
        group: group_a,
        group_path: vec!["Infra".to_owned()],
        username: "admin".to_owned(),
        url: "ssh://bastion.internal:22".to_owned(),
        has_totp: false,
        custom_attribute_keys: Vec::new(),
        attachments: Vec::new(),
        created: None,
        modified: None,
    });
    ws.set_unlocked_session(vault_id, snap);

    let now = 2_000_000_000.0;
    let mut grants = GrantStore::open_at(dir.path(), &ws, &activity, now).unwrap();
    let (cred, ver) = test_credential(0x42);

    let item_1 = Item {
        vault: Some(vault_id),
        entry: Some(entry_1),
        label: None,
        metadata: true,
        action: None,
        username: true,
        url: false,
        notes: false,
        group: None,
        edits: vec![EditOperation::UpdateEntry],
        uses: vec![CredentialUse::HttpsResults, CredentialUse::SshExec],
        origins: vec![
            "https://api.github.com/".to_owned(),
            "ssh://bastion.internal:22".to_owned(),
        ],
    };

    let status = grants
        .enroll(
            &ws,
            &activity,
            &cred,
            1000,
            Some("S-1-5-21-1"),
            EnrollRequest {
                items: vec![item_1.clone()],
                identity: Some("agent-alpha".to_owned()),
                project: Some("proj".to_owned()),
                change_id: None,
                mode: ChangeMode::Replace,
            },
            Attribution::default(),
            now,
        )
        .unwrap();
    assert_eq!(status, GrantStatus::Pending);

    let grant_id = grants.id_for_verifier(&ver).unwrap();
    let choices = grants.choices(&ws, &item_1);
    assert_eq!(choices.len(), 1);
    grants
        .decide(&ws, &activity, grant_id, Some(choices), None, now)
        .unwrap();

    let active = grants.get(grant_id).unwrap().clone();
    assert_eq!(active.status, GrantStatus::Active);
    assert_eq!(active.generation, 0);
    assert_eq!(active.revocation_generation, 0);
    let rev_1 = ws.credential_revision(vault_id, entry_1).unwrap();

    // Pin TLS certificate & SSH host key onto scope.
    let cert_pin = "1".repeat(64);
    let ssh_pin = "2".repeat(64);
    grants
        .trust_result_certificate(
            grant_id,
            0,
            vault_id,
            entry_1,
            &rev_1,
            "https://api.github.com:443/",
            &cert_pin,
            &[None],
            now,
        )
        .unwrap();
    grants
        .trust_ssh_host_key(
            grant_id,
            0,
            vault_id,
            entry_1,
            &rev_1,
            "ssh://bastion.internal:22",
            &ssh_pin,
            &[None],
            now,
        )
        .unwrap();

    // mode: "add" adding https + notes to entry_1 AND adding entry_2:
    // preserves pins AND does NOT increment revocation_generation!
    let change_add = Uuid::new_v4();
    let item_add_1 = Item {
        vault: Some(vault_id),
        entry: Some(entry_1),
        label: None,
        metadata: true,
        action: None,
        username: false,
        url: true,
        notes: true,
        group: None,
        edits: vec![EditOperation::ReplacePassword],
        uses: vec![CredentialUse::Https],
        origins: vec!["https://api.github.com/".to_owned()],
    };
    let item_add_2 = Item {
        vault: Some(vault_id),
        entry: Some(entry_2),
        label: None,
        metadata: true,
        action: None,
        username: false,
        url: false,
        notes: false,
        group: None,
        edits: Vec::new(),
        uses: Vec::new(),
        origins: Vec::new(),
    };
    grants
        .enroll(
            &ws,
            &activity,
            &cred,
            1000,
            Some("S-1-5-21-1"),
            EnrollRequest {
                items: vec![item_add_1, item_add_2],
                identity: None,
                project: None,
                change_id: Some(change_add),
                mode: ChangeMode::Add,
            },
            Attribution::default(),
            now + 5.0,
        )
        .unwrap();

    let pending_items = grants
        .get(grant_id)
        .unwrap()
        .pending_change()
        .unwrap()
        .items
        .clone();
    assert_eq!(pending_items.len(), 2);
    let mut add_choices = Vec::new();
    for item in &pending_items {
        add_choices.push(grants.choices(&ws, item).remove(0));
    }
    grants
        .decide(
            &ws,
            &activity,
            grant_id,
            Some(add_choices),
            Some(change_add),
            now + 6.0,
        )
        .unwrap();

    let after_add = grants.get(grant_id).unwrap().clone();
    assert_eq!(after_add.generation, 1);
    assert_eq!(
        after_add.revocation_generation, 0,
        "additive merge must preserve revocation_generation"
    );
    assert!(GrantStore::result_certificate_trusted(
        &after_add,
        vault_id,
        entry_1,
        &rev_1,
        "https://api.github.com:443/",
        &cert_pin
    ));
    assert!(GrantStore::ssh_host_key_trusted(
        &after_add,
        vault_id,
        entry_1,
        &rev_1,
        "ssh://bastion.internal:22",
        &ssh_pin
    ));

    // Verify mode: "add" rejects > MAX_ITEMS (32).
    let mut big_scope = Vec::new();
    for _ in 0..MAX_ITEMS {
        big_scope.push(Scope {
            vault: vault_id,
            entry: Some(Uuid::new_v4()),
            metadata: true,
            action: None,
            revision: None,
            username: false,
            url: false,
            notes: false,
            group: None,
            edits: Vec::new(),
            uses: Vec::new(),
            origins: Vec::new(),
            use_revision: None,
            result_certificates: Vec::new(),
            ssh_host_keys: Vec::new(),
        });
    }
    let err = GrantStore::merge_add_items(&big_scope, std::slice::from_ref(&item_1)).unwrap_err();
    assert!(err.to_string().contains("32"));

    // Shrinking via mode: "replace" bumps revocation_generation.
    let change_shrink = Uuid::new_v4();
    grants
        .enroll(
            &ws,
            &activity,
            &cred,
            1000,
            Some("S-1-5-21-1"),
            EnrollRequest {
                items: vec![item_1.clone()],
                identity: None,
                project: None,
                change_id: Some(change_shrink),
                mode: ChangeMode::Replace,
            },
            Attribution::default(),
            now + 7.0,
        )
        .unwrap();
    let shrink_choices = grants.choices(&ws, &item_1);
    grants
        .decide(
            &ws,
            &activity,
            grant_id,
            Some(shrink_choices),
            Some(change_shrink),
            now + 8.0,
        )
        .unwrap();
    let after_shrink = grants.get(grant_id).unwrap().clone();
    assert_eq!(after_shrink.generation, 2);
    assert_eq!(after_shrink.revocation_generation, 1);
    // Pins still preserved across compatible replace!
    assert!(GrantStore::result_certificate_trusted(
        &after_shrink,
        vault_id,
        entry_1,
        &rev_1,
        "https://api.github.com:443/",
        &cert_pin
    ));

    // extend_access: max(expires_at, now + days * 86400) + auto-approval checks.
    let current_exp = after_shrink.expires_at.unwrap();
    assert_eq!(
        GrantStore::extension_target(&after_shrink, 1, now + 10.0),
        current_exp
    );
    assert_eq!(
        GrantStore::extension_target(&after_shrink, 10, now + 10.0),
        now + 10.0 + 10.0 * 86_400.0
    );
    ws.acknowledge_token_auto_approval(true).unwrap();
    ws.set_token_auto_approval("auto_approve_token_extensions", true)
        .unwrap();
    assert!(grants.is_auto_approvable(&ws, &AutoApprovalTarget::Extension { days: 3 }, now + 10.0));
    assert!(!grants.is_auto_approvable(
        &ws,
        &AutoApprovalTarget::Extension { days: 7 },
        now + 10.0
    ));
    ws.set_token_auto_approval("auto_approve_extended_lifespans", true)
        .unwrap();
    let ext_res = grants
        .request_extension(
            &ws,
            &activity,
            grant_id,
            Some(7),
            Attribution::default(),
            Some(Uuid::new_v4()),
            now + 10.0,
        )
        .unwrap();
    assert_eq!(ext_res.status, ExtensionStatus::Active);
    assert_eq!(
        ext_res.grant.expires_at.unwrap(),
        now + 10.0 + 7.0 * 86_400.0
    );

    // release_entry cancels a pending change and removes the entry immediately.
    let change_pending = Uuid::new_v4();
    grants
        .enroll(
            &ws,
            &activity,
            &cred,
            1000,
            Some("S-1-5-21-1"),
            EnrollRequest {
                items: vec![item_1.clone()],
                identity: None,
                project: None,
                change_id: Some(change_pending),
                mode: ChangeMode::Replace,
            },
            Attribution::default(),
            now + 15.0,
        )
        .unwrap();
    let tok_before_release = grants.get(grant_id).unwrap().clone();
    let rel = grants
        .release_entry(
            &ws,
            &activity,
            &tok_before_release,
            vault_id,
            entry_1,
            Attribution::default(),
            now + 16.0,
        )
        .unwrap();
    assert_eq!(rel.status, "released");
    assert!(rel.cancelled_change);
    let after_release = grants.get(grant_id).unwrap().clone();
    assert!(after_release.scope.is_empty());
    assert!(after_release.pending_change().is_none());
    assert!(after_release
        .released_entries
        .contains(&(vault_id, entry_1)));
    assert_eq!(after_release.generation, 3);
    assert_eq!(after_release.revocation_generation, 2);

    // Restoring released entry does NOT auto-approve without auto_approve_released_entry_restores.
    ws.set_token_auto_approval("auto_approve_token_changes", true)
        .unwrap();
    ws.set_token_auto_approval("auto_approve_token_credential_uses", true)
        .unwrap();
    assert!(!grants.is_auto_approvable(
        &ws,
        &AutoApprovalTarget::PermissionChange {
            token_id: grant_id,
            items: std::slice::from_ref(&item_1),
            mode: ChangeMode::Replace,
        },
        now + 17.0
    ));
    ws.set_token_auto_approval("auto_approve_released_entry_restores", true)
        .unwrap();
    assert!(grants.is_auto_approvable(
        &ws,
        &AutoApprovalTarget::PermissionChange {
            token_id: grant_id,
            items: &[item_1],
            mode: ChangeMode::Replace,
        },
        now + 17.0
    ));

    // Credential revision invalidation & rotation refresh.
    let (cred_r, ver_r) = test_credential(0x55);
    let item_rot = Item {
        vault: Some(vault_id),
        entry: Some(entry_1),
        label: None,
        metadata: false,
        action: None,
        username: false,
        url: false,
        notes: false,
        group: None,
        edits: Vec::new(),
        uses: vec![CredentialUse::Https],
        origins: vec!["https://api.github.com/".to_owned()],
    };
    ws.set_token_auto_approval("auto_approve_tokens", true)
        .unwrap();
    assert_eq!(
        grants
            .enroll(
                &ws,
                &activity,
                &cred_r,
                1000,
                None,
                EnrollRequest {
                    items: vec![item_rot],
                    identity: Some("rot-agent".to_owned()),
                    project: Some("proj".to_owned()),
                    change_id: None,
                    mode: ChangeMode::Replace,
                },
                Attribution::default(),
                now + 18.0,
            )
            .unwrap(),
        GrantStatus::Active
    );
    let rot_id = grants.id_for_verifier(&ver_r).unwrap();
    assert!(!grants.is_stale(&ws, grants.get(rot_id).unwrap(), now + 18.0));

    ws.registry
        .invalidate_entry_credentials(vault_id, entry_1, "octocat", "octocat", true, false)
        .unwrap();
    assert!(grants.is_stale(&ws, grants.get(rot_id).unwrap(), now + 18.0));
    let new_rev = ws.credential_revision(vault_id, entry_1).unwrap();
    ws.set_token_auto_approval("auto_approve_token_rotations", true)
        .unwrap();
    let refreshed = grants
        .refresh_rotated_credential(
            &ws,
            &activity,
            rot_id,
            vault_id,
            entry_1,
            &new_rev,
            now + 19.0,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        refreshed.scope[0].use_revision.as_deref(),
        Some(new_rev.as_str())
    );
    assert!(!grants.is_stale(&ws, &refreshed, now + 19.0));

    // Expiry transitions to Expired, clearing scope and bumping generations, then retention prunes.
    let exp_at = refreshed.expires_at.unwrap();
    assert_eq!(
        grants
            .prune_expired(&ws, &activity, exp_at + 1.0, None)
            .unwrap(),
        1
    );
    let expired = grants.get(rot_id).unwrap().clone();
    assert_eq!(expired.status, GrantStatus::Expired);
    assert!(expired.scope.is_empty());
    assert!(expired.items.is_empty());
    assert_eq!(expired.generation, 1);
    assert_eq!(expired.revocation_generation, 1);
    assert_eq!(
        grants
            .prune_expired(&ws, &activity, exp_at + 31.0 * 86_400.0, Some(30))
            .unwrap(),
        2
    );
    assert!(grants.get(rot_id).is_none());
}

#[test]
fn edits_policy_root_rejection_move_into_owner_password_and_replay_protection() {
    assert_eq!(ENTRY_EDITS.len(), 4);
    assert_eq!(GROUP_EDITS.len(), 6);

    let dir = tempdir().unwrap();
    let (mut ws, activity, vault_id, root_id, group_a, group_b, entry_1) =
        setup_workspace_with_vault(dir.path());
    let now = 2_000_000_000.0;
    let mut grants = GrantStore::open_at(dir.path(), &ws, &activity, now).unwrap();

    // Grant token with entry_1 (MoveEntry, ReplacePassword), group_a (CreateEntry, MoveGroup),
    // and initially WITHOUT MoveInto on group_a/group_b.
    let (cred, ver) = test_credential(0x77);
    let item_e = Item {
        vault: Some(vault_id),
        entry: Some(entry_1),
        label: None,
        metadata: false,
        action: None,
        username: false,
        url: false,
        notes: false,
        group: None,
        edits: vec![
            EditOperation::MoveEntry,
            EditOperation::UpdateEntry,
            EditOperation::ReplacePassword,
        ],
        uses: Vec::new(),
        origins: Vec::new(),
    };
    let item_g = Item {
        vault: Some(vault_id),
        entry: None,
        label: None,
        metadata: false,
        action: None,
        username: false,
        url: false,
        notes: false,
        group: Some(group_a),
        edits: vec![EditOperation::CreateEntry, EditOperation::MoveGroup],
        uses: Vec::new(),
        origins: Vec::new(),
    };

    grants
        .enroll(
            &ws,
            &activity,
            &cred,
            1000,
            None,
            EnrollRequest {
                items: vec![item_e.clone(), item_g.clone()],
                identity: Some("edit-agent".to_owned()),
                project: Some("proj".to_owned()),
                change_id: None,
                mode: ChangeMode::Replace,
            },
            Attribution::default(),
            now,
        )
        .unwrap();
    let grant_id = grants.id_for_verifier(&ver).unwrap();
    let choices = vec![
        grants.choices(&ws, &item_e).remove(0),
        grants.choices(&ws, &item_g).remove(0),
    ];
    grants
        .decide(&ws, &activity, grant_id, Some(choices), None, now)
        .unwrap();
    let token = grants.get(grant_id).unwrap().clone();

    // 1. Root group rejection (ErrorCode::ChooseEntryGroup) on CreateEntry & MoveEntry.
    let root_create = EditRequest {
        id: Uuid::new_v4(),
        operation: EditOperation::CreateEntry,
        vault: vault_id,
        entry: None,
        group: None,
        parent: Some(root_id),
        fields: BTreeMap::from([("title".to_owned(), "UnderRoot".to_owned())]),
        password_source: Some(PasswordSource::Generate),
    };
    let err = EditPolicy::submit(
        &ws,
        &mut grants,
        &activity,
        &token,
        root_create,
        None,
        true,
        now,
        None::<fn(&_) -> _>,
    )
    .unwrap_err();
    assert_eq!(err.error_code(), Some(ErrorCode::ChooseEntryGroup));

    let root_move = EditRequest {
        id: Uuid::new_v4(),
        operation: EditOperation::MoveEntry,
        vault: vault_id,
        entry: Some(entry_1),
        group: None,
        parent: Some(root_id),
        fields: BTreeMap::new(),
        password_source: None,
    };
    let err_move = EditPolicy::submit(
        &ws,
        &mut grants,
        &activity,
        &token,
        root_move,
        None,
        true,
        now,
        None::<fn(&_) -> _>,
    )
    .unwrap_err();
    assert_eq!(err_move.error_code(), Some(ErrorCode::ChooseEntryGroup));

    // 2. move_into destination permission check.
    let move_req = EditRequest {
        id: Uuid::new_v4(),
        operation: EditOperation::MoveEntry,
        vault: vault_id,
        entry: Some(entry_1),
        group: None,
        parent: Some(group_a),
        fields: BTreeMap::new(),
        password_source: None,
    };
    assert!(!EditPolicy::is_permitted(&token, &move_req));
    assert!(!EditPolicy::is_auto_approvable(&ws, &token, &move_req));

    // Grant MoveInto on destination group_a via additive change.
    let cid = Uuid::new_v4();
    let item_move_into = Item {
        vault: Some(vault_id),
        entry: None,
        label: None,
        metadata: false,
        action: None,
        username: false,
        url: false,
        notes: false,
        group: Some(group_a),
        edits: vec![EditOperation::MoveInto],
        uses: Vec::new(),
        origins: Vec::new(),
    };
    grants
        .enroll(
            &ws,
            &activity,
            &cred,
            1000,
            None,
            EnrollRequest {
                items: vec![item_move_into],
                identity: None,
                project: None,
                change_id: Some(cid),
                mode: ChangeMode::Add,
            },
            Attribution::default(),
            now + 1.0,
        )
        .unwrap();
    let items_to_decide = grants
        .get(grant_id)
        .unwrap()
        .pending_change()
        .unwrap()
        .items
        .clone();
    let ch_list: Vec<_> = items_to_decide
        .iter()
        .map(|i| grants.choices(&ws, i).remove(0))
        .collect();
    grants
        .decide(
            &ws,
            &activity,
            grant_id,
            Some(ch_list),
            Some(cid),
            now + 2.0,
        )
        .unwrap();
    let token_with_move_into = grants.get(grant_id).unwrap().clone();
    assert!(EditPolicy::is_permitted(&token_with_move_into, &move_req));
    assert!(EditPolicy::is_auto_approvable(
        &ws,
        &token_with_move_into,
        &move_req
    ));

    // 3. password_source: "owner" NEVER auto-approves, even with auto_approve_unscoped_edits = true.
    ws.acknowledge_token_auto_approval(true).unwrap();
    ws.set_token_auto_approval("auto_approve_unscoped_edits", true)
        .unwrap();
    let owner_pw_req = EditRequest {
        id: Uuid::new_v4(),
        operation: EditOperation::ReplacePassword,
        vault: vault_id,
        entry: Some(entry_1),
        group: None,
        parent: None,
        fields: BTreeMap::new(),
        password_source: Some(PasswordSource::Owner),
    };
    assert!(!EditPolicy::is_auto_approvable(
        &ws,
        &token_with_move_into,
        &owner_pw_req
    ));

    // Submit owner password edit -> stays pending, preview requires owner password on approve().
    let sub_res = EditPolicy::submit(
        &ws,
        &mut grants,
        &activity,
        &token_with_move_into,
        owner_pw_req.clone(),
        None,
        true,
        now + 3.0,
        Some(|_prev: &_| Ok(None)),
    )
    .unwrap();
    assert_eq!(sub_res.status, "pending");
    let preview = EditPolicy::preview(&ws, &activity, grant_id, owner_pw_req.id).unwrap();
    assert!(EditPolicy::approve(
        &ws,
        &mut grants,
        &activity,
        &preview,
        None,
        now + 4.0,
        |_| Ok(None),
    )
    .is_err());
    let applied = EditPolicy::approve(
        &ws,
        &mut grants,
        &activity,
        &preview,
        Some("OwnerChosenSecret!123"),
        now + 5.0,
        |_| Ok(None),
    )
    .unwrap();
    assert_eq!(applied.status, "applied");

    // 4. Replay-safe digest verification even after retention pruning!
    // Same digest returns applied status.
    let replay_same = EditPolicy::submit(
        &ws,
        &mut grants,
        &activity,
        &token_with_move_into,
        owner_pw_req.clone(),
        None,
        true,
        now + 6.0,
        None::<fn(&_) -> _>,
    )
    .unwrap();
    assert_eq!(replay_same.status, "applied");

    // Extend token BEFORE 40 days pass so the token stays active across the retention prune!
    let fresh_tok = grants
        .extend(
            &ws,
            &activity,
            grant_id,
            Some(60),
            "Extend for replay test",
            now + 7.0,
        )
        .unwrap();

    // Prune past retention window (now + 40 days) -> payload/context scrubbed, digest preserved!
    activity.prune_at(30, now + 40.0 * 86_400.0).unwrap();
    let scrubbed = activity
        .get_edit_request(&uuid_text(grant_id), &uuid_text(owner_pw_req.id))
        .unwrap()
        .unwrap();
    assert!(scrubbed.payload.is_none());
    assert_eq!(scrubbed.status, "applied");

    // Mutate payload with same ID -> rejected with InvalidRequest!
    let mut tampered = owner_pw_req;
    tampered.password_source = Some(PasswordSource::Generate);
    let replay_diff = EditPolicy::submit(
        &ws,
        &mut grants,
        &activity,
        &fresh_tok,
        tampered,
        None,
        true,
        now + 40.0 * 86_400.0,
        None::<fn(&_) -> _>,
    )
    .unwrap_err();
    assert_eq!(replay_diff.error_code(), Some(ErrorCode::InvalidRequest));

    // Also verify MoveInto is rejected as an EditRequest operation.
    assert!(EditPolicy::parse_request_json(&format!(
        r#"{{"id":"{}","operation":"move_into","vault":"{}","group":"{}"}}"#,
        Uuid::new_v4(),
        vault_id,
        group_b
    ))
    .is_err());
}

fn uuid_text(id: Uuid) -> String {
    id.hyphenated().to_string()
}

#[tokio::test]
async fn discovery_filtering_approval_queue_and_workspace_registry() {
    let dir = tempdir().unwrap();
    let (mut ws, _activity, vault_id, _root_id, group_a, group_b, entry_1) =
        setup_workspace_with_vault(dir.path());

    // Unlocked discovery query filtering (case-insensitive, slash path, spaced path, summary).
    let res_all = ws.discover(None, false, None).unwrap();
    assert_eq!(res_all.vaults.len(), 1);
    assert!(!res_all.vaults[0].locked);
    assert!(!res_all.vaults[0].cached);
    assert!(res_all.vaults[0].available);
    assert_eq!(res_all.vaults[0].entries.len(), 1);

    // Case-insensitive spaced path "infra / proddb" matches group_b & keeps ancestor group_a!
    let res_path = ws.discover(None, false, Some("INFRA / proddb")).unwrap();
    assert_eq!(res_path.vaults.len(), 1);
    assert_eq!(res_path.vaults[0].entries.len(), 1);
    assert_eq!(res_path.vaults[0].entries[0].id, entry_1);
    let gids: BTreeSet<Uuid> = res_path.vaults[0].groups.iter().map(|g| g.id).collect();
    assert!(gids.contains(&group_a));
    assert!(gids.contains(&group_b));

    // Slash path "infra/proddb" also matches.
    let res_slash = ws.discover(None, false, Some("infra/proddb")).unwrap();
    assert_eq!(res_slash.vaults[0].entries.len(), 1);

    // Non-matching query omits vault.
    let res_none = ws.discover(None, false, Some("nonexistent-xyz")).unwrap();
    assert!(res_none.vaults.is_empty());

    // Summary + query preserves availability while returning empty groups/entries.
    let res_summary = ws.discover(None, true, Some("github")).unwrap();
    assert_eq!(res_summary.vaults.len(), 1);
    assert!(res_summary.vaults[0].available);
    assert!(res_summary.vaults[0].groups.is_empty());
    assert!(res_summary.vaults[0].entries.is_empty());

    // Lock vault -> locked=true, cached=true, available=true via discovery.json!
    ws.lock(vault_id);
    let reloaded_catalog = DiscoveryCatalog::open(dir.path().join("discovery.json"));
    ws.discovery = reloaded_catalog;
    let res_cached = ws.discover(None, false, Some("GITHUB")).unwrap();
    assert_eq!(res_cached.vaults.len(), 1);
    assert!(res_cached.vaults[0].locked);
    assert!(res_cached.vaults[0].cached);
    assert!(res_cached.vaults[0].available);
    assert_eq!(res_cached.vaults[0].entries[0].id, entry_1);

    // Invalid empty/whitespace discovery query rejected.
    assert!(ws.discover(None, false, Some("   ")).is_err());

    // ApprovalQueue: default 60s timeout, capacity 4, resolve, timeout, and async wait.
    let default_q = ApprovalQueue::default();
    assert_eq!(default_q.timeout(), APPROVAL_TIMEOUT_DURATION);
    assert_eq!(default_q.timeout(), Duration::from_secs(60));
    assert_eq!(default_q.capacity(), 4);

    let queue = ApprovalQueue::new(Duration::from_millis(120), 2);
    let q_res = queue.clone();
    let t1 = Approval::new(
        1,
        1000,
        Attribution::default(),
        "Use password",
        vec!["Scope".to_owned()],
        None,
        Duration::from_secs(2),
    );
    let handle = tokio::spawn(async move { q_res.wait_async(t1, || true).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(queue.pending().len(), 1);
    assert!(queue.resolve(1, true));
    assert_eq!(handle.await.unwrap().unwrap(), ApprovalOutcome::Approved);
    assert!(queue.pending().is_empty());

    // Timeout returns Expired.
    let t2 = Approval::new(
        2,
        1000,
        Attribution::default(),
        "Timeout test",
        vec![],
        None,
        Duration::from_millis(30),
    );
    assert_eq!(
        queue.wait_async(t2, || true).await.unwrap(),
        ApprovalOutcome::Expired
    );

    // WorkspaceRegistry: pending keyring cleanup journal & epoch/nonce rotation.
    let mut reg_store = WorkspaceRegistry::open(dir.path().join("workspace.json")).unwrap();
    reg_store.journal_keyring_item("old-item-a").unwrap();
    reg_store.journal_keyring_item("old-item-b").unwrap();
    let cleaned = reg_store
        .cleanup_pending(|item| {
            if item == "old-item-a" {
                Ok(())
            } else {
                Err(PolicyError::Keyring("transient keyring failure".to_owned()))
            }
        })
        .unwrap();
    assert_eq!(cleaned, 1);
    assert_eq!(reg_store.pending(), &["old-item-b".to_owned()]);
    assert_eq!(reg_store.cleanup_pending(|_| Ok(())).unwrap(), 1);
    assert!(reg_store.pending().is_empty());

    // Fingerprint change rotates credential_epoch & clears credential_nonces.
    let rev_before = reg_store
        .get(vault_id)
        .unwrap()
        .credential_revision(entry_1);
    reg_store
        .invalidate_entry_credentials(vault_id, entry_1, "octocat", "octocat2", false, false)
        .unwrap();
    let rev_after_nonce = reg_store
        .get(vault_id)
        .unwrap()
        .credential_revision(entry_1);
    assert_ne!(rev_before, rev_after_nonce);
    assert!(!reg_store
        .get(vault_id)
        .unwrap()
        .credential_nonces
        .is_empty());

    assert!(reg_store
        .on_unlock_fingerprint_changed(vault_id, &"b".repeat(64))
        .unwrap());
    let reg_after_fp = reg_store.get(vault_id).unwrap();
    assert!(reg_after_fp.credential_epoch.is_some());
    assert!(reg_after_fp.credential_nonces.is_empty());
    assert_ne!(reg_after_fp.credential_revision(entry_1), rev_after_nonce);

    // Ensure verifier() works on lowercase 64-hex and rejects invalid.
    let (c, v) = test_credential(0xab);
    assert_eq!(verifier(&c).unwrap(), v);
    assert!(verifier("not-hex").is_err());

    // Binding revision preservation vs rotation on scope_key change, and exact SHA-256 revision vector.
    let action = SavedAction {
        id: "gh-read".to_owned(),
        name: "GitHub Read".to_owned(),
        entry: entry_1,
        url: "https://api.github.com/user".to_owned(),
        enabled: true,
        kind: ActionType::Bearer,
        command: Vec::new(),
        executable_sha256: String::new(),
        prompt_variable: String::new(),
        accepts_input: false,
        method: "GET".to_owned(),
        request_json: String::new(),
        browser: None,
        opaque: false,
        headers: Vec::new(),
        query: Vec::new(),
        environment: Vec::new(),
        prompt_contains: String::new(),
        result_request: String::new(),
        certificate_sha256: String::new(),
    };
    let b_rev1 = reg_store
        .save_binding(vault_id, action.clone(), None)
        .unwrap();
    let mut renamed = action.clone();
    renamed.name = "Renamed Label".to_owned();
    let b_rev2 = reg_store
        .save_binding(vault_id, renamed.clone(), Some("gh-read"))
        .unwrap();
    assert_eq!(b_rev1, b_rev2);
    renamed.url = "https://api.github.com/orgs".to_owned();
    let b_rev3 = reg_store
        .save_binding(vault_id, renamed, Some("gh-read"))
        .unwrap();
    assert_ne!(b_rev2, b_rev3);

    // DiscoveryCatalog direct remember/snapshot & casefold check.
    let mut cat = DiscoveryCatalog::open(dir.path().join("direct-disc.json"));
    cat.remember(
        vault_id,
        vec![DiscoveryGroup {
            id: group_a,
            name: "Straße".to_owned(),
            parent: None,
        }],
        vec![DiscoveryEntry {
            id: entry_1,
            title: "Entry".to_owned(),
            group: group_a,
        }],
    );
    assert!(
        DiscoveryCatalog::filter_snapshot(cat.snapshot(vault_id).unwrap(), "strasse").is_some()
    );

    // ApprovalQueue capacity limit (Busy) & live() -> Revoked.
    let cap_q = ApprovalQueue::new(Duration::from_secs(5), 1);
    let cap_clone = cap_q.clone();
    let live_flag = Arc::new(AtomicBool::new(true));
    let live_clone = Arc::clone(&live_flag);
    let t_hold = Approval::new(
        10,
        1000,
        Attribution::default(),
        "Hold",
        vec![],
        None,
        Duration::from_secs(5),
    );
    let h1 = tokio::spawn(async move {
        cap_clone
            .wait_async(t_hold, || live_clone.load(Ordering::SeqCst))
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let t_overflow = Approval::new(
        11,
        1000,
        Attribution::default(),
        "Overflow",
        vec![],
        None,
        Duration::from_secs(5),
    );
    let busy_err = cap_q.wait_async(t_overflow, || true).await.unwrap_err();
    assert_eq!(busy_err.error, ErrorCode::Busy);
    live_flag.store(false, Ordering::SeqCst);
    assert_eq!(h1.await.unwrap().unwrap(), ApprovalOutcome::Revoked);

    // EditPolicy cycle check on MoveGroup & RecycleBin disabled check.
    let mut ws2 = Workspace::open(dir.path()).unwrap();
    ws2.pause(false, true).unwrap();
    let mut grants2 = GrantStore::open_at(dir.path(), &ws2, &_activity, 2_000_000_000.0).unwrap();
    let (cred2, ver2) = test_credential(0x88);
    let item_g2 = Item {
        vault: Some(vault_id),
        entry: None,
        label: None,
        metadata: false,
        action: None,
        username: false,
        url: false,
        notes: false,
        group: Some(group_a),
        edits: vec![EditOperation::MoveGroup, EditOperation::RecycleGroup],
        uses: Vec::new(),
        origins: Vec::new(),
    };
    let snap_no_rb = UnlockedVaultSnapshot::new(
        vec![
            DiscoveryGroup {
                id: _root_id,
                name: "Root".to_owned(),
                parent: None,
            },
            DiscoveryGroup {
                id: group_a,
                name: "Infra".to_owned(),
                parent: Some(_root_id),
            },
            DiscoveryGroup {
                id: group_b,
                name: "ProdDB".to_owned(),
                parent: Some(group_a),
            },
        ],
        Vec::new(),
        Some(RecycleBinInfo {
            enabled: false,
            path: vec!["Root".to_owned(), "Recycle Bin".to_owned()],
        }),
    );
    ws2.set_unlocked_session(vault_id, snap_no_rb);
    grants2
        .enroll(
            &ws2,
            &_activity,
            &cred2,
            1000,
            None,
            EnrollRequest {
                items: vec![item_g2.clone()],
                identity: Some("cycle-agent".to_owned()),
                project: Some("proj".to_owned()),
                change_id: None,
                mode: ChangeMode::Replace,
            },
            Attribution::default(),
            2_000_000_000.0,
        )
        .unwrap();
    let g2_id = grants2.id_for_verifier(&ver2).unwrap();
    let ch2 = grants2.choices(&ws2, &item_g2);
    grants2
        .decide(&ws2, &_activity, g2_id, Some(ch2), None, 2_000_000_000.0)
        .unwrap();
    let tok2 = grants2.get(g2_id).unwrap().clone();

    let cycle_req = EditRequest {
        id: Uuid::new_v4(),
        operation: EditOperation::MoveGroup,
        vault: vault_id,
        entry: None,
        group: Some(group_a),
        parent: Some(group_b),
        fields: BTreeMap::new(),
        password_source: None,
    };
    EditPolicy::submit(
        &ws2,
        &mut grants2,
        &_activity,
        &tok2,
        cycle_req.clone(),
        None,
        true,
        2_000_000_000.0,
        None::<fn(&_) -> _>,
    )
    .unwrap();
    assert!(EditPolicy::preview(&ws2, &_activity, g2_id, cycle_req.id).is_err());

    let recycle_req = EditRequest {
        id: Uuid::new_v4(),
        operation: EditOperation::RecycleGroup,
        vault: vault_id,
        entry: None,
        group: Some(group_a),
        parent: None,
        fields: BTreeMap::new(),
        password_source: None,
    };
    EditPolicy::submit(
        &ws2,
        &mut grants2,
        &_activity,
        &tok2,
        recycle_req.clone(),
        None,
        true,
        2_000_000_000.0,
        None::<fn(&_) -> _>,
    )
    .unwrap();
    assert!(EditPolicy::preview(&ws2, &_activity, g2_id, recycle_req.id).is_err());

    // Exact SHA-256 credential_revision parity check with keeper-vault.
    let epoch_u = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
    let entry_u = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
    let nonce_u = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
    let reg_vec = keeper_policy::Registration {
        id: Uuid::new_v4(),
        name: "Vec".to_owned(),
        target: VaultTarget {
            database: dir.path().join("v.kdbx"),
            key_file: None,
        },
        identity: None,
        item: None,
        bindings: Vec::new(),
        fingerprint: None,
        credential_epoch: Some(epoch_u),
        credential_nonces: BTreeMap::from([(entry_u, nonce_u)]),
    };
    let expected_vec = hex::encode(Sha256::digest(
        format!("Keeper credential-use revision v1\0{epoch_u}\0{entry_u}\0{nonce_u}").as_bytes(),
    ));
    assert_eq!(reg_vec.credential_revision(entry_u), expected_vec);

    let _ = Instant::now();
}
