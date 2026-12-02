use async_trait::async_trait;
use keeper_broker::{
    convert_owner_snapshot, BrokerRequestContext, BrokerResult, BrokerServer, BrokerServerConfig,
    BrokerService, CallerIdentity, CommandOutcome, CommandRequest, CommandRunner,
    InProcessKdbxProvider, PeerCallerMapping, ScopedBroker, BROKER_RATE_LIMIT, TOKEN_RATE_LIMIT,
};
use keeper_core::protocol::PROTOCOL_VERSION;
use keeper_policy::{
    ActionType, ActivityQueryFilter, ActivityStore, ApprovalQueue, Binding, GrantStore,
    Registration, SavedAction, VaultTarget, Workspace,
};
use keeper_transports::contract::{
    AccountProvisionRequest, AccountProvisionResponse, BrowserFormRequest, BrowserFormResponse,
    ConsoleCloseRequest, ConsoleInputRequest, ConsoleOpenRequest, ConsoleResponse,
    ConsoleViewRequest, ConsoleWaitRequest, HttpsActionRequest, HttpsActionResponse,
    HttpsResultRequest, HttpsResultResponse, SshDownloadRequest, SshExecRequest, SshResultResponse,
    SshUploadRequest, TransportBackend, TransportError,
};
use keeper_vault::{CreateEntryInput, KdbxVault};
use keeper_win_sandbox::ipc::mock_pipe::MockPipeServer;
use keeper_win_sandbox::ipc::{LocalTransportClient, PipeServerConfig};
use parking_lot::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Barrier, Notify};
use uuid::Uuid;
use zeroize::Zeroizing;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn minimal_1x1_png() -> Vec<u8> {
    vec![
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00,
        0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ]
}

#[derive(Default)]
struct MockTransport {
    https_actions: Mutex<Vec<HttpsActionRequest>>,
    https_results: Mutex<Vec<HttpsResultRequest>>,
    provisions: Mutex<Vec<AccountProvisionRequest>>,
    ssh_execs: Mutex<Vec<SshExecRequest>>,
    ssh_uploads: Mutex<Vec<SshUploadRequest>>,
    ssh_downloads: Mutex<Vec<SshDownloadRequest>>,
    console_opens: Mutex<Vec<ConsoleOpenRequest>>,
    console_inputs: Mutex<Vec<ConsoleInputRequest>>,
    console_closes: Mutex<Vec<String>>,

    next_ssh_tofu_pin: Mutex<Option<String>>,
    expected_ssh_host_fp: Mutex<Option<String>>,
    expected_tls_cert_fp: Mutex<Option<String>>,
    guest_acknowledged: Mutex<bool>,
    workflow_capture_id: Mutex<Option<u64>>,
    ssh_download_bytes: Mutex<Option<Vec<u8>>>,
    ssh_exec_stdout_override: Mutex<Option<String>>,
    fail_https_timeout: Mutex<bool>,
}

#[async_trait]
impl TransportBackend for MockTransport {
    async fn https_action(
        &self,
        request: HttpsActionRequest,
    ) -> Result<HttpsActionResponse, TransportError> {
        self.https_actions.lock().push(request);
        if *self.fail_https_timeout.lock() {
            return Err(TransportError::Timeout);
        }
        Ok(HttpsActionResponse {
            status: 204,
            certificate_fingerprint: None,
        })
    }

    async fn https_results(
        &self,
        request: HttpsResultRequest,
    ) -> Result<HttpsResultResponse, TransportError> {
        if let Some(expected_fp) = self.expected_tls_cert_fp.lock().clone() {
            if let Some(req_pin) = request.certificate_sha256.as_deref() {
                if !req_pin.eq_ignore_ascii_case(&expected_fp) {
                    return Err(TransportError::CertificateMismatch {
                        origin: request.origin,
                    });
                }
            }
            if !request.pinned_certificates.is_empty()
                && !request
                    .pinned_certificates
                    .iter()
                    .any(|(_, p)| p.eq_ignore_ascii_case(&expected_fp))
            {
                return Err(TransportError::CertificateMismatch {
                    origin: request.origin,
                });
            }
        }
        let verified_fp = self.expected_tls_cert_fp.lock().clone();
        let req_path = request
            .descriptor
            .get("request")
            .and_then(|r| r.get("path"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let req_pid = request
            .descriptor
            .get("request")
            .and_then(|r| r.get("query"))
            .and_then(|q| q.get("pid"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        self.https_results.lock().push(request);
        if req_path == "/guest/exec" {
            return Ok(HttpsResultResponse {
                status: 200,
                payload: json!({ "data": [{ "job_id": 4242 }] }),
                certificate_fingerprint: verified_fp,
            });
        }
        if req_path == "/guest/status" {
            return Ok(HttpsResultResponse {
                status: 200,
                payload: json!({
                    "data": [{ "exited": 1, "pid": req_pid.unwrap_or_default(), "out": "Linux guest 6.8" }]
                }),
                certificate_fingerprint: verified_fp,
            });
        }
        if let Some(cap) = *self.workflow_capture_id.lock() {
            return Ok(HttpsResultResponse {
                status: 200,
                payload: json!({
                    "captured_id": cap,
                    "data": [{ "id": cap, "ok": true }]
                }),
                certificate_fingerprint: verified_fp,
            });
        }
        Ok(HttpsResultResponse {
            status: 200,
            payload: json!({
                "data": [{ "id": 1, "row": "ok" }],
                "headers": { "x-req": "ok" }
            }),
            certificate_fingerprint: verified_fp,
        })
    }

    async fn provision_account(
        &self,
        request: AccountProvisionRequest,
    ) -> Result<AccountProvisionResponse, TransportError> {
        self.provisions.lock().push(request);
        Ok(AccountProvisionResponse {
            generated_password: Zeroizing::new(String::new()),
            payload: json!({
                "outcome": "succeeded",
                "http_status": 201,
                "data": [{ "id": "acct-99" }]
            }),
        })
    }

    async fn ssh_exec(&self, request: SshExecRequest) -> Result<SshResultResponse, TransportError> {
        self.ssh_execs.lock().push(request.clone());
        if let Some(fp) = self.next_ssh_tofu_pin.lock().take() {
            return Err(TransportError::HostKeyPinRequired {
                origin: request.origin,
                fingerprint: fp,
            });
        }
        if let Some(expected) = self.expected_ssh_host_fp.lock().clone() {
            if !request.pinned_host_keys.is_empty()
                && !request.pinned_host_keys.iter().any(|(_, p)| p == &expected)
            {
                return Err(TransportError::HostKeyMismatch {
                    origin: request.origin,
                });
            }
        }
        let stdout = self
            .ssh_exec_stdout_override
            .lock()
            .clone()
            .unwrap_or_else(|| {
                format!(
                    "ok:{}:sudo={}:secret={}",
                    request.command,
                    request.use_sudo,
                    request.secret.password.as_str()
                )
            });
        Ok(SshResultResponse {
            exit_code: Some(0),
            stdout,
            stderr: String::new(),
            bytes: None,
            host_key_fingerprint: self.expected_ssh_host_fp.lock().clone(),
            truncated: false,
        })
    }

    async fn ssh_upload(
        &self,
        request: SshUploadRequest,
    ) -> Result<SshResultResponse, TransportError> {
        self.ssh_uploads.lock().push(request);
        Ok(SshResultResponse {
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
            bytes: None,
            host_key_fingerprint: None,
            truncated: false,
        })
    }

    async fn ssh_download(
        &self,
        request: SshDownloadRequest,
    ) -> Result<SshResultResponse, TransportError> {
        self.ssh_downloads.lock().push(request);
        let bytes = self
            .ssh_download_bytes
            .lock()
            .clone()
            .unwrap_or_else(|| b"downloaded line 1\n".to_vec());
        Ok(SshResultResponse {
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
            bytes: Some(bytes),
            host_key_fingerprint: None,
            truncated: false,
        })
    }

    async fn console_open(
        &self,
        request: ConsoleOpenRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        let id = request.console_id.clone();
        self.console_opens.lock().push(request);
        Ok(ConsoleResponse {
            console_id: id,
            width: 1024,
            height: 768,
            scale: 1,
            png_bytes: None,
            changed: Some(true),
            payload: json!({}),
        })
    }

    async fn console_view(
        &self,
        request: ConsoleViewRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        Ok(ConsoleResponse {
            console_id: request.console_id,
            width: 1024,
            height: 768,
            scale: 2,
            png_bytes: if request.status_only {
                None
            } else {
                Some(minimal_1x1_png())
            },
            changed: Some(true),
            payload: json!({}),
        })
    }

    async fn console_input(
        &self,
        request: ConsoleInputRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        let id = request.console_id.clone();
        self.console_inputs.lock().push(request);
        Ok(ConsoleResponse {
            console_id: id,
            width: 1024,
            height: 768,
            scale: 1,
            png_bytes: None,
            changed: None,
            payload: json!({}),
        })
    }

    async fn console_wait(
        &self,
        request: ConsoleWaitRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        Ok(ConsoleResponse {
            console_id: request.console_id,
            width: 1024,
            height: 768,
            scale: 1,
            png_bytes: None,
            changed: Some(true),
            payload: json!({}),
        })
    }

    async fn console_close(
        &self,
        request: ConsoleCloseRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        let id = request.console_id.clone();
        self.console_closes.lock().push(id.clone());
        Ok(ConsoleResponse {
            console_id: id,
            width: 1024,
            height: 768,
            scale: 1,
            png_bytes: None,
            changed: None,
            payload: json!({}),
        })
    }

    async fn inspect_html_forms(
        &self,
        request: BrowserFormRequest,
    ) -> Result<BrowserFormResponse, TransportError> {
        Ok(BrowserFormResponse {
            url: request.url,
            forms: Vec::new(),
            element_id_count: None,
        })
    }
}

struct BarrierCommandRunner {
    entered_notify: Notify,
    entered: Mutex<usize>,
    barrier: Option<Arc<Barrier>>,
    recorded: Mutex<Vec<CommandRequest>>,
}

impl BarrierCommandRunner {
    fn immediate() -> Arc<Self> {
        Arc::new(Self {
            entered_notify: Notify::new(),
            entered: Mutex::new(0),
            barrier: None,
            recorded: Mutex::new(Vec::new()),
        })
    }

    fn with_barrier(count: usize) -> Arc<Self> {
        Arc::new(Self {
            entered_notify: Notify::new(),
            entered: Mutex::new(0),
            barrier: Some(Arc::new(Barrier::new(count))),
            recorded: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl CommandRunner for BarrierCommandRunner {
    async fn run(&self, request: CommandRequest) -> BrokerResult<CommandOutcome> {
        let opaque = request.opaque;
        self.recorded.lock().push(request);
        *self.entered.lock() += 1;
        self.entered_notify.notify_waiters();
        if let Some(ref b) = self.barrier {
            b.wait().await;
        }
        Ok(CommandOutcome {
            outcome: if opaque {
                "dispatched".to_owned()
            } else {
                "succeeded".to_owned()
            },
        })
    }
}

struct TestHarness {
    _dir: TempDir,
    vault_id: Uuid,
    group_id: Uuid,
    entry_id: Uuid,
    sudo_entry_id: Uuid,
    acct_entry_id: Uuid,
    entry_password: String,
    sudo_password: String,
    caller: CallerIdentity,
    vault_provider: Arc<InProcessKdbxProvider>,
    transport: Arc<MockTransport>,
    approvals: Arc<ApprovalQueue>,
    service: BrokerService,
}

impl TestHarness {
    fn new(cmd_runner: Arc<dyn CommandRunner>) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let cfg_dir = dir.path().join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();

        let vault_path = dir.path().join("vault.kdbx");
        let mut vault = KdbxVault::create_new(
            "TestVault",
            KdbxVault::fast_test_config(),
            Zeroizing::new("MasterPass123!".to_owned()),
            None,
            true,
        )
        .unwrap();
        let group_id = vault.create_group(None, "Apps").unwrap();
        let entry_password = "EntrySecret#Password99".to_owned();
        let entry_id = vault
            .create_entry(
                group_id,
                CreateEntryInput {
                    title: "ProdService".to_owned(),
                    username: "deploy".to_owned(),
                    password: Some(Zeroizing::new(entry_password.clone())),
                    url: "https://api.example.com/login".to_owned(),
                    notes: Some("Confidential operational note".to_owned()),
                    ..Default::default()
                },
            )
            .unwrap();
        vault
            .set_entry_custom_attribute(
                entry_id,
                "otp",
                "otpauth://totp/Test:deploy?secret=JBSWY3DPEHPK3PXP",
                true,
            )
            .unwrap();
        let sudo_password = "SudoSecret#Root88".to_owned();
        let sudo_entry_id = vault
            .create_entry(
                group_id,
                CreateEntryInput {
                    title: "SudoAccount".to_owned(),
                    username: "root".to_owned(),
                    password: Some(Zeroizing::new(sudo_password.clone())),
                    url: "ssh://ssh.example.com:22".to_owned(),
                    notes: None,
                    ..Default::default()
                },
            )
            .unwrap();
        let acct_entry_id = vault
            .create_entry(
                group_id,
                CreateEntryInput {
                    title: "ProvisionedUser".to_owned(),
                    username: "svc_user".to_owned(),
                    password: Some(Zeroizing::new("InitialTemp#00".to_owned())),
                    url: "https://api.example.com/accounts".to_owned(),
                    notes: None,
                    ..Default::default()
                },
            )
            .unwrap();
        let fp = vault.save_to_new_file(&vault_path).unwrap();
        let snap = vault.owner_snapshot();

        let vault_id = Uuid::new_v4();
        let mut workspace = Workspace::open(&cfg_dir).unwrap();
        let action_rev = Uuid::new_v4();
        let reg = Registration {
            id: vault_id,
            name: "TestVault".to_owned(),
            target: VaultTarget {
                database: vault_path,
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: vec![Binding {
                action: SavedAction {
                    id: "local_cli".to_owned(),
                    name: "Run Local CLI".to_owned(),
                    entry: entry_id,
                    url: String::new(),
                    enabled: true,
                    kind: ActionType::Stdin,
                    command: vec![r"C:\Windows\System32\cmd.exe".to_owned(), "/c".to_owned()],
                    executable_sha256: "a".repeat(64),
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
                },
                revision: action_rev,
            }],
            fingerprint: Some(fp),
            credential_epoch: Some(vault_id),
            credential_nonces: BTreeMap::new(),
        };
        workspace.registry.upsert(reg).unwrap();
        workspace.set_unlocked_session(vault_id, convert_owner_snapshot(snap));
        workspace.pause(false, false).unwrap();

        let activity = ActivityStore::new(cfg_dir.join("activity.sqlite"));
        let _ = activity.recover(90).unwrap();
        let grants = GrantStore::open(&cfg_dir, &workspace, &activity).unwrap();

        let vault_provider = Arc::new(InProcessKdbxProvider::new());
        vault_provider.insert_vault(vault_id, vault);
        let transport = Arc::new(MockTransport::default());
        let approvals = Arc::new(ApprovalQueue::default());

        let scoped = ScopedBroker::new(
            workspace,
            grants,
            activity,
            Arc::clone(&approvals),
            vault_provider.clone(),
            transport.clone(),
            cmd_runner,
        );
        let service = BrokerService::from_scoped(scoped);
        Self {
            _dir: dir,
            vault_id,
            group_id,
            entry_id,
            sudo_entry_id,
            acct_entry_id,
            entry_password,
            sudo_password,
            caller: CallerIdentity {
                uid: 0,
                os_sid: Some("S-1-5-21-100-200-300-1001".to_owned()),
            },
            vault_provider,
            transport,
            approvals,
            service,
        }
    }

    fn ctx(&self) -> BrokerRequestContext {
        BrokerRequestContext {
            caller: self.caller.clone(),
            upload: None,
            live: Arc::new(|| true),
            client_key: "test-client".to_owned(),
        }
    }

    async fn enroll_and_approve(&self, token: &str, identity: &str, items: Value) -> Uuid {
        let req = json!({
            "version": PROTOCOL_VERSION,
            "operation": "request_access",
            "token": token,
            "context": { "model": "test-model", "chat_id": "chat-1" },
            "request": {
                "identity": identity,
                "project": "e2e-suite",
                "items": items
            }
        });
        let resp = self.service.dispatch(req, self.ctx()).await;
        assert_eq!(resp["status"], "pending", "enroll resp: {resp}");

        let token_id = {
            let st = self.service.scoped().lock_state();
            let digest = keeper_policy::verifier(token).unwrap();
            st.grants.id_for_verifier(&digest).unwrap()
        };
        let approved = self
            .service
            .scoped()
            .approve_grant(token_id, None, None)
            .unwrap();
        assert_eq!(approved.id, token_id);
        token_id
    }

    fn spawn_auto_approver(&self, approve: bool) -> tokio::task::JoinHandle<()> {
        let queue = Arc::clone(&self.approvals);
        tokio::spawn(async move {
            for _ in 0..200 {
                let pending = queue.pending();
                if !pending.is_empty() {
                    for ticket in pending {
                        queue.resolve(ticket.id, approve);
                    }
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    }
}

#[tokio::test]
async fn discovery_pause_envelope_and_credential_in_params_protection() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());

    // Invalid protocol version.
    let bad_ver = h
        .service
        .dispatch(json!({ "version": 2, "operation": "discover" }), h.ctx())
        .await;
    assert_eq!(bad_ver["error"], "invalid_request");

    // Normal discovery.
    let disc = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "discover",
                "query": "Prod"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(disc["vaults"].as_array().unwrap().len(), 1);
    assert_eq!(disc["vaults"][0]["entries"][0]["title"], "ProdService");

    // Sending secret in parameters fails closed.
    let leaked = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "list_entries",
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "context": { "note": format!("leak-{}", h.entry_password) }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(leaked["error"], "invalid_request");

    // Global pause rejects discover cleanly while allowing access_status later.
    h.service.scoped().set_paused(true, false).unwrap();
    let paused = h
        .service
        .dispatch(json!({ "version": 1, "operation": "discover" }), h.ctx())
        .await;
    assert_eq!(paused["error"], "paused");
}

#[tokio::test]
async fn enrollment_details_extend_release_list_and_cross_caller_isolation() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());
    let tok = sha256_hex(b"tok-lifecycle-secret-123456");
    let items = json!([
        {
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "metadata": true,
            "username": true,
            "url": true,
            "uses": ["https", "local_command"],
            "origins": ["https://api.example.com"]
        }
    ]);
    h.enroll_and_approve(&tok, "agent-alpha", items).await;

    // access_status(details=true) exact projection.
    let details = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "access_status",
                "token": tok,
                "details": true
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(details["status"], "active");
    assert_eq!(details["identity"], "agent-alpha");
    assert_eq!(details["scope"][0]["username"], true);
    assert!(details["scope"][0].get("notes").is_none());
    assert!(details["expires_at"].is_i64());

    // Wrong OS SID rejected as ineligible.
    let mut wrong_ctx = h.ctx();
    wrong_ctx.caller.os_sid = Some("S-1-5-21-999-999-999-9999".to_owned());
    let rejected = h
        .service
        .dispatch(
            json!({ "version": 1, "operation": "list_vaults", "token": tok }),
            wrong_ctx,
        )
        .await;
    assert_eq!(rejected["error"], "ineligible");

    // list_vaults & list_entries respect field projection (username/url returned, notes NOT granted -> omitted).
    let lv = h
        .service
        .dispatch(
            json!({ "version": 1, "operation": "list_vaults", "token": tok }),
            h.ctx(),
        )
        .await;
    assert_eq!(lv["vaults"][0]["name"], "TestVault");

    // Requesting unauthorized `notes` fails closed with `ineligible` (Linux parity).
    let le_notes_denied = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "list_entries",
                "token": tok,
                "fields": ["username", "url", "notes"]
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(le_notes_denied["error"], "ineligible");

    let le = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "list_entries",
                "token": tok,
                "fields": ["username", "url"],
                "include_reviewed": true
            }),
            h.ctx(),
        )
        .await;
    let entry_row = &le["entries"][0];
    assert_eq!(entry_row["title"], "ProdService");
    assert_eq!(entry_row["username"], "deploy");
    assert_eq!(entry_row["url"], "https://api.example.com/login");
    assert!(entry_row.get("notes").is_none());

    // extend_access pending then release_entry removes entry from scope.
    let ext = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "extend_access",
                "token": tok,
                "days": 14
            }),
            h.ctx(),
        )
        .await;
    assert!(matches!(ext["status"].as_str(), Some("pending" | "active")));
    assert!(ext["expires_in"].is_i64());

    let rel = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "release_entry",
                "token": tok,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(rel["status"], "released");
    assert_eq!(rel["cancelled_change"], false);
}

#[tokio::test]
async fn rate_limits_48_and_240_pools_log_sqlite_and_audit_failure_fails_closed() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());
    let tok = sha256_hex(b"tok-rate-limit-123456");
    let items = json!([{
        "vault": h.vault_id.to_string(),
        "entry": h.entry_id.to_string(),
        "metadata": true,
        "username": true
    }]);
    h.enroll_and_approve(&tok, "rate-agent", items).await;

    // Exhaust 48 per-token active requests.
    for i in 0..TOKEN_RATE_LIMIT {
        let resp = h
            .service
            .dispatch(
                json!({ "version": 1, "operation": "list_vaults", "token": tok }),
                h.ctx(),
            )
            .await;
        assert!(resp.get("vaults").is_some(), "request {i} failed: {resp}");
    }
    let blocked = h
        .service
        .dispatch(
            json!({ "version": 1, "operation": "list_vaults", "token": tok }),
            h.ctx(),
        )
        .await;
    assert_eq!(blocked["error"], "busy");

    // Verify SQLite logged "Broker request rate limit".
    {
        let st = h.service.scoped().lock_state();
        let rows = st
            .activity
            .rows(&ActivityQueryFilter {
                action: "Broker request rate limit",
                ..Default::default()
            })
            .unwrap();
        assert!(!rows.is_empty());
        assert_eq!(rows[0].outcome, "Blocked");
    }

    // Exhaust 240 unapproved requests across multiple anonymous client_keys; second active token still succeeds!
    let tok2 = sha256_hex(b"tok-active-pool-654321");
    let items2 = json!([{
        "vault": h.vault_id.to_string(),
        "entry": h.entry_id.to_string(),
        "metadata": true,
        "username": true
    }]);
    h.enroll_and_approve(&tok2, "active-2", items2).await;

    // Reset unapproved counter from the two enrollment requests before measuring full 240 pool.
    h.service
        .scoped()
        .advance_rate_limit_clock(Duration::from_secs(61));
    for i in 0..BROKER_RATE_LIMIT {
        let mut ctx = h.ctx();
        ctx.client_key = format!("anon-caller-{}", i / 40);
        let resp = h
            .service
            .dispatch(json!({ "version": 1, "operation": "discover" }), ctx)
            .await;
        assert!(
            resp.get("vaults").is_some(),
            "unapproved {i} failed: {resp}"
        );
    }
    let mut overflow_ctx = h.ctx();
    overflow_ctx.client_key = "fresh-unapproved".to_owned();
    let unapproved_blocked = h
        .service
        .dispatch(
            json!({ "version": 1, "operation": "discover" }),
            overflow_ctx,
        )
        .await;
    assert_eq!(unapproved_blocked["error"], "busy");

    // Active pool unaffected by unapproved flood.
    let active_ok = h
        .service
        .dispatch(
            json!({ "version": 1, "operation": "list_vaults", "token": tok2 }),
            h.ctx(),
        )
        .await;
    assert!(active_ok.get("vaults").is_some());

    // Advance sliding window > 60s -> original token recovers.
    h.service
        .scoped()
        .advance_rate_limit_clock(Duration::from_secs(61));
    let recovered = h
        .service
        .dispatch(
            json!({ "version": 1, "operation": "list_vaults", "token": tok }),
            h.ctx(),
        )
        .await;
    assert!(recovered.get("vaults").is_some());

    // Corrupt SQLite path -> fail-closed audit_unavailable!
    let bad_dir = TempDir::new().unwrap();
    let cfg = bad_dir.path().to_path_buf();
    let ws = Workspace::open(&cfg).unwrap();
    // Point ActivityStore at a directory path (opening sqlite on a directory ALWAYS fails!).
    let dir_as_db = cfg.join("dir_as_sqlite");
    std::fs::create_dir_all(&dir_as_db).unwrap();
    let bad_activity = ActivityStore::new(dir_as_db);
    let grants = keeper_policy::GrantStore::load_only(cfg.join("tokens.json")).unwrap();
    let bad_broker = ScopedBroker::new(
        ws,
        grants,
        bad_activity,
        Arc::new(ApprovalQueue::default()),
        h.vault_provider.clone(),
        h.transport.clone(),
        BarrierCommandRunner::immediate(),
    );
    // Exhaust small call or force audit log error via rate limit exceed (every 49th hits SQLite):
    for _ in 0..TOKEN_RATE_LIMIT {
        let _ = bad_broker
            .handle_request(json!({ "version": 1, "operation": "discover" }), h.ctx())
            .await;
    }
    let fail_closed = bad_broker
        .handle_request(json!({ "version": 1, "operation": "discover" }), h.ctx())
        .await;
    assert_eq!(fail_closed["error"], "audit_unavailable");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_semaphore_2_rejects_third_concurrent_command_with_busy() {
    // Barrier waits for 2 commands + test driver (3 participants).
    let runner = BarrierCommandRunner::with_barrier(3);
    let h = TestHarness::new(runner.clone());
    let tok = sha256_hex(b"tok-cmd-slots-123456");
    let items = json!([{
        "vault": h.vault_id.to_string(),
        "entry": h.entry_id.to_string(),
        "action": "local_cli",
        "uses": ["local_command"]
    }]);
    h.enroll_and_approve(&tok, "cmd-agent", items).await;

    let req = json!({
        "version": 1,
        "operation": "use_password",
        "token": tok,
        "vault": h.vault_id.to_string(),
        "entry": h.entry_id.to_string(),
        "usage": {
            "type": "local_command",
            "command": ["C:\\Windows\\System32\\cmd.exe", "/c", "whoami"]
        }
    });

    let svc1 = h.service.clone();
    let req1 = req.clone();
    let ctx1 = h.ctx();
    let svc2 = h.service.clone();
    let req2 = req.clone();
    let ctx2 = h.ctx();
    let h1 = tokio::spawn(async move { svc1.dispatch(req1, ctx1).await });
    let h2 = tokio::spawn(async move { svc2.dispatch(req2, ctx2).await });

    while *runner.entered.lock() < 2 {
        runner.entered_notify.notified().await;
    }

    // Third concurrent command immediately hits BoundedSemaphore(2) -> ErrorCode::Busy.
    let third = h.service.dispatch(req.clone(), h.ctx()).await;
    assert_eq!(third["error"], "busy");

    // Release the 2 held barrier slots so tasks 1 & 2 finish cleanly.
    runner.barrier.as_ref().unwrap().wait().await;
    let r1 = h1.await.unwrap();
    let r2 = h2.await.unwrap();
    assert_eq!(r1["outcome"], "dispatched");
    assert_eq!(r2["outcome"], "dispatched");
}

#[tokio::test]
async fn use_password_bound_action_https_results_provision_write_status_and_edits() {
    let runner = BarrierCommandRunner::immediate();
    let h = TestHarness::new(runner.clone());
    let tok = sha256_hex(b"tok-usage-edits-123456");
    let items = json!([
        {
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "metadata": true,
            "username": true,
            "action": "local_cli",
            "edits": ["update_entry", "replace_password"],
            "uses": ["local_command", "https", "https_body", "https_results"],
            "origins": ["https://api.example.com"]
        },
        {
            "vault": h.vault_id.to_string(),
            "entry": h.acct_entry_id.to_string(),
            "uses": ["https_results", "https_body"],
            "origins": ["https://api.example.com"]
        },
        {
            "vault": h.vault_id.to_string(),
            "group": h.group_id.to_string(),
            "edits": ["create_entry"]
        }
    ]);
    let grant_id = h.enroll_and_approve(&tok, "use-agent", items).await;

    // 1. Bound action invocation.
    let bound_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "action": "local_cli"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(bound_res["outcome"], "succeeded");
    assert_eq!(runner.recorded.lock().len(), 1);

    // 2. HTTPS fire-and-forget + failure timeout -> uncertain + secret scrubbing.
    let https_ok = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https",
                    "url": "https://api.example.com/hook",
                    "auth": "bearer",
                    "method": "POST",
                    "json": { "token": "{{password}}" }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(https_ok["outcome"], "succeeded", "https_ok: {https_ok}");
    assert_eq!(https_ok["http_status"], 204);

    // 3. Provision account (POST write with receipt & owner approval updates KDBX4 entry password).
    let prov_receipt = Uuid::new_v4();
    let approver = h.spawn_auto_approver(true);
    let prov_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "receipt": prov_receipt.to_string(),
                "provision": {
                    "entry": h.acct_entry_id.to_string(),
                    "body_type": "json",
                    "fields": { "username": "username", "password": "password" }
                },
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "approve_write_once": true,
                    "request": {
                        "path": "/accounts",
                        "auth": "bearer",
                        "method": "POST"
                    },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    approver.await.unwrap();
    assert_eq!(prov_res["outcome"], "succeeded", "prov_res: {prov_res}");
    assert_eq!(prov_res["http_status"], 201);
    assert_eq!(prov_res["data"], json!([{ "id": "acct-99" }]));

    // Linux parity: non-destructive account provisioning reads existing KDBX4 password without overwriting it!
    let unchanged_pw = h
        .vault_provider
        .with_vault(h.vault_id, |v| v.entry_password(h.acct_entry_id))
        .unwrap();
    assert_eq!(unchanged_pw.as_str(), "InitialTemp#00");
    let last_prov = h.transport.provisions.lock().last().unwrap().clone();
    assert_eq!(
        last_prov.account_secret.as_ref().unwrap().password.as_str(),
        "InitialTemp#00"
    );

    // Check write_status for the receipt.
    let ws = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "write_status",
                "token": tok,
                "receipt": prov_receipt.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(ws["status"], "succeeded");
    assert_eq!(ws["http_status"], 201);

    // 4. request_edit / edit_status: root creation rejected with ChooseEntryGroup, group creation pending -> owner approves -> applied in KDBX4.
    let root_id = h
        .vault_provider
        .with_vault(h.vault_id, |v| Ok(v.root_uuid()))
        .unwrap();
    let root_edit = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_edit",
                "token": tok,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "create_entry",
                    "vault": h.vault_id.to_string(),
                    "parent": root_id.to_string(),
                    "fields": { "title": "RootDisallowed" }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(root_edit["error"], "choose_entry_group");

    let create_req_id = Uuid::new_v4();
    let create_edit = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_edit",
                "token": tok,
                "request": {
                    "id": create_req_id.to_string(),
                    "operation": "create_entry",
                    "vault": h.vault_id.to_string(),
                    "parent": h.group_id.to_string(),
                    "password_source": "generate",
                    "fields": { "title": "CreatedByAgent", "username": "bot" }
                }
            }),
            h.ctx(),
        )
        .await;
    assert!(matches!(
        create_edit["status"].as_str(),
        Some("pending" | "applied")
    ));
    if create_edit["status"] == "pending" {
        let approved = h
            .service
            .scoped()
            .approve_edit(grant_id, create_req_id, None)
            .await
            .unwrap();
        assert_eq!(approved.status, "applied");
        assert!(approved.result.is_some());
    }
    let edit_stat = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "edit_status",
                "token": tok,
                "id": create_req_id.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(edit_stat["status"], "applied");
}

#[tokio::test]
async fn ssh_sudo_invariant_tofu_pin_mismatch_upload_download_and_reuse() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());

    // Token A without ssh_sudo.
    let tok_no_sudo = sha256_hex(b"tok-ssh-nosudo-12345");
    h.enroll_and_approve(
        &tok_no_sudo,
        "ssh-no-sudo",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "uses": ["ssh_exec", "ssh_sftp"],
            "origins": ["ssh://ssh.example.com:22"]
        }]),
    )
    .await;

    let denied_sudo = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_exec",
                "token": tok_no_sudo,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "command": "id",
                "sudo": true
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(denied_sudo["error"], "ineligible");

    // Token B with ssh_exec + ssh_sudo + ssh_sftp and sudo_entry.
    let tok = sha256_hex(b"tok-ssh-full-123456");
    h.enroll_and_approve(
        &tok,
        "ssh-full",
        json!([
            {
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "uses": ["ssh_exec", "ssh_sudo", "ssh_sftp"],
                "origins": ["ssh://ssh.example.com:22"]
            },
            {
                "vault": h.vault_id.to_string(),
                "entry": h.sudo_entry_id.to_string(),
                "uses": ["ssh_exec", "ssh_sudo"],
                "origins": ["ssh://ssh.example.com:22"]
            }
        ]),
    )
    .await;

    // Enable ssh_reuse so reuse permits are issued when approved with reuse_minutes.
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::SshReuse, true)
            .unwrap();
    }

    // Trigger TOFU pin prompt on first ssh_exec, then retry with pinned key and reuse_minutes=5!
    let pin1 = "a".repeat(64);
    *h.transport.next_ssh_tofu_pin.lock() = Some(pin1.clone());
    *h.transport.expected_ssh_host_fp.lock() = Some(pin1.clone());

    let queue = h.approvals.clone();
    let approver = tokio::spawn(async move {
        let mut resolved = 0;
        for _ in 0..200 {
            for ticket in queue.pending() {
                queue.resolve(ticket.id, true);
                resolved += 1;
            }
            if resolved >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    let res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_exec",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "command": "whoami",
                "sudo": true,
                "sudo_entry": h.sudo_entry_id.to_string(),
                "reuse_minutes": 5
            }),
            h.ctx(),
        )
        .await;
    approver.await.unwrap();
    assert_eq!(res["outcome"], "succeeded", "ssh_exec resp: {res}");
    assert_eq!(res["exit_code"], 0);
    assert_eq!(res["reuse_expires_in"], 300);
    // Sudo password scrubbed from stdout!
    assert!(!res["stdout"].as_str().unwrap().contains(&h.sudo_password));

    // Reuse permit avoids needing another approval on second ssh_exec!
    let res2 = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_exec",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "command": "uname -a",
                "sudo": true,
                "reuse_minutes": 5
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(res2["outcome"], "succeeded");

    // Server presenting an unexpected host key (without repin) returns host_key_mismatch.
    let bad_fp = "b".repeat(64);
    let prev_fp = h.transport.expected_ssh_host_fp.lock().clone();
    *h.transport.expected_ssh_host_fp.lock() = Some(bad_fp.clone());
    let mismatch = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_exec",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "command": "date"
            }),
            h.ctx(),
        )
        .await;
    *h.transport.expected_ssh_host_fp.lock() = prev_fp;
    assert_eq!(mismatch["error"], "host_key_mismatch");

    // ssh_download text + base64 + truncation.
    *h.transport.ssh_download_bytes.lock() =
        Some(format!("cfg password={}\n", h.entry_password).into_bytes());
    let approver_dl = h.spawn_auto_approver(true);
    let dl = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_download",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "remote_path": "/etc/app.conf",
                "encoding": "text"
            }),
            h.ctx(),
        )
        .await;
    approver_dl.await.unwrap();
    assert_eq!(dl["outcome"], "succeeded");
    assert!(!dl["content"].as_str().unwrap().contains(&h.entry_password));
}

#[tokio::test]
async fn console_guest_and_workflow_end_to_end() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());
    let tok = sha256_hex(b"tok-subsystems-123456");
    h.enroll_and_approve(
        &tok,
        "subsystems",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "uses": ["https_results", "https_body"],
            "origins": ["https://api.example.com"]
        }]),
    )
    .await;

    let console_req = json!({
        "origin": "https://api.example.com",
        "login": {
            "path": "/api/login",
            "method": "POST",
            "json": { "username": "{{username}}", "password": "{{password}}" },
            "capture": { "sid": "/data/ticket" }
        },
        "connect": {
            "path": "/api/vncproxy",
            "method": "POST",
            "auth": "session",
            "headers": { "Authorization": "Bearer {{session.sid}}" },
            "capture": { "port": "/data/port", "ticket": "/data/ticket" }
        },
        "socket": {
            "path": "/websockify",
            "headers": { "Cookie": "PVEAuthCookie={{session.sid}}" },
            "query": { "port": "{{session.port}}", "vncticket": "{{session.ticket}}" },
            "password": "{{session.ticket}}"
        }
    });

    // Enable console_open reuse permits so reuse_minutes is issued.
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_guest_auto_approval(keeper_policy::GuestAutoApprovalKey::ConsoleOpen, true)
            .unwrap();
    }

    // Console open -> view status_only -> view image -> input -> close -> expire.
    let app_c = h.spawn_auto_approver(true);
    let opened = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_open",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "request": console_req,
                "reuse_minutes": 10
            }),
            h.ctx(),
        )
        .await;
    app_c.await.unwrap();
    assert!(opened["console"].as_str().is_some(), "opened: {opened}");
    assert_eq!(opened["expires_in"], 900);
    assert_eq!(opened["reuse_expires_in"], 600);
    let console_id = opened["console"].as_str().unwrap().to_owned();

    let status_view = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_view",
                "token": tok,
                "console": console_id,
                "status_only": true
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(status_view["width"], 1024);
    assert_eq!(status_view["changed"], true);

    let img_view = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_view",
                "token": tok,
                "console": console_id,
                "image": true
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(img_view["scale"], 2);
    assert!(!img_view["png_base64"].as_str().unwrap().is_empty());

    let cin = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_input",
                "token": tok,
                "console": console_id,
                "events": [{ "key": "Enter" }, { "text": "ls" }, { "x": 10, "y": 20 }]
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(cin["outcome"], "succeeded");

    let cclose = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_close",
                "token": tok,
                "console": console_id
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(cclose["outcome"], "succeeded");

    let after_close = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_view",
                "token": tok,
                "console": console_id,
                "status_only": true
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(after_close["error"], "console_closed");

    // Guest run (multiline command + Linux GuestWorkflowDescriptor) -> live guest_status poll -> guest_release.
    let guest_rec = Uuid::new_v4();
    let app_g = h.spawn_auto_approver(true);
    let grun = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "guest_run",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "receipt": guest_rec.to_string(),
                "command": "uname -a\nid",
                "workflow": {
                    "origin": "https://api.example.com",
                    "body_type": "json",
                    "command_field": "command",
                    "job_query": "pid",
                    "submit": {
                        "request": { "path": "/guest/exec", "auth": "bearer", "method": "POST" },
                        "job_path": "/data/pid"
                    },
                    "poll": {
                        "request": { "path": "/guest/status", "auth": "bearer", "method": "GET" },
                        "result": { "path": "/data", "columns": ["exited", "pid", "out"] }
                    }
                }
            }),
            h.ctx(),
        )
        .await;
    app_g.await.unwrap();
    assert_eq!(grun["id"], guest_rec.to_string(), "grun: {grun}");
    assert_eq!(grun["outcome"], "succeeded");
    assert!(grun.get("reuse_expires_in").is_none());

    let gstat = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "guest_status",
                "token": tok,
                "receipt": guest_rec.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(gstat["outcome"], "succeeded", "gstat: {gstat}");
    assert_eq!(gstat["data"][0]["pid"], "4242");
    assert_eq!(gstat["data"][0]["out"], "Linux guest 6.8");

    let grel = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "guest_release",
                "token": tok,
                "receipt": guest_rec.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(grel["outcome"], "released");

    let gone = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "guest_status",
                "token": tok,
                "receipt": guest_rec.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(gone["error"], "guest_job_unavailable");

    // Reviewed Workflow enrollment + capture_id substitution across steps.
    *h.transport.guest_acknowledged.lock() = false;
    *h.transport.workflow_capture_id.lock() = Some(42);
    let wf_id = Uuid::new_v4();
    let wf_tok = sha256_hex(b"tok-workflow-only-123456");
    let app_wf = h.spawn_auto_approver(true);
    let wf_req = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": wf_tok,
                "enrollment": {
                    "identity": "wf-runner",
                    "project": "deploy-flow"
                },
                "request": {
                    "id": wf_id.to_string(),
                    "vault": h.vault_id.to_string(),
                    "entry": h.entry_id.to_string(),
                    "origin": "https://api.example.com",
                    "minutes": 30,
                    "steps": [
                        {
                            "name": "create_job",
                            "kind": "write",
                            "capture_id": true,
                            "request": {
                                "path": "/jobs",
                                "auth": "bearer",
                                "method": "POST"
                            },
                            "result": { "path": "", "scalar": "id" }
                        },
                        {
                            "name": "run_guest",
                            "kind": "guest",
                            "command": "tail {create_job}",
                            "request": {
                                "body_type": "json",
                                "command_field": "command",
                                "job_query": "pid",
                                "submit": {
                                    "request": {
                                        "path": "/jobs/{create_job}/guest",
                                        "auth": "bearer",
                                        "method": "POST",
                                        "json": { "job_id": { "$from": "create_job" } }
                                    },
                                    "job_path": "/data/pid"
                                },
                                "poll": {
                                    "request": {
                                        "path": "/jobs/{create_job}/status",
                                        "auth": "bearer",
                                        "method": "GET"
                                    },
                                    "result": { "path": "/data", "columns": ["exited"] }
                                }
                            }
                        }
                    ]
                }
            }),
            h.ctx(),
        )
        .await;
    app_wf.await.unwrap();
    assert_eq!(wf_req["id"], wf_id.to_string(), "wf_req: {wf_req}");
    assert!(wf_req["receipts"]["create_job"].as_str().is_some());
    assert!(wf_req["receipts"]["run_guest"].as_str().is_some());

    // Workflow-only token cannot invoke generic list_vaults!
    let forbidden_non_wf = h
        .service
        .dispatch(
            json!({ "version": 1, "operation": "list_vaults", "token": wf_tok }),
            h.ctx(),
        )
        .await;
    assert_eq!(forbidden_non_wf["error"], "ineligible");

    // Step 1 write executes and captures 42.
    let step1 = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_run",
                "token": wf_tok,
                "workflow": wf_id.to_string(),
                "step": "create_job"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(step1["outcome"], "succeeded");

    // Step 2 guest substitutes `{create_job}` -> `42` and `{ "$from": "create_job" }` -> `42`
    // WITHOUT any second owner approval prompt (approved_step bypass!).
    let step2 = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_run",
                "token": wf_tok,
                "workflow": wf_id.to_string(),
                "step": "run_guest"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(step2["outcome"], "succeeded", "step2: {step2}");
    let last_req = h.transport.https_results.lock().last().unwrap().clone();
    assert_eq!(last_req.descriptor["request"]["path"], "/jobs/42/guest");
    assert_eq!(last_req.descriptor["request"]["json"]["job_id"], 42);
    assert_eq!(last_req.descriptor["request"]["json"]["command"], "tail 42");
}

#[tokio::test]
async fn ipc_server_two_phase_binary_upload_handshake_over_mock_pipe() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());
    let tok = sha256_hex(b"tok-ipc-pipe-123456");
    h.enroll_and_approve(
        &tok,
        "pipe-agent",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "uses": ["https_results", "https_body", "ssh_sftp"],
            "origins": ["https://api.example.com", "ssh://ssh.example.com:22"]
        }]),
    )
    .await;

    let sid = h.caller.os_sid.clone().unwrap();
    let pipe_cfg = PipeServerConfig::new(
        r"\\.\pipe\keeper-broker-e2e-test".to_owned(),
        format!("D:P(A;;GA;;;{sid})"),
        vec![sid.clone()],
    )
    .unwrap();
    let mock_pipe = Arc::new(MockPipeServer::bind(pipe_cfg));
    let client = mock_pipe.client_for_peer(4242, &sid);

    let server = BrokerServer::with_config(
        h.service.clone(),
        BrokerServerConfig {
            peer_mapping: PeerCallerMapping::WindowsSid,
            ..Default::default()
        },
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move {
        let _ = server.serve(mock_pipe, shutdown_rx).await;
    });

    // Two-phase `{"upload":true}\n` binary upload on use_password https_results.
    let binary_payload = b"hello-binary-artifact-payload-\x00\x01\xfe\xff".to_vec();
    let payload_sha = sha256_hex(&binary_payload);
    let stream = client
        .connect(r"\\.\pipe\keeper-broker-e2e-test")
        .await
        .unwrap();
    let (r_half, mut w_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(r_half);

    let req = json!({
        "version": 1,
        "operation": "use_password",
        "token": tok,
        "vault": h.vault_id.to_string(),
        "entry": h.entry_id.to_string(),
        "upload": {
            "size": binary_payload.len(),
            "sha256": payload_sha
        },
        "usage": {
            "type": "https_results",
            "origin": "https://api.example.com",
            "approve_write_once": true,
            "request": {
                "path": "/upload",
                "auth": "bearer",
                "method": "POST",
                "raw_body": { "content_type": "application/octet-stream" }
            },
            "result": { "path": "", "columns": ["id"] }
        }
    });
    let mut frame = serde_json::to_vec(&req).unwrap();
    frame.push(b'\n');
    w_half.write_all(&frame).await.unwrap();
    w_half.flush().await.unwrap();

    // First response MUST be exact `{"upload":true}\n` prompt!
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line, "{\"upload\":true}\n");

    // Stream exact binary bytes without delimiter.
    w_half.write_all(&binary_payload).await.unwrap();
    w_half.flush().await.unwrap();

    // Final response arrives (read_results may request owner review when review_results is enabled).
    let approver = h.spawn_auto_approver(true);
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    approver.await.unwrap();
    let reply: Value = serde_json::from_str(line.trim_end()).unwrap();
    assert_eq!(reply["outcome"], "succeeded", "upload reply: {reply}");
    assert_eq!(
        h.transport
            .https_results
            .lock()
            .last()
            .unwrap()
            .upload
            .as_deref(),
        Some(binary_payload.as_slice())
    );

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_server_accepts_unix_local_transport_and_ssh_upload_handshake() {
    use keeper_win_sandbox::ipc::mock_pipe::UnixLocalTransportServer;
    use std::os::unix::fs::MetadataExt;

    let mut h = TestHarness::new(BarrierCommandRunner::immediate());
    let current_uid = std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(0);
    h.caller = CallerIdentity {
        uid: current_uid as i64,
        os_sid: None,
    };

    let tok = sha256_hex(b"tok-unix-ipc-123456");
    h.enroll_and_approve(
        &tok,
        "unix-agent",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "uses": ["ssh_sftp"],
            "origins": ["ssh://ssh.example.com:22"]
        }]),
    )
    .await;

    let sock_dir = TempDir::new().unwrap();
    let sock_path = sock_dir.path().join("broker.sock");
    let unix_server = Arc::new(
        UnixLocalTransportServer::bind(&sock_path, current_uid, "S-1-5-21-100-200-300-1001")
            .unwrap(),
    );

    let server = BrokerServer::with_config(
        h.service.clone(),
        BrokerServerConfig {
            peer_mapping: PeerCallerMapping::UnixUid {
                uid: current_uid as i64,
            },
            ..Default::default()
        },
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move {
        let _ = server.serve(unix_server, shutdown_rx).await;
    });

    let stream = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    let (r_half, mut w_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(r_half);

    let upload_data = b"ssh-uploaded-config-bytes\n".to_vec();
    let req = json!({
        "version": 1,
        "operation": "ssh_upload",
        "token": tok,
        "vault": h.vault_id.to_string(),
        "entry": h.entry_id.to_string(),
        "origin": "ssh://ssh.example.com:22",
        "remote_path": "/tmp/cfg.txt",
        "mode": "0640",
        "upload": {
            "size": upload_data.len(),
            "sha256": sha256_hex(&upload_data)
        }
    });
    let mut frame = serde_json::to_vec(&req).unwrap();
    frame.push(b'\n');
    w_half.write_all(&frame).await.unwrap();
    w_half.flush().await.unwrap();

    let app = h.spawn_auto_approver(true);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line, "{\"upload\":true}\n");

    w_half.write_all(&upload_data).await.unwrap();
    w_half.flush().await.unwrap();

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    app.await.unwrap();
    let reply: Value = serde_json::from_str(line.trim_end()).unwrap();
    assert_eq!(reply["outcome"], "succeeded", "ssh_upload reply: {reply}");
    assert_eq!(reply["bytes_written"], upload_data.len());
    assert_eq!(h.transport.ssh_uploads.lock()[0].upload_bytes, upload_data);

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
}

#[tokio::test]
async fn console_view_defaults_image_and_rejects_contradictory_flags() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());
    let tok = sha256_hex(b"tok-console-default-image-123456");
    h.enroll_and_approve(
        &tok,
        "console-image-agent",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "uses": ["https_results", "https_body"],
            "origins": ["https://api.example.com"]
        }]),
    )
    .await;

    let app = h.spawn_auto_approver(true);
    let opened = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_open",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "request": {
                    "origin": "https://api.example.com",
                    "login": {
                        "path": "/api/login",
                        "method": "POST",
                        "json": { "username": "{{username}}", "password": "{{password}}" },
                        "capture": { "sid": "/data/ticket" }
                    },
                    "connect": {
                        "path": "/api/vncproxy",
                        "method": "POST",
                        "auth": "session",
                        "headers": { "Authorization": "Bearer {{session.sid}}" },
                        "capture": { "port": "/data/port", "ticket": "/data/ticket" }
                    },
                    "socket": {
                        "path": "/websockify",
                        "headers": { "Cookie": "PVEAuthCookie={{session.sid}}" },
                        "query": { "port": "{{session.port}}", "vncticket": "{{session.ticket}}" },
                        "password": "{{session.ticket}}"
                    }
                }
            }),
            h.ctx(),
        )
        .await;
    app.await.unwrap();
    let console_id = opened["console"].as_str().unwrap().to_owned();

    // Omitting `"image"` (and `"status_only"`) defaults `image` to `true` and returns PNG.
    let default_view = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_view",
                "token": tok,
                "console": console_id
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(default_view["scale"], 2, "default_view: {default_view}");
    assert!(
        !default_view["png_base64"].as_str().unwrap().is_empty(),
        "expected PNG when image omitted"
    );

    // Passing contradictory `image: true` and `status_only: true` fails with `invalid_request`.
    let invalid = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_view",
                "token": tok,
                "console": console_id,
                "image": true,
                "status_only": true
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(invalid["error"], "invalid_request", "invalid: {invalid}");
}

#[tokio::test]
async fn ssh_exec_sudo_preserves_password_and_populates_custom_attribute_sudo_password() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());
    let tok = sha256_hex(b"tok-ssh-sudo-custom-attr-123456");
    h.enroll_and_approve(
        &tok,
        "ssh-sudo-check-agent",
        json!([
            {
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "uses": ["ssh_exec", "ssh_sudo"],
                "origins": ["ssh://ssh.example.com:22"]
            },
            {
                "vault": h.vault_id.to_string(),
                "entry": h.sudo_entry_id.to_string(),
                "uses": ["ssh_exec", "ssh_sudo"],
                "origins": ["ssh://ssh.example.com:22"]
            }
        ]),
    )
    .await;

    let app = h.spawn_auto_approver(true);
    let res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_exec",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "command": "id",
                "sudo": true,
                "sudo_entry": h.sudo_entry_id.to_string()
            }),
            h.ctx(),
        )
        .await;
    app.await.unwrap();
    assert_eq!(res["outcome"], "succeeded", "ssh_exec resp: {res}");
    assert!(!res["stdout"].as_str().unwrap().contains(&h.entry_password));
    assert!(!res["stdout"].as_str().unwrap().contains(&h.sudo_password));

    let recorded = h.transport.ssh_execs.lock().last().unwrap().clone();
    assert_eq!(recorded.secret.password.as_str(), h.entry_password);
    assert_eq!(
        recorded
            .secret
            .custom_attributes
            .get("sudo_password")
            .map(|z| z.as_str()),
        Some(h.sudo_password.as_str())
    );
}

#[tokio::test]
async fn custom_attributes_and_all_six_entry_fields_and_bound_saved_actions() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());
    let attr_secret = "AttrSecret#XYZ789".to_owned();
    h.vault_provider
        .with_vault_mut(h.vault_id, |v| {
            v.set_entry_custom_attribute(h.entry_id, "api_token", &attr_secret, true)?;
            Ok(())
        })
        .unwrap();
    let refreshed_snap = h
        .vault_provider
        .with_vault(h.vault_id, |v| Ok(v.owner_snapshot()))
        .unwrap();
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_unlocked_session(h.vault_id, convert_owner_snapshot(refreshed_snap));
        let mut reg = st.workspace.registry.get(h.vault_id).unwrap().clone();
        reg.bindings.push(Binding {
            action: SavedAction {
                id: "bearer_api".to_owned(),
                name: "Bearer API Call".to_owned(),
                entry: h.entry_id,
                url: "https://api.example.com/v1/items".to_owned(),
                enabled: true,
                kind: ActionType::Bearer,
                command: Vec::new(),
                executable_sha256: String::new(),
                prompt_variable: String::new(),
                accepts_input: false,
                method: "POST".to_owned(),
                request_json: r#"{"secret":"{{password}}"}"#.to_owned(),
                browser: None,
                opaque: false,
                headers: vec![("X-Env".to_owned(), "prod".to_owned())],
                query: vec![("page".to_owned(), "2".to_owned())],
                environment: Vec::new(),
                prompt_contains: String::new(),
                result_request: String::new(),
                certificate_sha256: "c".repeat(64),
            },
            revision: Uuid::new_v4(),
        });
        reg.bindings.push(Binding {
            action: SavedAction {
                id: "results_api".to_owned(),
                name: "Bound Results Read".to_owned(),
                entry: h.entry_id,
                url: "https://api.example.com".to_owned(),
                enabled: true,
                kind: ActionType::Results,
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
                result_request: json!({
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "certificate_sha256": "d".repeat(64),
                    "request": { "path": "/bound-results", "auth": "bearer", "method": "GET" },
                    "result": { "path": "", "columns": ["id"] }
                })
                .to_string(),
                certificate_sha256: String::new(),
            },
            revision: Uuid::new_v4(),
        });
        let validated = reg.validated().unwrap();
        st.workspace.registry.upsert(validated).unwrap();
    }

    // Parameter leak check catches custom attribute secrets as well.
    let leaked_attr = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "list_entries",
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "context": { "note": format!("leak-{attr_secret}") }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(leaked_attr["error"], "invalid_request");

    let tok_bearer = sha256_hex(b"tok-bound-bearer-and-fields-123456");
    h.enroll_and_approve(
        &tok_bearer,
        "bound-bearer-agent",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "metadata": true,
            "username": true,
            "url": true,
            "notes": true,
            "action": "bearer_api",
            "uses": ["https", "https_body", "https_results"],
            "origins": ["https://api.example.com"]
        }, {
            "vault": h.vault_id.to_string(),
            "entry": h.acct_entry_id.to_string(),
            "uses": ["https_body", "https_results"],
            "origins": ["https://api.example.com"]
        }]),
    )
    .await;

    let le = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "list_entries",
                "token": tok_bearer,
                "fields": ["username", "url", "notes", "has_totp", "custom_attribute_keys", "attachments"]
            }),
            h.ctx(),
        )
        .await;
    let row = &le["entries"][0];
    assert_eq!(row["username"], "deploy", "row: {row}");
    assert_eq!(row["url"], "https://api.example.com/login");
    assert_eq!(row["notes"], "Confidential operational note");
    assert_eq!(row["has_totp"], true);
    let keys = row["custom_attribute_keys"].as_array().unwrap();
    assert!(keys.iter().any(|v| v == "api_token"), "keys: {keys:?}");
    assert_eq!(row["attachments"], json!([]));

    let app_b = h.spawn_auto_approver(true);
    let bearer_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_bearer,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "action": "bearer_api"
            }),
            h.ctx(),
        )
        .await;
    app_b.await.unwrap();
    assert_eq!(
        bearer_res["outcome"], "succeeded",
        "bearer_res: {bearer_res}"
    );
    let hreq = h.transport.https_actions.lock().last().unwrap().clone();
    assert_eq!(hreq.usage_type, "https_bearer_get");
    assert_eq!(hreq.headers.get("X-Env").map(String::as_str), Some("prod"));
    assert_eq!(hreq.query.get("page").map(String::as_str), Some("2"));
    assert_eq!(
        hreq.certificate_sha256.as_deref(),
        Some("c".repeat(64).as_str())
    );
    assert_eq!(
        hreq.secret
            .custom_attributes
            .get("api_token")
            .map(|z| z.as_str()),
        Some(attr_secret.as_str())
    );

    let tok_results = sha256_hex(b"tok-bound-results-action-123456");
    h.enroll_and_approve(
        &tok_results,
        "bound-results-agent",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "action": "results_api",
            "uses": ["https_results"],
            "origins": ["https://api.example.com"]
        }]),
    )
    .await;
    let app_r = h.spawn_auto_approver(true);
    let results_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_results,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "action": "results_api"
            }),
            h.ctx(),
        )
        .await;
    app_r.await.unwrap();
    assert_eq!(
        results_res["outcome"], "succeeded",
        "results_res: {results_res}"
    );
    let rreq = h.transport.https_results.lock().last().unwrap().clone();
    assert_eq!(rreq.descriptor["request"]["path"], "/bound-results");
    assert_eq!(
        rreq.certificate_sha256.as_deref(),
        Some("d".repeat(64).as_str())
    );
    assert_eq!(
        rreq.secret
            .custom_attributes
            .get("api_token")
            .map(|z| z.as_str()),
        Some(attr_secret.as_str())
    );

    // Post-provision workspace snapshot sync reflects the updated account password revision.
    let prov_receipt = Uuid::new_v4();
    let app_p = h.spawn_auto_approver(true);
    let prov = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_bearer,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "receipt": prov_receipt.to_string(),
                "provision": {
                    "entry": h.acct_entry_id.to_string(),
                    "body_type": "json",
                    "fields": { "username": "username", "password": "password" }
                },
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "approve_write_once": true,
                    "request": { "path": "/accounts", "auth": "bearer", "method": "POST" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    app_p.await.unwrap();
    assert_eq!(prov["outcome"], "succeeded", "prov: {prov}");
    let synced_fp = {
        let st = h.service.scoped().lock_state();
        st.workspace
            .registry
            .get(h.vault_id)
            .unwrap()
            .fingerprint
            .clone()
    };
    assert!(synced_fp.is_some());
}

#[tokio::test]
async fn https_body_templates_networked_command_upload_and_sandbox_fail_closed() {
    let runner = BarrierCommandRunner::immediate();
    let h = TestHarness::new(runner.clone());
    let tok = sha256_hex(b"tok-https-body-and-netcmd-123456");
    h.enroll_and_approve(
        &tok,
        "netcmd-agent",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "uses": ["https", "https_results", "networked_command", "local_command"],
            "origins": ["https://api.example.com"]
        }]),
    )
    .await;

    // 1. https_results with `login` or secret `query` template MUST require `https_body`
    //    and report the missing `https_body` use explicitly.
    let denied_login = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "login": {
                        "path": "/login",
                        "method": "POST",
                        "json": { "u": "{{username}}", "p": "{{password}}" },
                        "capture": { "sid": "/token" }
                    },
                    "request": {
                        "path": "/me",
                        "auth": "session",
                        "headers": { "Authorization": "Bearer {{session.sid}}" }
                    },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        denied_login["error"], "ineligible",
        "denied_login: {denied_login}"
    );
    assert!(
        denied_login["detail"]
            .as_str()
            .unwrap_or("")
            .contains("https_body"),
        "denied_login detail should name missing https_body: {denied_login}"
    );

    let denied_body_tmpl = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https",
                    "url": "https://api.example.com/tmpl",
                    "auth": "template",
                    "method": "POST",
                    "json": { "secret": "{{password}}" }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        denied_body_tmpl["error"], "ineligible",
        "denied_body_tmpl: {denied_body_tmpl}"
    );
    assert!(
        denied_body_tmpl["detail"]
            .as_str()
            .unwrap_or("")
            .contains("https_body"),
        "denied_body_tmpl detail should name missing https_body: {denied_body_tmpl}"
    );

    // Header-only `X-API-Key: {{password}}` on `https_results` succeeds WITHOUT `https_body`!
    let header_only_approver = h.spawn_auto_approver(true);
    let allowed_header_tmpl = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "request": {
                        "path": "/tmpl",
                        "auth": "template",
                        "method": "GET",
                        "headers": { "X-API-Key": "{{password}}" }
                    },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    header_only_approver.await.unwrap();
    assert_eq!(
        allowed_header_tmpl["outcome"], "succeeded",
        "header-only template should work without https_body: {allowed_header_tmpl}"
    );

    // Origin mismatch diagnostic explicitly names requested and approved origins.
    let denied_origin = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://other.example.com",
                    "request": { "path": "/me", "auth": "bearer", "method": "GET" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(denied_origin["error"], "ineligible");
    let origin_detail = denied_origin["detail"].as_str().unwrap_or("");
    assert!(
        origin_detail.contains("https://other.example.com:443/")
            && origin_detail.contains("https://api.example.com:443/"),
        "origin mismatch detail should name requested & approved origins: {denied_origin}"
    );

    let denied_guest = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "guest_run",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "receipt": Uuid::new_v4().to_string(),
                "command": "uname",
                "workflow": {
                    "origin": "https://api.example.com",
                    "login": {
                        "path": "/login",
                        "method": "POST",
                        "json": { "u": "{{username}}", "p": "{{password}}" },
                        "capture": { "sid": "/token" }
                    },
                    "body_type": "json",
                    "command_field": "command",
                    "job_query": "pid",
                    "submit": {
                        "request": {
                            "path": "/guest/exec",
                            "auth": "session",
                            "method": "POST",
                            "headers": { "Authorization": "Bearer {{session.sid}}" }
                        },
                        "job_path": "/data/pid"
                    },
                    "poll": {
                        "request": { "path": "/guest/status", "auth": "bearer", "method": "GET" },
                        "result": { "path": "/data", "columns": ["exited"] }
                    }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        denied_guest["error"], "ineligible",
        "denied_guest: {denied_guest}"
    );

    let denied_wf = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": tok,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "vault": h.vault_id.to_string(),
                    "entry": h.entry_id.to_string(),
                    "origin": "https://api.example.com",
                    "steps": [{
                        "name": "s1",
                        "kind": "write",
                        "request": {
                            "path": "/wf/tmpl",
                            "auth": "template",
                            "method": "POST",
                            "headers": { "X-Attr": "{{attr.api_token}}" }
                        },
                        "result": { "path": "", "scalar": "id" }
                    }]
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(denied_wf["error"], "ineligible", "denied_wf: {denied_wf}");

    // 2. NetworkedCommand binary upload works WITHOUT `https_body`, uses Socks5HttpsProxy for https://, and passes `input_bytes`.
    let upload_bytes = b"networked-command-stdin-\x00\x01\xff".to_vec();
    let mut upload_ctx = h.ctx();
    upload_ctx.upload = Some(upload_bytes.clone());
    let net_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "upload": {
                    "size": upload_bytes.len(),
                    "sha256": sha256_hex(&upload_bytes)
                },
                "usage": {
                    "type": "networked_command",
                    "origin": "https://api.example.com",
                    "command": [r"C:\Windows\System32\cmd.exe", "/c"],
                    "prompt_variable": "GIT_ASKPASS",
                    "prompt_contains": "Password:"
                }
            }),
            upload_ctx,
        )
        .await;
    assert_eq!(net_res["outcome"], "dispatched", "net_res: {net_res}");
    let recorded_net = runner.recorded.lock().last().unwrap().clone();
    assert_eq!(
        recorded_net.input_bytes.as_ref().map(|z| z.as_slice()),
        Some(upload_bytes.as_slice())
    );
    assert!(recorded_net.spec.requires_wfp());
    assert!(recorded_net.spec.validate(true).is_ok());
    assert!(recorded_net.spec.validate(false).is_err());

    // 3. Unused binary upload on `local_command` is rejected with `invalid_request`.
    let mut bad_upload_ctx = h.ctx();
    bad_upload_ctx.upload = Some(upload_bytes.clone());
    let bad_local = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "upload": {
                    "size": upload_bytes.len(),
                    "sha256": sha256_hex(&upload_bytes)
                },
                "usage": {
                    "type": "local_command",
                    "command": [r"C:\Windows\System32\cmd.exe", "/c"]
                }
            }),
            bad_upload_ctx,
        )
        .await;
    assert_eq!(
        bad_local["error"], "invalid_request",
        "bad_local: {bad_local}"
    );
    assert!(
        bad_local["detail"]
            .as_str()
            .unwrap()
            .contains("Binary upload is only valid with"),
        "bad_local: {bad_local}"
    );

    // 4. SandboxCommandRunner::run fails closed on non-Windows hosts (and on SHA-256 mismatch on Windows).
    #[cfg(not(windows))]
    {
        let err = keeper_broker::SandboxCommandRunner
            .run(recorded_net)
            .await
            .unwrap_err();
        let proto = err.into_protocol_error(&[]);
        assert_eq!(proto.error, keeper_core::protocol::ErrorCode::Unavailable);
    }
    #[cfg(windows)]
    {
        let mut pinned_mismatch = recorded_net;
        pinned_mismatch.spec.expected_sha256_hex = Some("0".repeat(64));
        let err = keeper_broker::SandboxCommandRunner
            .run(pinned_mismatch)
            .await
            .unwrap_err();
        let proto = err.into_protocol_error(&[]);
        assert_eq!(proto.error, keeper_core::protocol::ErrorCode::Unavailable);
    }
}

#[tokio::test]
async fn linux_parity_security_hardening_and_auto_approval_regression() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());

    // 1. P0-1: Unauthenticated secret-guessing oracle MUST fail with `token_required` (NOT `invalid_request`)
    // even when a request parameter contains the real vault password!
    let oracle_probe = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https",
                    "url": "https://api.example.com/probe",
                    "auth": "bearer",
                    "method": "POST",
                    "json": { "guess": h.entry_password }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        oracle_probe["error"], "token_required",
        "unauthenticated oracle probe leaked secret check: {oracle_probe}"
    );

    // 2. Bearer-token echo inside request parameters is rejected with `invalid_request`.
    let tok = sha256_hex(b"tok-hardening-regression-123456");
    let token_echo = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "discover",
                "token": tok,
                "query": tok
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        token_echo["error"], "invalid_request",
        "token_echo: {token_echo}"
    );

    // 3. `discover` logs an Activity audit row.
    let disc = h
        .service
        .dispatch(json!({ "version": 1, "operation": "discover" }), h.ctx())
        .await;
    assert!(disc["vaults"].is_array());
    {
        let st = h.service.scoped().lock_state();
        let recent = st
            .activity
            .rows(&keeper_policy::ActivityQueryFilter::default())
            .unwrap();
        assert!(
            recent.iter().any(|r| r.action == "Discover vaults"),
            "missing Discover vaults activity row"
        );
    }

    // 4. `list_entries(fields: ["notes"])` scrubs entry password embedded in notes!
    let secret_pw = h.entry_password.clone();
    h.vault_provider
        .with_vault_mut(h.vault_id, |v| {
            let spec = keeper_vault::VaultEditSpec::UpdateEntry {
                entry_id: h.entry_id,
                title: None,
                username: None,
                url: None,
                notes: Some(format!("Line 1\nPassword is {secret_pw} here\nLine 3")),
                password: None,
                generate_password: false,
            };
            let _ = v.apply_edit_in_memory(&spec, false)?;
            Ok(())
        })
        .unwrap();

    h.enroll_and_approve(
        &tok,
        "hardening-agent",
        json!([
            {
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "metadata": true,
                "notes": true,
                "uses": ["https", "https_results", "ssh_exec", "ssh_sftp"],
                "origins": ["https://api.example.com", "ssh://ssh.example.com:22"]
            },
            {
                "vault": h.vault_id.to_string(),
                "entry": h.sudo_entry_id.to_string(),
                "uses": ["ssh_exec", "ssh_sudo"],
                "origins": ["ssh://ssh.example.com:22"]
            }
        ]),
    )
    .await;

    let le = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "list_entries",
                "token": tok,
                "fields": ["notes"]
            }),
            h.ctx(),
        )
        .await;
    let notes = le["entries"][0]["notes"].as_str().unwrap();
    assert!(
        !notes.contains(&h.entry_password),
        "password leaked in notes: {notes}"
    );
    assert!(notes.contains("[REDACTED]"));
    assert!(
        notes.contains('\n'),
        "multiline notes should preserve newlines"
    );

    // 5. `list_vaults` respects `requires_review(ReviewActionKey::ListVaults)` and logs Activity.
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::ListVaults, true)
            .unwrap();
    }
    let app_lv = h.spawn_auto_approver(true);
    let lv = h
        .service
        .dispatch(
            json!({ "version": 1, "operation": "list_vaults", "token": tok }),
            h.ctx(),
        )
        .await;
    app_lv.await.unwrap();
    assert_eq!(lv["vaults"][0]["name"], "TestVault");
    {
        let st = h.service.scoped().lock_state();
        let recent = st
            .activity
            .rows(&keeper_policy::ActivityQueryFilter::default())
            .unwrap();
        assert!(recent.iter().any(|r| r.action == "List vaults"));
    }

    // 6. Incremental `request_access(mode: "add")` adding `https_body` onto existing `https_results` entry works!
    let add_change = Uuid::new_v4();
    let add_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": tok,
                "request": {
                    "mode": "add",
                    "change_id": add_change.to_string(),
                    "items": [{
                        "vault": h.vault_id.to_string(),
                        "entry": h.entry_id.to_string(),
                        "uses": ["https_body"],
                        "origins": ["https://api.example.com"]
                    }]
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        add_res["status"], "pending",
        "incremental mode=add failed: {add_res}"
    );

    // 7. SSH: separate `sudo_entry` authorized even though primary entry ONLY has `ssh_exec` (no `ssh_sudo`),
    // AND `SHA256:<b64>` OpenSSH host-key fingerprint accepted, AND `ssh_download(base64)` rejects secret bytes!
    let host_fp_hex = "a".repeat(64);
    let raw_fp_bytes = vec![0xaa; 32];
    let openssh_fp = format!("SHA256:{}", base64_no_pad(&raw_fp_bytes));
    *h.transport.expected_ssh_host_fp.lock() = Some(host_fp_hex.clone());
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::UseSsh, false)
            .unwrap();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::UseSshSftp, false)
            .unwrap();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::SshFirstPin, true)
            .unwrap();
    }
    let ssh_sudo_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_exec",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "host_key_sha256": openssh_fp,
                "command": "whoami",
                "sudo": true,
                "sudo_entry": h.sudo_entry_id.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        ssh_sudo_res["outcome"], "succeeded",
        "ssh_sudo_res: {ssh_sudo_res}"
    );

    // ssh_download(base64) containing vault password MUST be rejected!
    *h.transport.ssh_download_bytes.lock() =
        Some(format!("prefix {} suffix", h.entry_password).into_bytes());
    let b64_leak = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_download",
                "token": tok,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "remote_path": "/etc/secret",
                "encoding": "base64"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        b64_leak["error"], "invalid_response",
        "b64_leak: {b64_leak}"
    );

    // 8. Unordered independent workflow steps + `ScopedAutoApprovalKey::Workflow` auto-approval!
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::UseHttps, false)
            .unwrap();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::ReadResults, false)
            .unwrap();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::Workflow, true)
            .unwrap();
    }
    let wf_id = Uuid::new_v4();
    let wf_req = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": tok,
                "request": {
                    "id": wf_id.to_string(),
                    "vault": h.vault_id.to_string(),
                    "entry": h.entry_id.to_string(),
                    "origin": "https://api.example.com",
                    "steps": [
                        {
                            "name": "step_a",
                            "kind": "write",
                            "request": { "path": "/a", "auth": "bearer", "method": "POST" },
                            "result": { "path": "", "columns": ["id"] }
                        },
                        {
                            "name": "step_b",
                            "kind": "write",
                            "request": { "path": "/b", "auth": "bearer", "method": "POST" },
                            "result": { "path": "", "columns": ["id"] }
                        }
                    ]
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        wf_req["id"],
        wf_id.to_string(),
        "auto-approved workflow failed: {wf_req}"
    );

    // Run step_b BEFORE step_a (independent steps can run in any order!).
    let run_b = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_run",
                "token": tok,
                "workflow": wf_id.to_string(),
                "step": "step_b"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        run_b["outcome"], "succeeded",
        "unordered step_b failed: {run_b}"
    );

    // 9. Queueing `request_access` and `extend_access` succeeds while paused (only execution blocked).
    h.service.scoped().set_paused(true, false).unwrap();
    let paused_ext = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "extend_access",
                "token": tok,
                "days": 5
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        paused_ext["status"], "pending",
        "paused extend_access: {paused_ext}"
    );
    h.service.scoped().set_paused(false, false).unwrap();
}

#[derive(Debug)]
struct FixedOutcomeCommandRunner {
    outcome: String,
}

#[async_trait]
impl CommandRunner for FixedOutcomeCommandRunner {
    async fn run(&self, _request: CommandRequest) -> BrokerResult<CommandOutcome> {
        Ok(CommandOutcome {
            outcome: self.outcome.clone(),
        })
    }
}

#[tokio::test]
async fn council_r2_hardening_regressions() {
    // 1. Item 4: Opaque command timeout returns {"outcome":"dispatched"} to agent while recording
    //    real observed outcome ("Timed out") in owner SQLite Activity.
    let h_opaque = TestHarness::new(Arc::new(FixedOutcomeCommandRunner {
        outcome: "timed_out".to_owned(),
    }));
    let tok_opaque = sha256_hex(b"tok-r2-opaque-timeout");
    h_opaque
        .enroll_and_approve(
            &tok_opaque,
            "r2-opaque",
            json!([{
                "vault": h_opaque.vault_id.to_string(),
                "entry": h_opaque.entry_id.to_string(),
                "uses": ["local_command"]
            }]),
        )
        .await;
    {
        let mut st = h_opaque.service.scoped().lock_state();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::UseLocalCommand, false)
            .unwrap();
    }
    let opaque_res = h_opaque
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_opaque,
                "entry": h_opaque.entry_id.to_string(),
                "usage": {
                    "type": "local_command",
                    "command": ["C:\\Windows\\System32\\cmd.exe", "/c", "echo", "hi"]
                }
            }),
            h_opaque.ctx(),
        )
        .await;
    assert_eq!(
        opaque_res["outcome"], "dispatched",
        "opaque_res: {opaque_res}"
    );
    {
        let st = h_opaque.service.scoped().lock_state();
        let rows = st
            .activity
            .rows(&keeper_policy::ActivityQueryFilter {
                limit: Some(10),
                ..Default::default()
            })
            .unwrap();
        let cmd_row = rows
            .iter()
            .find(|r| r.action == "Local command")
            .expect("Local command activity row");
        assert_eq!(cmd_row.outcome, "Timed out");
        assert!(cmd_row
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("timed out"));
    }

    // Main harness for Items 2, 3, 5, 6, 7, 8, 9.
    let h = TestHarness::new(BarrierCommandRunner::immediate());
    let tok_split = sha256_hex(b"tok-r2-split-rows");
    h.enroll_and_approve(
        &tok_split,
        "r2-split",
        json!([
            {
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "uses": ["https_results", "https_body"],
                "origins": ["https://origin-a.example.com"]
            },
            {
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "uses": ["https_results"],
                "origins": ["https://origin-b.example.com"]
            }
        ]),
    )
    .await;
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::UseHttps, false)
            .unwrap();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::ReadResults, false)
            .unwrap();
    }

    // 2. Item 2: Single-row grant predicate MUST reject combining https_body from row A with
    //    origin-b from row B!
    let cross_row = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_split,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://origin-b.example.com",
                    "login": {
                        "path": "/login",
                        "method": "POST",
                        "json": { "pw": "{{password}}" },
                        "capture": { "tok": "/token" }
                    },
                    "request": {
                        "path": "/items",
                        "auth": "session",
                        "method": "GET",
                        "headers": { "Authorization": "Bearer {{session.tok}}" }
                    },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(cross_row["error"], "ineligible", "cross_row: {cross_row}");

    // 3. Item 3: Write https_results without standing `https` write and without
    //    `approve_write_once: true` MUST fail with `write_approval_required` + Linux message.
    let missing_write_once = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_split,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://origin-b.example.com",
                    "request": { "path": "/mutate", "auth": "bearer", "method": "POST" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        missing_write_once["error"], "write_approval_required",
        "missing_write_once: {missing_write_once}"
    );
    assert_eq!(
        missing_write_once["detail"],
        "This token allows reads here. Set approve_write_once to true on the protected HTTPS write to request approval for just that operation."
    );

    // Even with `https_write_once` enabled, a read-only token (no standing `https` write and no
    // `auto_approve_expanded_scoped_actions`) MUST NOT auto-approve write-once (owner prompt runs).
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::HttpsWriteOnce, true)
            .unwrap();
    }
    let decliner = h.spawn_auto_approver(false);
    let declined_write_once = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_split,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://origin-b.example.com",
                    "approve_write_once": true,
                    "request": { "path": "/mutate", "auth": "bearer", "method": "POST" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    decliner.await.unwrap();
    assert_eq!(
        declined_write_once["error"], "declined",
        "declined_write_once: {declined_write_once}"
    );

    // Now grant a token WITH standing `https` + `https_results` on the same row: write-once
    // auto-approves via `AutoApprovalTarget::HttpsResultsWriteOnce` without any owner prompt!
    let tok_write = sha256_hex(b"tok-r2-standing-write");
    let tok_write_id = h
        .enroll_and_approve(
            &tok_write,
            "r2-write",
            json!([{
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "uses": ["https", "https_results", "https_body", "ssh_exec", "ssh_sftp"],
                "origins": ["https://api.example.com", "ssh://ssh.example.com:22"]
            }]),
        )
        .await;
    let auto_write_once = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "approve_write_once": true,
                    "request": { "path": "/mutate", "auth": "bearer", "method": "POST" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        auto_write_once["outcome"], "succeeded",
        "auto_write_once: {auto_write_once}"
    );

    // 4. Item 5: Binary upload succeeds on write `type: "https"` (raw_body/multipart),
    //    and is rejected on read-only GET `type: "https"`.
    let raw_upload = b"raw-upload-bytes";
    let mut upload_ctx = h.ctx();
    upload_ctx.upload = Some(raw_upload.to_vec());
    let https_upload_ok = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "upload": { "size": raw_upload.len(), "sha256": sha256_hex(raw_upload) },
                "usage": {
                    "type": "https",
                    "url": "https://api.example.com/upload",
                    "auth": "bearer",
                    "method": "POST",
                    "raw_body": { "content_type": "application/octet-stream" }
                }
            }),
            upload_ctx,
        )
        .await;
    assert_eq!(
        https_upload_ok["outcome"], "succeeded",
        "https_upload_ok: {https_upload_ok}"
    );

    let mut get_upload_ctx = h.ctx();
    get_upload_ctx.upload = Some(raw_upload.to_vec());
    let https_get_upload_err = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "upload": { "size": raw_upload.len(), "sha256": sha256_hex(raw_upload) },
                "usage": {
                    "type": "https",
                    "url": "https://api.example.com/upload",
                    "auth": "bearer",
                    "method": "GET"
                }
            }),
            get_upload_ctx,
        )
        .await;
    assert_eq!(
        https_get_upload_err["error"], "invalid_request",
        "https_get_upload_err: {https_get_upload_err}"
    );

    // 5. Item 6 (broker): Saved `ActionType::Results` runs `UsageDescriptor::validate()`.
    let bad_saved_action_id = "bad-saved-results";
    {
        let mut st = h.service.scoped().lock_state();
        let mut reg = st.workspace.registry.get(h.vault_id).unwrap().clone();
        reg.bindings.push(keeper_policy::Binding {
            action: keeper_policy::SavedAction {
                id: bad_saved_action_id.to_owned(),
                name: "Bad Saved Results".to_owned(),
                entry: h.entry_id,
                url: "https://api.example.com".to_owned(),
                enabled: true,
                kind: keeper_policy::ActionType::Results,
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
                result_request: json!({
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "request": { "path": "/items", "auth": "bearer", "method": "GET" },
                    "result": { "path": "", "columns": ["password"] }
                })
                .to_string(),
                certificate_sha256: String::new(),
            },
            revision: Uuid::new_v4(),
        });
        st.workspace
            .registry
            .upsert(reg.validated().unwrap())
            .unwrap();
    }
    let tok_bad_saved = sha256_hex(b"tok-r2-bad-saved");
    h.enroll_and_approve(
        &tok_bad_saved,
        "r2-bad-saved",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "action": bad_saved_action_id
        }]),
    )
    .await;
    let bad_saved_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_bad_saved,
                "entry": h.entry_id.to_string(),
                "action": bad_saved_action_id
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        bad_saved_res["error"], "invalid_request",
        "bad_saved_res: {bad_saved_res}"
    );

    // 6. Item 7 (broker): SFTP default mode 0o600, ssh_download default max_bytes (262144 / 524288),
    //    and multiline PEM key line-split scrubbing.
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::UseSsh, false)
            .unwrap();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::UseSshSftp, false)
            .unwrap();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::SshFirstPin, true)
            .unwrap();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::SshKeyRepin, true)
            .unwrap();
    }
    let up_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_upload",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "remote_path": "/tmp/r2.bin",
                "content_base64": "aGVsbG8="
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(up_res["outcome"], "succeeded", "up_res: {up_res}");
    assert_eq!(
        h.transport.ssh_uploads.lock().last().unwrap().mode,
        Some(0o600)
    );

    let dl_text = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_download",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "remote_path": "/tmp/r2.txt",
                "encoding": "text"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(dl_text["outcome"], "succeeded");
    assert_eq!(
        h.transport.ssh_downloads.lock().last().unwrap().max_bytes,
        262_144
    );

    let dl_b64 = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_download",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "remote_path": "/tmp/r2.bin",
                "encoding": "base64"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(dl_b64["outcome"], "succeeded");
    assert_eq!(
        h.transport.ssh_downloads.lock().last().unwrap().max_bytes,
        524_288
    );

    // 7. Item 8: TLS cert repin & post-connect persistence (unverified pin MUST NOT persist!).
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::TlsFirstPin, true)
            .unwrap();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::TlsCertRepin, true)
            .unwrap();
    }
    let cert_a = "a".repeat(64);
    let cert_b = "b".repeat(64);
    let cert_bad = "c".repeat(64);
    *h.transport.expected_tls_cert_fp.lock() = Some(cert_a.clone());

    // Failed connect with unverified cert_bad MUST NOT persist cert_bad into GrantStore!
    let bad_pin_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "certificate_sha256": cert_bad,
                    "request": { "path": "/items", "auth": "bearer", "method": "GET" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        bad_pin_res["outcome"], "failed",
        "bad_pin_res: {bad_pin_res}"
    );
    assert!(
        bad_pin_res["error_detail"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("mismatch"),
        "bad_pin_res: {bad_pin_res}"
    );
    {
        let st = h.service.scoped().lock_state();
        let g = st.grants.get(tok_write_id).unwrap();
        let rev = st
            .workspace
            .credential_revision(h.vault_id, h.entry_id)
            .unwrap();
        let pins = keeper_policy::GrantStore::result_certificate_pins(
            g,
            h.vault_id,
            h.entry_id,
            &rev,
            "https://api.example.com:443/",
        );
        assert!(
            pins.iter().all(Option::is_none),
            "unverified cert_bad was persisted! pins={pins:?}"
        );
    }

    // Verified connect with cert_a persists cert_a.
    let ok_pin_a = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "certificate_sha256": cert_a,
                    "request": { "path": "/items", "auth": "bearer", "method": "GET" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(ok_pin_a["outcome"], "succeeded", "ok_pin_a: {ok_pin_a}");

    // Repin to cert_b with TlsCertRepin auto-approval replaces cert_a ONLY AFTER verified connect!
    *h.transport.expected_tls_cert_fp.lock() = Some(cert_b.clone());
    let ok_repin_b = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "certificate_sha256": cert_b,
                    "request": { "path": "/items", "auth": "bearer", "method": "GET" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        ok_repin_b["outcome"], "succeeded",
        "ok_repin_b: {ok_repin_b}"
    );
    {
        let st = h.service.scoped().lock_state();
        let g = st.grants.get(tok_write_id).unwrap();
        let rev = st
            .workspace
            .credential_revision(h.vault_id, h.entry_id)
            .unwrap();
        assert!(keeper_policy::GrantStore::result_certificate_trusted(
            g,
            h.vault_id,
            h.entry_id,
            &rev,
            "https://api.example.com:443/",
            &cert_b
        ));
    }

    // 7b. Item 8 (SSH): ssh_key_repin replaces old pin ONLY AFTER verified SSH connect.
    let ssh_fp_1 = "1".repeat(64);
    let ssh_fp_2 = "2".repeat(64);
    let ssh_fp_bad = "3".repeat(64);
    *h.transport.expected_ssh_host_fp.lock() = Some(ssh_fp_1.clone());

    let ssh_pin_1 = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_exec",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "host_key_sha256": ssh_fp_1,
                "command": "id"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(ssh_pin_1["outcome"], "succeeded", "ssh_pin_1: {ssh_pin_1}");

    // Attempt repin to ssh_fp_bad while server still presents ssh_fp_1 -> fails, ssh_fp_1 stays!
    let ssh_repin_fail = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_exec",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "host_key_sha256": ssh_fp_bad,
                "command": "id"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        ssh_repin_fail["error"], "host_key_mismatch",
        "ssh_repin_fail: {ssh_repin_fail}"
    );
    {
        let st = h.service.scoped().lock_state();
        let g = st.grants.get(tok_write_id).unwrap();
        let rev = st
            .workspace
            .credential_revision(h.vault_id, h.entry_id)
            .unwrap();
        assert!(keeper_policy::GrantStore::ssh_host_key_trusted(
            g,
            h.vault_id,
            h.entry_id,
            &rev,
            "ssh://ssh.example.com:22",
            &ssh_fp_1
        ));
    }

    // Now server rotates to ssh_fp_2 -> auto-repin succeeds and persists ssh_fp_2!
    *h.transport.expected_ssh_host_fp.lock() = Some(ssh_fp_2.clone());
    let ssh_repin_ok = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "ssh_exec",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "origin": "ssh://ssh.example.com:22",
                "host_key_sha256": ssh_fp_2,
                "command": "id"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        ssh_repin_ok["outcome"], "succeeded",
        "ssh_repin_ok: {ssh_repin_ok}"
    );
    {
        let st = h.service.scoped().lock_state();
        let g = st.grants.get(tok_write_id).unwrap();
        let rev = st
            .workspace
            .credential_revision(h.vault_id, h.entry_id)
            .unwrap();
        assert!(keeper_policy::GrantStore::ssh_host_key_trusted(
            g,
            h.vault_id,
            h.entry_id,
            &rev,
            "ssh://ssh.example.com:22",
            &ssh_fp_2
        ));
    }
    *h.transport.expected_tls_cert_fp.lock() = None;

    // 8. Item 9: Additive `mode: "add"` permission change bumps `grant.generation` WITHOUT
    //    bumping `grant.revocation_generation`, keeping ActiveConsole and TrackedGuestJob alive!
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_guest_auto_approval(keeper_policy::GuestAutoApprovalKey::ConsoleOpen, true)
            .unwrap();
        st.workspace
            .set_guest_auto_approval(keeper_policy::GuestAutoApprovalKey::GuestRun, true)
            .unwrap();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::GuestFirstUse, true)
            .unwrap();
    }
    let console_open = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_open",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "request": {
                    "origin": "https://api.example.com",
                    "login": {
                        "path": "/login",
                        "method": "POST",
                        "json": { "username": "{{username}}", "password": "{{password}}" },
                        "capture": { "sid": "/data/ticket" }
                    },
                    "connect": {
                        "path": "/vncproxy",
                        "method": "POST",
                        "auth": "session",
                        "headers": { "Authorization": "Bearer {{session.sid}}" },
                        "capture": { "port": "/data/port", "ticket": "/data/ticket" }
                    },
                    "socket": {
                        "path": "/vncws",
                        "headers": { "Authorization": "Bearer {{session.sid}}" },
                        "query": { "port": "{{session.port}}", "vncticket": "{{session.ticket}}" },
                        "password": "{{session.ticket}}"
                    }
                }
            }),
            h.ctx(),
        )
        .await;
    let console_id = console_open["console"]
        .as_str()
        .expect("console opened")
        .to_owned();

    let guest_receipt = Uuid::new_v4();
    let guest_run = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "guest_run",
                "token": tok_write,
                "entry": h.entry_id.to_string(),
                "receipt": guest_receipt.to_string(),
                "command": "uname -a",
                "workflow": {
                    "origin": "https://api.example.com",
                    "body_type": "json",
                    "command_field": "command",
                    "job_query": "pid",
                    "submit": {
                        "request": { "path": "/guest/exec", "auth": "bearer", "method": "POST" },
                        "job_path": "/pid"
                    },
                    "poll": {
                        "request": { "path": "/guest/status", "auth": "bearer", "method": "GET" },
                        "result": { "path": "", "columns": ["exited", "pid", "out"] }
                    }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(guest_run["outcome"], "succeeded", "guest_run: {guest_run}");

    // Apply additive `mode: "add"` permission change (bumps generation, NOT revocation_generation).
    let (before_gen, before_rev_gen) = {
        let st = h.service.scoped().lock_state();
        let g = st.grants.get(tok_write_id).unwrap();
        (g.generation, g.revocation_generation)
    };
    let change_id = Uuid::new_v4();
    let req_add = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": tok_write,
                "request": {
                    "mode": "add",
                    "change_id": change_id.to_string(),
                    "items": [{
                        "vault": h.vault_id.to_string(),
                        "entry": h.sudo_entry_id.to_string(),
                        "metadata": true
                    }]
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(req_add["status"], "pending", "req_add: {req_add}");
    let updated = h
        .service
        .scoped()
        .approve_grant(tok_write_id, None, Some(change_id))
        .unwrap();
    assert_eq!(updated.generation, before_gen + 1);
    assert_eq!(updated.revocation_generation, before_rev_gen);

    // Both active console and in-flight guest job MUST stay alive after additive change!
    let view_after_add = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_view",
                "token": tok_write,
                "console": console_id,
                "status_only": true
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        view_after_add["changed"], true,
        "console should survive additive mode=add: {view_after_add}"
    );
    let status_after_add = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "guest_status",
                "token": tok_write,
                "receipt": guest_receipt.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        status_after_add["outcome"], "succeeded",
        "guest job should survive additive mode=add: {status_after_add}"
    );

    // Now release the entry (bumps revocation_generation) -> BOTH console & guest job are revoked!
    let release_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "release_entry",
                "token": tok_write,
                "vault": h.vault_id.to_string(),
                "entry": h.sudo_entry_id.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        release_res["status"], "released",
        "release_res: {release_res}"
    );

    let view_after_revoke = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "console_view",
                "token": tok_write,
                "console": console_id,
                "status_only": true
            }),
            h.ctx(),
        )
        .await;
    assert!(
        matches!(
            view_after_revoke["error"].as_str(),
            Some("revoked" | "console_closed")
        ),
        "console should be revoked after release_entries: {view_after_revoke}"
    );
    let status_after_revoke = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "guest_status",
                "token": tok_write,
                "receipt": guest_receipt.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        status_after_revoke["error"], "revoked",
        "guest job should be revoked after release_entries: {status_after_revoke}"
    );
}

#[tokio::test]
async fn workflow_security_parity_auto_approval_revisions_limits_paused_enrollment_and_pins() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::UseHttps, false)
            .unwrap();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::ReadResults, false)
            .unwrap();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::Workflow, true)
            .unwrap();
    }

    // 1. Read-only `https_results` token (NO standing `https` write) MUST NOT auto-approve workflow
    //    even with `ScopedAutoApprovalKey::Workflow = true`!
    let tok_ro = sha256_hex(b"tok-wf-readonly-1");
    h.enroll_and_approve(
        &tok_ro,
        "wf-ro",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "uses": ["https_results"],
            "origins": ["https://api.example.com"]
        }]),
    )
    .await;

    let decliner = h.spawn_auto_approver(false);
    let ro_denied = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": tok_ro,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "vault": h.vault_id.to_string(),
                    "entry": h.entry_id.to_string(),
                    "origin": "https://api.example.com",
                    "steps": [{
                        "name": "w1",
                        "kind": "write",
                        "request": { "path": "/a", "auth": "bearer", "method": "POST" },
                        "result": { "path": "", "columns": ["id"] }
                    }]
                }
            }),
            h.ctx(),
        )
        .await;
    decliner.await.unwrap();
    assert_eq!(
        ro_denied["error"], "declined",
        "read-only token must prompt for owner approval: {ro_denied}"
    );

    // 2. Standing `https` token WITH a `guest` or `console` step MUST NOT auto-approve unless
    //    BOTH `GuestFirstUse` AND `GuestRun` / `ConsoleOpen` are enabled!
    let tok_rw = sha256_hex(b"tok-wf-readwrite-1");
    let tok_rw_id = h
        .enroll_and_approve(
            &tok_rw,
            "wf-rw",
            json!([{
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "uses": ["https", "https_results"],
                "origins": ["https://api.example.com"]
            }]),
        )
        .await;

    let guest_step_manifest = |id: Uuid| {
        json!({
            "id": id.to_string(),
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "origin": "https://api.example.com",
            "steps": [{
                "name": "run_cmd",
                "kind": "guest",
                "command": "uname -a",
                "request": {
                    "body_type": "json",
                    "command_field": "command",
                    "job_query": "job",
                    "submit": {
                        "request": { "path": "/exec", "auth": "bearer", "method": "POST" },
                        "job_path": "/id"
                    },
                    "poll": {
                        "request": { "path": "/status", "auth": "bearer", "method": "GET" },
                        "result": { "path": "", "columns": ["done"] }
                    }
                }
            }]
        })
    };

    // Without GuestFirstUse + GuestRun -> prompts (decliner sees ticket).
    let decliner_g = h.spawn_auto_approver(false);
    let g_denied = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": tok_rw,
                "request": guest_step_manifest(Uuid::new_v4())
            }),
            h.ctx(),
        )
        .await;
    decliner_g.await.unwrap();
    assert_eq!(
        g_denied["error"], "declined",
        "guest workflow step must prompt without GuestFirstUse + GuestRun: {g_denied}"
    );

    // Enable GuestFirstUse + GuestRun -> auto-approves without prompting!
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::GuestFirstUse, true)
            .unwrap();
        st.workspace
            .set_guest_auto_approval(keeper_policy::GuestAutoApprovalKey::GuestRun, true)
            .unwrap();
    }
    let g_auto_id = Uuid::new_v4();
    let g_auto = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": tok_rw,
                "request": guest_step_manifest(g_auto_id)
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        g_auto["id"],
        g_auto_id.to_string(),
        "guest workflow must auto-approve with GuestFirstUse + GuestRun: {g_auto}"
    );

    // 3. `execute_write_step` forwards existing `result_certificates` pins from `grant.scope`
    //    even when `manifest.certificate_sha256` is omitted!
    let existing_pin = "a".repeat(64);
    {
        let mut st = h.service.scoped().lock_state();
        let rev = st
            .workspace
            .credential_revision(h.vault_id, h.entry_id)
            .unwrap();
        let grant_gen = st.grants.get(tok_rw_id).unwrap().generation;
        st.grants
            .trust_result_certificate(
                tok_rw_id,
                grant_gen,
                h.vault_id,
                h.entry_id,
                &rev,
                "https://api.example.com:443/",
                &existing_pin,
                &[None],
                keeper_policy::now_unix_secs(),
            )
            .unwrap();
    }
    let pin_wf_id = Uuid::new_v4();
    let pin_wf = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": tok_rw,
                "request": {
                    "id": pin_wf_id.to_string(),
                    "vault": h.vault_id.to_string(),
                    "entry": h.entry_id.to_string(),
                    "origin": "https://api.example.com",
                    "steps": [{
                        "name": "write_pinned",
                        "kind": "write",
                        "request": { "path": "/pinned", "auth": "bearer", "method": "POST" },
                        "result": { "path": "", "columns": ["id"] }
                    }]
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(pin_wf["id"], pin_wf_id.to_string(), "pin_wf: {pin_wf}");
    let pin_run = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_run",
                "token": tok_rw,
                "workflow": pin_wf_id.to_string(),
                "step": "write_pinned"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(pin_run["outcome"], "succeeded", "pin_run: {pin_run}");
    let last_wf_req = h.transport.https_results.lock().last().unwrap().clone();
    assert!(
        last_wf_req
            .pinned_certificates
            .iter()
            .any(|(o, p)| o == "https://api.example.com:443/" && p == &existing_pin),
        "execute_write_step must forward grant.scope result_certificates pin: {:?}",
        last_wf_req.pinned_certificates
    );
    assert!(!last_wf_req.allow_username);
    assert_eq!(
        last_wf_req.vault_id.as_deref(),
        Some(h.vault_id.to_string().as_str())
    );
    assert_eq!(
        last_wf_req.entry_id.as_deref(),
        Some(h.entry_id.to_string().as_str())
    );
    assert!(last_wf_req.use_revision.is_some());

    // 4. MAX_WORKFLOWS = 16 limit enforcement (we already have 2 active workflows above; fill 14 more).
    for _ in 0..14 {
        let id = Uuid::new_v4();
        let res = h
            .service
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "workflow_request",
                    "token": tok_rw,
                    "request": {
                        "id": id.to_string(),
                        "vault": h.vault_id.to_string(),
                        "entry": h.entry_id.to_string(),
                        "origin": "https://api.example.com",
                        "steps": [{
                            "name": "s",
                            "kind": "write",
                            "request": { "path": "/s", "auth": "bearer", "method": "POST" },
                            "result": { "path": "", "columns": ["id"] }
                        }]
                    }
                }),
                h.ctx(),
            )
            .await;
        assert_eq!(res["id"], id.to_string(), "fill workflow failed: {res}");
    }
    let busy_res = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": tok_rw,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "vault": h.vault_id.to_string(),
                    "entry": h.entry_id.to_string(),
                    "origin": "https://api.example.com",
                    "steps": [{
                        "name": "overflow",
                        "kind": "write",
                        "request": { "path": "/s", "auth": "bearer", "method": "POST" },
                        "result": { "path": "", "columns": ["id"] }
                    }]
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        busy_res["error"], "busy",
        "17th workflow must fail with busy: {busy_res}"
    );

    // Expire active workflows so subsequent tests start fresh.
    h.service
        .workflow()
        .advance_clock(Duration::from_secs(7200));

    // 5. Credential rotation invalidates active workflows (`workflow_status` & `workflow_run` ->
    //    `workflow_unavailable`) and rejects new `workflow_request` with `credential_changed`!
    let rot_wf_id = Uuid::new_v4();
    let rot_wf = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": tok_rw,
                "request": {
                    "id": rot_wf_id.to_string(),
                    "vault": h.vault_id.to_string(),
                    "entry": h.entry_id.to_string(),
                    "origin": "https://api.example.com",
                    "steps": [{
                        "name": "post_rot",
                        "kind": "write",
                        "request": { "path": "/rot", "auth": "bearer", "method": "POST" },
                        "result": { "path": "", "columns": ["id"] }
                    }]
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(rot_wf["id"], rot_wf_id.to_string());

    // Rotate entry password in vault and invalidate credential_revision on workspace registry.
    h.vault_provider
        .with_vault_mut(h.vault_id, |v| {
            let spec = keeper_vault::VaultEditSpec::UpdateEntry {
                entry_id: h.entry_id,
                title: None,
                username: None,
                url: None,
                notes: None,
                password: Some(Zeroizing::new("RotatedPass!999".to_owned()).into()),
                generate_password: false,
            };
            let _ = v.apply_edit_in_memory(&spec, false)?;
            Ok(())
        })
        .unwrap();
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .registry
            .invalidate_entry_credentials(
                h.vault_id, h.entry_id, "svc-user", "svc-user", true, false,
            )
            .unwrap();
    }

    let st_after_rot = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_status",
                "token": tok_rw,
                "workflow": rot_wf_id.to_string()
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        st_after_rot["error"], "workflow_unavailable",
        "workflow_status after rotation: {st_after_rot}"
    );
    let run_after_rot = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_run",
                "token": tok_rw,
                "workflow": rot_wf_id.to_string(),
                "step": "post_rot"
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        run_after_rot["error"], "workflow_unavailable",
        "workflow_run after rotation: {run_after_rot}"
    );
    let req_after_rot = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": tok_rw,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "vault": h.vault_id.to_string(),
                    "entry": h.entry_id.to_string(),
                    "origin": "https://api.example.com",
                    "steps": [{
                        "name": "post_rot",
                        "kind": "write",
                        "request": { "path": "/rot", "auth": "bearer", "method": "POST" },
                        "result": { "path": "", "columns": ["id"] }
                    }]
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        req_after_rot["error"], "credential_changed",
        "workflow_request after rotation must fail with credential_changed: {req_after_rot}"
    );

    // 6. Paused workflow-only enrollment queues owner approval with `resume_access: true` instead of
    //    failing `Paused`; declining keeps paused, approving issues token AND resumes access!
    h.service.scoped().set_paused(true, false).unwrap();
    let paused_wf_tok = sha256_hex(b"tok-wf-paused-enroll-1");
    let paused_wf_id = Uuid::new_v4();
    let paused_manifest = json!({
        "id": paused_wf_id.to_string(),
        "vault": h.vault_id.to_string(),
        "entry": h.entry_id.to_string(),
        "origin": "https://api.example.com",
        "steps": [{
            "name": "s1",
            "kind": "write",
            "request": { "path": "/resume", "auth": "bearer", "method": "POST" },
            "result": { "path": "", "columns": ["id"] }
        }]
    });

    // Decline first -> stays paused.
    let queue_decline = Arc::clone(&h.approvals);
    let inspect_decline = tokio::spawn(async move {
        for _ in 0..200 {
            let pending = queue_decline.pending();
            if !pending.is_empty() {
                assert!(pending[0].workflow_enrollment);
                assert!(pending[0].resume_access);
                queue_decline.resolve(pending[0].id, false);
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("expected paused workflow enrollment approval ticket");
    });
    let declined_paused = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": paused_wf_tok,
                "enrollment": { "identity": "Paused WF", "project": "Test" },
                "request": paused_manifest
            }),
            h.ctx(),
        )
        .await;
    inspect_decline.await.unwrap();
    assert_eq!(declined_paused["error"], "declined");
    assert!(
        h.service.scoped().lock_state().workspace.paused,
        "declining paused workflow enrollment must leave workspace paused"
    );

    // Approve -> issues workflow token AND unpauses workspace!
    let queue_approve = Arc::clone(&h.approvals);
    let inspect_approve = tokio::spawn(async move {
        for _ in 0..200 {
            let pending = queue_approve.pending();
            if !pending.is_empty() {
                assert!(pending[0].workflow_enrollment);
                assert!(pending[0].resume_access);
                queue_approve.resolve(pending[0].id, true);
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("expected paused workflow enrollment approval ticket");
    });
    let approved_paused = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "workflow_request",
                "token": paused_wf_tok,
                "enrollment": { "identity": "Paused WF", "project": "Test" },
                "request": paused_manifest
            }),
            h.ctx(),
        )
        .await;
    inspect_approve.await.unwrap();
    assert_eq!(
        approved_paused["id"],
        paused_wf_id.to_string(),
        "approved paused workflow enrollment: {approved_paused}"
    );
    assert!(
        !h.service.scoped().lock_state().workspace.paused,
        "approving paused workflow enrollment must resume agent access"
    );
}

#[tokio::test]
async fn provision_account_one_time_review_auto_approval_write_gate_and_username_flag() {
    let h = TestHarness::new(BarrierCommandRunner::immediate());
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::UseHttps, false)
            .unwrap();
        st.workspace
            .set_review_action(keeper_policy::ReviewActionKey::ReadResults, false)
            .unwrap();
        st.workspace
            .set_scoped_auto_approval(keeper_policy::ScopedAutoApprovalKey::ProvisionAccount, true)
            .unwrap();
    }

    // Token with ONLY `https_results` on admin `entry_id` (NO `acct_entry_id` in `grant.scope`!).
    let tok_admin_ro = sha256_hex(b"tok-prov-one-time-1");
    h.enroll_and_approve(
        &tok_admin_ro,
        "prov-one-time",
        json!([{
            "vault": h.vault_id.to_string(),
            "entry": h.entry_id.to_string(),
            "username": false,
            "uses": ["https_results"],
            "origins": ["https://api.example.com"]
        }]),
    )
    .await;

    // 1. One-time owner-reviewed `provision_account` for an account entry NOT in `grant.scope`
    //    must NOT fail `ineligible` — it queues owner review (`provision_account: true`) and succeeds!
    let queue_prov = Arc::clone(&h.approvals);
    let inspect_prov = tokio::spawn(async move {
        for _ in 0..200 {
            let pending = queue_prov.pending();
            if !pending.is_empty() {
                assert!(
                    pending[0].provision_account,
                    "expected provision_account approval flag"
                );
                queue_prov.resolve(pending[0].id, true);
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("expected owner review prompt for unscoped provision_account");
    });
    let prov_ok = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_admin_ro,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "receipt": Uuid::new_v4().to_string(),
                "provision": {
                    "entry": h.acct_entry_id.to_string(),
                    "body_type": "json",
                    "fields": { "username": "login", "password": "initial_password" }
                },
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "approve_write_once": true,
                    "request": { "path": "/accounts", "auth": "bearer", "method": "POST" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    inspect_prov.await.unwrap();
    assert_eq!(prov_ok["outcome"], "succeeded", "prov_ok: {prov_ok}");
    assert!(!h.transport.provisions.lock().last().unwrap().allow_username);

    // Nonexistent account entry still returns `ineligible`.
    let prov_missing = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_admin_ro,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "receipt": Uuid::new_v4().to_string(),
                "provision": {
                    "entry": Uuid::new_v4().to_string(),
                    "body_type": "json",
                    "fields": { "password": "initial_password" }
                },
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "approve_write_once": true,
                    "request": { "path": "/accounts", "auth": "bearer", "method": "POST" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(prov_missing["error"], "ineligible");

    // 2. `https_results` write gate: even with `auto_approve_expanded_scoped_actions = true`,
    //    a mutating `https_results` POST without standing `https` AND without `approve_write_once`
    //    MUST fail with `write_approval_required`!
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace.acknowledge_token_auto_approval(true).unwrap();
        st.workspace
            .set_token_auto_approval("auto_approve_expanded_scoped_actions", true)
            .unwrap();
    }
    let write_gate = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_admin_ro,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "request": { "path": "/mutate", "auth": "bearer", "method": "POST" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(
        write_gate["error"], "write_approval_required",
        "mutating https_results without standing https must require approve_write_once even with expanded_scoped: {write_gate}"
    );
    // Reset expanded_scoped back to false for auto-approval check below.
    {
        let mut st = h.service.scoped().lock_state();
        st.workspace
            .set_token_auto_approval("auto_approve_expanded_scoped_actions", false)
            .unwrap();
    }

    // 3. `provision_account` auto-approval requires BOTH `(has_standing_https_write || expanded_scoped)`
    //    AND `account_permitted`!
    let tok_standing_prov = sha256_hex(b"tok-prov-auto-1");
    h.enroll_and_approve(
        &tok_standing_prov,
        "prov-auto",
        json!([
            {
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "metadata": true,
                "username": true,
                "uses": ["https", "https_results"],
                "origins": ["https://api.example.com"]
            },
            {
                "vault": h.vault_id.to_string(),
                "entry": h.acct_entry_id.to_string(),
                "uses": ["https", "https_body"],
                "origins": ["https://api.example.com"]
            }
        ]),
    )
    .await;

    // Auto-approves without any owner approver spawned!
    let prov_auto = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_standing_prov,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "receipt": Uuid::new_v4().to_string(),
                "provision": {
                    "entry": h.acct_entry_id.to_string(),
                    "body_type": "json",
                    "fields": { "username": "login", "password": "initial_password" }
                },
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "approve_write_once": true,
                    "request": { "path": "/accounts", "auth": "bearer", "method": "POST" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(prov_auto["outcome"], "succeeded", "prov_auto: {prov_auto}");
    assert!(
        h.transport.provisions.lock().last().unwrap().allow_username,
        "scope.username == true must propagate allow_username = true"
    );

    // 4. Verify `https_results` propagates `allow_username` accurately (false vs true) + cache fields.
    let res_no_user = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_admin_ro,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "request": { "path": "/items", "auth": "bearer", "method": "GET" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(res_no_user["outcome"], "succeeded");
    let req_no_user = h.transport.https_results.lock().last().unwrap().clone();
    assert!(!req_no_user.allow_username);
    assert_eq!(
        req_no_user.vault_id.as_deref(),
        Some(h.vault_id.to_string().as_str())
    );
    assert_eq!(
        req_no_user.entry_id.as_deref(),
        Some(h.entry_id.to_string().as_str())
    );
    assert!(req_no_user.use_revision.is_some());

    let res_with_user = h
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": tok_standing_prov,
                "vault": h.vault_id.to_string(),
                "entry": h.entry_id.to_string(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com",
                    "request": { "path": "/items", "auth": "bearer", "method": "GET" },
                    "result": { "path": "", "columns": ["id"] }
                }
            }),
            h.ctx(),
        )
        .await;
    assert_eq!(res_with_user["outcome"], "succeeded");
    assert!(
        h.transport
            .https_results
            .lock()
            .last()
            .unwrap()
            .allow_username
    );
}

fn base64_no_pad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}
