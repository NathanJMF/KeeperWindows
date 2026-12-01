use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde_json::{json, Value};
use tempfile::TempDir;
use uuid::Uuid;

use keeper_broker::keeper_policy::{
    ActivityStore, ApprovalQueue, GrantStore, Registration, VaultTarget, Workspace,
};
use keeper_broker::keeper_transports::contract::{
    AccountProvisionRequest, AccountProvisionResponse, BrowserFormRequest, BrowserFormResponse,
    ConsoleCloseRequest, ConsoleInputRequest, ConsoleOpenRequest, ConsoleResponse,
    ConsoleViewRequest, ConsoleWaitRequest, HttpsActionRequest, HttpsActionResponse,
    HttpsResultRequest, HttpsResultResponse, SshDownloadRequest, SshExecRequest, SshResultResponse,
    SshUploadRequest, TransportBackend, TransportError,
};
use keeper_broker::keeper_vault::{CreateEntryInput, KdbxVault};
use keeper_broker::{
    convert_owner_snapshot, BrokerRequestContext, BrokerResult, BrokerService, CallerIdentity,
    CommandOutcome, CommandRequest, CommandRunner, InProcessKdbxProvider, ScopedBroker,
};
use keeper_core::contracts::{GuestAutoApprovalKey, ReviewActionKey, ScopedAutoApprovalKey};
use keeper_core::protocol::ProtocolError;
use keeper_mcp::broker::{extract_protocol_error, BoxFuture, BrokerTransport};
use keeper_mcp::runner::{McpRunner, RunnerAttribution, RunnerMode};

const TEST_CALLER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";
const TEST_CERT_PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Default)]
struct E2eMockTransport {
    https_actions: Mutex<Vec<HttpsActionRequest>>,
    https_results: Mutex<Vec<HttpsResultRequest>>,
    provisions: Mutex<Vec<AccountProvisionRequest>>,
    ssh_execs: Mutex<Vec<SshExecRequest>>,
    ssh_downloads: Mutex<Vec<SshDownloadRequest>>,
    console_opens: Mutex<Vec<ConsoleOpenRequest>>,
    console_inputs: Mutex<Vec<ConsoleInputRequest>>,
}

impl TransportBackend for E2eMockTransport {
    fn https_action<'life0, 'async_trait>(
        &'life0 self,
        request: HttpsActionRequest,
    ) -> Pin<
        Box<dyn Future<Output = Result<HttpsActionResponse, TransportError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.https_actions.lock().push(request);
            Ok(HttpsActionResponse {
                status: 200,
                certificate_fingerprint: None,
            })
        })
    }

    fn https_results<'life0, 'async_trait>(
        &'life0 self,
        request: HttpsResultRequest,
    ) -> Pin<
        Box<dyn Future<Output = Result<HttpsResultResponse, TransportError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let path = request
                .descriptor
                .get("request")
                .and_then(|r| r.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let job_query = request
                .descriptor
                .get("request")
                .and_then(|r| r.get("query"))
                .and_then(|q| q.get("job"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            self.https_results.lock().push(request);
            if path == "/guests/103/exec" {
                return Ok(HttpsResultResponse {
                    status: 200,
                    payload: json!({
                        "outcome": "succeeded",
                        "http_status": 200,
                        "data": [{ "job_id": 9876 }]
                    }),
                    certificate_fingerprint: Some(TEST_CERT_PIN.to_owned()),
                });
            }
            if path == "/guests/103/status" {
                return Ok(HttpsResultResponse {
                    status: 200,
                    payload: json!({
                        "outcome": "succeeded",
                        "http_status": 200,
                        "data": [{
                            "done": true,
                            "code": 0,
                            "out-data": format!("polled-job={}", job_query.unwrap_or_default())
                        }]
                    }),
                    certificate_fingerprint: Some(TEST_CERT_PIN.to_owned()),
                });
            }
            Ok(HttpsResultResponse {
                status: 200,
                payload: json!({ "outcome": "succeeded", "http_status": 200, "data": [] }),
                certificate_fingerprint: None,
            })
        })
    }

    fn provision_account<'life0, 'async_trait>(
        &'life0 self,
        request: AccountProvisionRequest,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<AccountProvisionResponse, TransportError>>
                + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.provisions.lock().push(request);
            Ok(AccountProvisionResponse {
                generated_password: String::new().into(),
                payload: json!({
                    "outcome": "succeeded",
                    "http_status": 201,
                    "data": [{ "id": "acct-42", "created": true }]
                }),
            })
        })
    }

    fn ssh_exec<'life0, 'async_trait>(
        &'life0 self,
        request: SshExecRequest,
    ) -> Pin<
        Box<dyn Future<Output = Result<SshResultResponse, TransportError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let pw = request.secret.password.as_str().to_owned();
            self.ssh_execs.lock().push(request);
            Ok(SshResultResponse {
                exit_code: Some(0),
                stdout: format!("line1\n\tline2\nleaked={pw}\n"),
                stderr: String::new(),
                bytes: None,
                truncated: false,
                host_key_fingerprint: Some("a".repeat(64)),
            })
        })
    }

    fn ssh_upload<'life0, 'async_trait>(
        &'life0 self,
        _request: SshUploadRequest,
    ) -> Pin<
        Box<dyn Future<Output = Result<SshResultResponse, TransportError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(SshResultResponse {
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
                bytes: None,
                truncated: false,
                host_key_fingerprint: None,
            })
        })
    }

    fn ssh_download<'life0, 'async_trait>(
        &'life0 self,
        request: SshDownloadRequest,
    ) -> Pin<
        Box<dyn Future<Output = Result<SshResultResponse, TransportError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            self.ssh_downloads.lock().push(request);
            let long_multiline = format!(
                "# config header\nkey=value\n{}\nend=true\n",
                "section_line_0123456789\n".repeat(15)
            );
            Ok(SshResultResponse {
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
                bytes: Some(long_multiline.into_bytes()),
                truncated: false,
                host_key_fingerprint: Some("a".repeat(64)),
            })
        })
    }

    fn console_open<'life0, 'async_trait>(
        &'life0 self,
        request: ConsoleOpenRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ConsoleResponse, TransportError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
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
        })
    }

    fn console_view<'life0, 'async_trait>(
        &'life0 self,
        request: ConsoleViewRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ConsoleResponse, TransportError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(ConsoleResponse {
                console_id: request.console_id,
                width: 1024,
                height: 768,
                scale: 1,
                png_bytes: None,
                changed: Some(false),
                payload: json!({}),
            })
        })
    }

    fn console_input<'life0, 'async_trait>(
        &'life0 self,
        request: ConsoleInputRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ConsoleResponse, TransportError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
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
        })
    }

    fn console_wait<'life0, 'async_trait>(
        &'life0 self,
        request: ConsoleWaitRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ConsoleResponse, TransportError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(ConsoleResponse {
                console_id: request.console_id,
                width: 1024,
                height: 768,
                scale: 1,
                png_bytes: None,
                changed: Some(true),
                payload: json!({}),
            })
        })
    }

    fn console_close<'life0, 'async_trait>(
        &'life0 self,
        request: ConsoleCloseRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ConsoleResponse, TransportError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(ConsoleResponse {
                console_id: request.console_id,
                width: 1024,
                height: 768,
                scale: 1,
                png_bytes: None,
                changed: None,
                payload: json!({}),
            })
        })
    }

    fn inspect_html_forms<'life0, 'async_trait>(
        &'life0 self,
        request: BrowserFormRequest,
    ) -> Pin<
        Box<dyn Future<Output = Result<BrowserFormResponse, TransportError>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(BrowserFormResponse {
                url: request.url,
                forms: Vec::new(),
                element_id_count: None,
            })
        })
    }
}

struct NoopCommandRunner;

impl CommandRunner for NoopCommandRunner {
    fn run<'life0, 'async_trait>(
        &'life0 self,
        _request: CommandRequest,
    ) -> Pin<Box<dyn Future<Output = BrokerResult<CommandOutcome>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            Ok(CommandOutcome {
                outcome: "dispatched".to_owned(),
            })
        })
    }
}

/// Bridges `keeper-mcp`'s `BrokerTransport` directly into an in-process `BrokerService`.
struct InProcessBrokerTransport {
    service: BrokerService,
    caller: CallerIdentity,
}

impl BrokerTransport for InProcessBrokerTransport {
    fn call<'a>(
        &'a self,
        payload: Value,
        upload: Option<&'a [u8]>,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Value, ProtocolError>> {
        let upload_owned = upload.map(|b| b.to_vec());
        Box::pin(async move {
            let ctx = BrokerRequestContext {
                caller: self.caller.clone(),
                upload: upload_owned,
                live: Arc::new(|| true),
                client_key: "mcp-e2e".to_owned(),
            };
            let reply = self.service.dispatch(payload, ctx).await;
            extract_protocol_error(&reply)?;
            Ok(reply)
        })
    }
}

fn parse_tool_json(res: &Value) -> Value {
    assert_eq!(
        res["isError"],
        Value::Bool(false),
        "tool returned error: {res:?}"
    );
    let text = res["content"][0]["text"]
        .as_str()
        .expect("tool result text");
    serde_json::from_str(text).expect("valid JSON tool payload")
}

#[tokio::test]
async fn full_stack_mcp_runner_to_real_broker_service_covers_all_p0_tools() {
    let dir = TempDir::new().unwrap();
    let cfg_dir = dir.path().join("config");
    let profile_dir = dir.path().join("profile");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&profile_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&profile_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // 1. Build a real KDBX vault with admin + account entries.
    let vault_path = dir.path().join("e2e.kdbx");
    let mut vault = KdbxVault::create_new(
        "E2eVault",
        KdbxVault::fast_test_config(),
        "MasterPass#123!".to_owned().into(),
        None,
        true,
    )
    .unwrap();
    let group_id = vault.create_group(None, "Infra").unwrap();
    let admin_secret = "AdminSecret#TopValue99";
    let admin_entry_id = vault
        .create_entry(
            group_id,
            CreateEntryInput {
                title: "ProxmoxAdmin".to_owned(),
                username: "root".to_owned(),
                password: Some(admin_secret.to_owned().into()),
                url: "https://proxmox.example.invalid:8006/".to_owned(),
                notes: None,
                ..Default::default()
            },
        )
        .unwrap();
    let account_secret = "ExistingAccount#Pass77";
    let account_entry_id = vault
        .create_entry(
            group_id,
            CreateEntryInput {
                title: "ServiceAccount".to_owned(),
                username: "svc-ops".to_owned(),
                password: Some(account_secret.to_owned().into()),
                url: "https://proxmox.example.invalid:8006/".to_owned(),
                notes: None,
                ..Default::default()
            },
        )
        .unwrap();
    let fp = vault.save_to_new_file(&vault_path).unwrap();
    let snap = vault.owner_snapshot();

    // 2. Build real Workspace with auto-approval enabled for the tested actions so the
    //    in-process E2E flow exercises the real policy/auto-approval gates without blocking UI modals.
    let vault_id = Uuid::new_v4();
    let mut workspace = Workspace::open(&cfg_dir).unwrap();
    for key in ReviewActionKey::ALL {
        workspace.set_review_action(key, false).unwrap();
    }
    for key in GuestAutoApprovalKey::ALL {
        workspace.set_guest_auto_approval(key, true).unwrap();
    }
    for key in ScopedAutoApprovalKey::ALL {
        workspace.set_scoped_auto_approval(key, true).unwrap();
    }
    workspace
        .registry
        .upsert(Registration {
            id: vault_id,
            name: "E2eVault".to_owned(),
            target: VaultTarget {
                database: vault_path,
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: Some(fp),
            credential_epoch: Some(vault_id),
            credential_nonces: BTreeMap::new(),
        })
        .unwrap();
    workspace.set_unlocked_session(vault_id, convert_owner_snapshot(snap));
    workspace.pause(false, false).unwrap();

    let activity = ActivityStore::new(cfg_dir.join("activity.sqlite"));
    let _ = activity.recover(90).unwrap();
    let grants = GrantStore::open(&cfg_dir, &workspace, &activity).unwrap();
    let approvals = Arc::new(ApprovalQueue::default());

    let vault_provider = Arc::new(InProcessKdbxProvider::new());
    vault_provider.insert_vault(vault_id, vault);
    let transport = Arc::new(E2eMockTransport::default());
    let service = BrokerService::from_scoped(ScopedBroker::new(
        workspace,
        grants,
        activity,
        approvals,
        vault_provider.clone(),
        transport.clone(),
        Arc::new(NoopCommandRunner),
    ));

    let caller = CallerIdentity {
        uid: 0,
        os_sid: Some(TEST_CALLER_SID.to_owned()),
    };
    let mcp_broker = Arc::new(InProcessBrokerTransport {
        service: service.clone(),
        caller: caller.clone(),
    });
    let runner = McpRunner::new(
        mcp_broker,
        RunnerMode::FixedProfile {
            profile_dir: profile_dir.clone(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    let started = Instant::now();

    // 3. Enroll token via MCP `request_access` covering all required uses & origins, then approve in GrantStore.
    let pve_origin = "https://proxmox.example.invalid:8006/";
    let ssh_origin = "ssh://host.example.invalid:22";
    let enroll_res = runner
        .call_tool(&json!({
            "name": "request_access",
            "arguments": {
                "note": "Full-stack E2E enrollment",
                "request": {
                    "identity": "E2E Agent",
                    "project": "KeeperWindows",
                    "items": [
                        {
                            "vault": vault_id.to_string(),
                            "entry": admin_entry_id.to_string(),
                            "metadata": true,
                            "username": true,
                            "uses": ["https", "https_results", "https_body", "browser", "ssh_exec", "ssh_sftp"],
                            "origins": [pve_origin, ssh_origin]
                        },
                        {
                            "vault": vault_id.to_string(),
                            "entry": account_entry_id.to_string(),
                            "metadata": true,
                            "uses": ["https", "https_body"],
                            "origins": [pve_origin]
                        }
                    ]
                }
            }
        }))
        .await;
    let enroll_body = parse_tool_json(&enroll_res);
    assert_eq!(enroll_body["status"], "pending");

    // Owner approves the pending grant in the real GrantStore.
    let pending_id = {
        let st = service.scoped().lock_state();
        *st.grants
            .records()
            .keys()
            .next()
            .expect("pending grant record")
    };
    service
        .scoped()
        .approve_grant(pending_id, None, None)
        .unwrap();

    // Confirm active status via MCP `access_status`.
    let status_body = parse_tool_json(
        &runner
            .call_tool(&json!({
                "name": "access_status",
                "arguments": { "details": true }
            }))
            .await,
    );
    assert_eq!(status_body["status"], "active");

    // 4. E2E `console_open` + `console_input` using canonical Linux `ConsoleOpenDescriptor` & `ConsoleInputEvent`.
    let console_open_body = parse_tool_json(
        &runner
            .call_tool(&json!({
                "name": "console_open",
                "arguments": {
                    "vault": vault_id.to_string(),
                    "entry": admin_entry_id.to_string(),
                    "note": "Open VM console",
                    "request": {
                        "origin": pve_origin,
                        "certificate_sha256": TEST_CERT_PIN,
                        "login": {
                            "path": "/api2/json/access/ticket",
                            "form": {"username": "{{username}}", "realm": "pam", "password": "{{password}}"},
                            "capture": {"cookie": "/data/ticket", "csrf": "/data/CSRFPreventionToken"}
                        },
                        "connect": {
                            "method": "POST",
                            "path": "/api2/json/nodes/pve/qemu/103/vncproxy",
                            "auth": "session",
                            "headers": {
                                "Cookie": "PVEAuthCookie={{session.cookie}}",
                                "CSRFPreventionToken": "{{session.csrf}}"
                            },
                            "form": {"websocket": "1"},
                            "capture": {"vnc": "/data/ticket", "port": "/data/port", "vnc_password": "/data/password"}
                        },
                        "socket": {
                            "path": "/api2/json/nodes/pve/qemu/103/vncwebsocket",
                            "headers": {"Cookie": "PVEAuthCookie={{session.cookie}}"},
                            "query": {"port": "{{session.port}}", "vncticket": "{{session.vnc}}"},
                            "password": "{{session.vnc_password}}"
                        }
                    }
                }
            }))
            .await,
    );
    let console_id = console_open_body["console"].as_str().unwrap().to_owned();
    assert!(Uuid::parse_str(&console_id).is_ok());

    let console_in_body = parse_tool_json(
        &runner
            .call_tool(&json!({
                "name": "console_input",
                "arguments": {
                    "console": console_id,
                    "note": "Type command",
                    "events": [
                        { "key": "Tab" },
                        { "text": "uname -a" },
                        { "key": "Enter" },
                        { "x": 80, "y": 45 }
                    ]
                }
            }))
            .await,
    );
    assert_eq!(console_in_body["outcome"], "succeeded");
    assert_eq!(transport.console_opens.lock().len(), 1);
    assert_eq!(transport.console_inputs.lock().len(), 1);
    assert_eq!(transport.console_inputs.lock()[0].events.len(), 4);

    // 5. E2E `guest_run` (multiline JSON command) + `guest_status` (real remote poll, not cached submit!).
    let guest_receipt = Uuid::new_v4().to_string();
    let guest_run_body = parse_tool_json(
        &runner
            .call_tool(&json!({
                "name": "guest_run",
                "arguments": {
                    "vault": vault_id.to_string(),
                    "entry": admin_entry_id.to_string(),
                    "receipt": guest_receipt,
                    "note": "Run multiline guest command",
                    "guest_command": "echo first\necho\tsecond",
                    "workflow": {
                        "origin": pve_origin,
                        "certificate_sha256": TEST_CERT_PIN,
                        "body_type": "json",
                        "command_field": "command",
                        "job_query": "job",
                        "argument_prefix": ["/bin/bash", "-c"],
                        "submit": {
                            "request": {"method": "POST", "path": "/guests/103/exec", "auth": "bearer"},
                            "job_path": "/data/id"
                        },
                        "poll": {
                            "request": {"method": "GET", "path": "/guests/103/status", "auth": "bearer"},
                            "result": {"path": "/data", "columns": ["done", "code", "out-data"]}
                        }
                    }
                }
            }))
            .await,
    );
    assert_eq!(guest_run_body["outcome"], "succeeded");

    let guest_status_body = parse_tool_json(
        &runner
            .call_tool(&json!({
                "name": "guest_status",
                "arguments": { "receipt": guest_receipt }
            }))
            .await,
    );
    assert_eq!(guest_status_body["outcome"], "succeeded");
    assert_eq!(guest_status_body["data"][0]["done"], Value::Bool(true));
    assert_eq!(guest_status_body["data"][0]["out-data"], "polled-job=9876");

    // 6. E2E `provision_account`: preserves existing account entry password & role->api_field direction!
    let prov_receipt = Uuid::new_v4().to_string();
    let prov_body = parse_tool_json(
        &runner
            .call_tool(&json!({
                "name": "provision_account",
                "arguments": {
                    "vault": vault_id.to_string(),
                    "entry": admin_entry_id.to_string(),
                    "account": account_entry_id.to_string(),
                    "receipt": prov_receipt,
                    "note": "Provision service account",
                    "body_type": "json",
                    "fields": { "username": "login", "password": "initial_password" },
                    "workflow": {
                        "type": "https_results",
                        "origin": pve_origin,
                        "certificate_sha256": TEST_CERT_PIN,
                        "approve_write_once": true,
                        "request": {
                            "path": "/accounts",
                            "method": "POST",
                            "auth": "bearer",
                            "json": { "enabled": true }
                        },
                        "result": { "path": "/data", "columns": ["id", "created"] }
                    }
                }
            }))
            .await,
    );
    assert_eq!(prov_body["outcome"], "succeeded");
    assert_eq!(prov_body["data"][0]["id"], "acct-42");
    {
        let provs = transport.provisions.lock();
        assert_eq!(provs.len(), 1);
        assert_eq!(provs[0].provision["fields"]["password"], "initial_password");
        assert_eq!(provs[0].provision["fields"]["username"], "login");
        let acct_sec = provs[0]
            .account_secret
            .as_ref()
            .expect("broker must pass existing account_secret");
        assert_eq!(acct_sec.password.as_str(), account_secret);
        assert_eq!(acct_sec.username, "svc-ops");
    }
    // Verify vault entry password was NOT overwritten!
    vault_provider
        .with_vault(vault_id, |v| {
            let pw = v.entry_password(account_entry_id)?;
            assert_eq!(pw.as_str(), account_secret);
            Ok(())
        })
        .unwrap();

    // 7. E2E `ssh_exec` (preserves newlines/tabs, scrubs secret) & `ssh_download` (preserves >240 chars).
    let ssh_exec_body = parse_tool_json(
        &runner
            .call_tool(&json!({
                "name": "ssh_exec",
                "arguments": {
                    "vault": vault_id.to_string(),
                    "entry": admin_entry_id.to_string(),
                    "origin": ssh_origin,
                    "command": "uname -a",
                    "note": "Check remote kernel"
                }
            }))
            .await,
    );
    assert_eq!(ssh_exec_body["outcome"], "succeeded");
    let stdout = ssh_exec_body["stdout"].as_str().unwrap();
    assert!(
        stdout.contains("line1\n\tline2\n"),
        "newlines/tabs must be preserved: {stdout:?}"
    );
    assert!(
        !stdout.contains(admin_secret),
        "secret must be scrubbed from stdout: {stdout:?}"
    );

    let ssh_dl_body = parse_tool_json(
        &runner
            .call_tool(&json!({
                "name": "ssh_download",
                "arguments": {
                    "vault": vault_id.to_string(),
                    "entry": admin_entry_id.to_string(),
                    "origin": ssh_origin,
                    "remote_path": "/etc/app.conf",
                    "encoding": "text",
                    "note": "Download config"
                }
            }))
            .await,
    );
    assert_eq!(ssh_dl_body["outcome"], "succeeded");
    let dl_content = ssh_dl_body["content"].as_str().unwrap();
    assert!(
        dl_content.len() > 240 && dl_content.contains('\n') && dl_content.contains("end=true"),
        "ssh_download(text) must preserve >240-char multiline content: len={}",
        dl_content.len()
    );

    // 8. E2E `use_password(browser)` routes cleanly to `https_action(usage_type = "browser")` with `BrowserSignInSpec`.
    let browser_body = parse_tool_json(
        &runner
            .call_tool(&json!({
                "name": "use_password",
                "arguments": {
                    "vault": vault_id.to_string(),
                    "entry": admin_entry_id.to_string(),
                    "note": "Sign in to web console",
                    "usage": {
                        "type": "browser",
                        "url": "https://proxmox.example.invalid:8006/login",
                        "submit_url": "https://proxmox.example.invalid:8006/session",
                        "form_id": "login-form",
                        "username_field": "username",
                        "password_field": "password",
                        "success_id": "dashboard-root",
                        "success_url": "https://proxmox.example.invalid:8006/dashboard"
                    }
                }
            }))
            .await,
    );
    assert_eq!(browser_body["outcome"], "succeeded");
    {
        let actions = transport.https_actions.lock();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].usage_type, "browser");
        let spec = actions[0]
            .browser
            .as_ref()
            .expect("BrowserSignInSpec must be wired");
        assert_eq!(spec.form_id, "login-form");
        assert_eq!(spec.success_id, "dashboard-root");
    }

    // Latency sanity check: all 10 full-stack MCP -> BrokerService calls must finish promptly
    // without deadlocking (allowing headroom for contended shared CI runners).
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(15),
        "full-stack E2E took unexpectedly long: {elapsed:?}"
    );
}
