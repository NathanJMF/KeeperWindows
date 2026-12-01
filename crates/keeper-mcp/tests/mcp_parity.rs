use std::collections::HashSet;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use keeper_core::protocol::{
    encode_ndjson_frame, ErrorCode, ProtocolError, CLIENT_TIMEOUT, MAX_LINE_BYTES, MAX_MESSAGE,
    MCP_PROTOCOLS, UPLOAD_LIMIT,
};
use keeper_win_sandbox::ipc::mock_pipe::MockPipeServer;
use keeper_win_sandbox::ipc::{
    broker_pipe_path, build_connect_pipe_sddl, build_pipe_sddl, connect_pipe_path,
    LocalTransportClient, LocalTransportServer, PipeServerConfig,
};

use keeper_mcp::broker::{BrokerTransport, LocalPipeBrokerClient, MockBrokerTransport};
use keeper_mcp::connect::{
    encode_profile_notification, process_incoming_line, process_outgoing_line, proxy,
    validate_profile_name, MAX_INPUT_BYTES,
};
use keeper_mcp::runner::{McpRunner, RunnerAttribution, RunnerMode, WaitBackoff};
use keeper_mcp::schemas::{
    all_tools, tool_definition, ALL_TOOL_NAMES, SERVER_INSTRUCTIONS, TOOLS_WITHOUT_NOTE,
};

const TEST_OWNER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";
const TEST_RUNNER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1002";

fn uuid_v4_str(n: u8) -> String {
    format!("11111111-2222-4333-8444-5555555555{n:02x}")
}

fn minimal_png_b64() -> String {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(b"\x00\x00\x00\rIHDRfake");
    B64_STANDARD.encode(&bytes)
}

fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

#[test]
fn all_27_tool_schemas_have_exact_hints_profiles_notes_and_windows_descriptions() {
    let tools = all_tools();
    assert_eq!(tools.len(), 27);
    assert_eq!(ALL_TOOL_NAMES.len(), 27);

    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(names, ALL_TOOL_NAMES);

    let expected_read_only: HashSet<&str> = [
        "discover",
        "access_status",
        "edit_status",
        "write_status",
        "guest_status",
        "guest_wait",
        "console_view",
        "console_wait",
        "workflow_status",
        "list_vaults",
        "list_entries",
        "ssh_download",
    ]
    .into_iter()
    .collect();

    let expected_without_note: HashSet<&str> = TOOLS_WITHOUT_NOTE.iter().copied().collect();
    assert_eq!(expected_without_note.len(), 7);

    let mut note_count = 0usize;
    let mut read_only_count = 0usize;

    for tool in &tools {
        let name = tool["name"].as_str().unwrap();
        let schema = tool["inputSchema"].as_object().unwrap();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], Value::Bool(false), "{name}");

        let props = schema["properties"].as_object().unwrap();
        let profile = props
            .get("profile")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{name} missing profile"));
        assert_eq!(profile["type"], "string");
        assert_eq!(profile["pattern"], "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$");

        if expected_without_note.contains(name) {
            assert!(
                !props.contains_key("note"),
                "{name} must not have auto-injected note"
            );
        } else {
            let note = props
                .get("note")
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("{name} missing note"));
            assert_eq!(note["type"], "string");
            assert_eq!(note["minLength"], 1);
            assert_eq!(note["maxLength"], 180);
            note_count += 1;
        }

        let ro = tool["annotations"]["readOnlyHint"].as_bool().unwrap();
        assert_eq!(
            ro,
            expected_read_only.contains(name),
            "readOnlyHint mismatch for {name}"
        );
        if ro {
            read_only_count += 1;
        }
    }

    assert_eq!(note_count, 20);
    assert_eq!(read_only_count, 12);

    // Check Windows trusted executable descriptions on local_command and networked_command.
    let use_pw = tool_definition("use_password").unwrap();
    let one_of = use_pw["inputSchema"]["properties"]["usage"]["oneOf"]
        .as_array()
        .unwrap();
    for variant_name in ["local_command", "networked_command"] {
        let variant = one_of
            .iter()
            .find(|v| v["properties"]["type"]["enum"][0] == variant_name)
            .unwrap_or_else(|| panic!("missing {variant_name}"));
        let desc = variant["properties"]["command"]["description"]
            .as_str()
            .unwrap();
        assert!(desc.contains("System32"));
        assert!(desc.contains("ProgramFiles"));
        assert!(!desc.contains("/usr/bin"));
    }
}

#[tokio::test]
async fn initialize_ping_tools_list_and_strict_framing() {
    let dir = private_tempdir();
    let broker = Arc::new(MockBrokerTransport::new());
    let mut runner = McpRunner::new(
        broker,
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    for ver in MCP_PROTOCOLS {
        let resp = runner
            .dispatch_message(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": ver}
            }))
            .await
            .unwrap();
        assert_eq!(resp["result"]["protocolVersion"], ver);
        assert_eq!(resp["result"]["serverInfo"]["name"], "Keeper");
        assert_eq!(resp["result"]["serverInfo"]["version"], "1");
        assert_eq!(
            resp["result"]["capabilities"],
            json!({"tools": {}, "resources": {}})
        );
        assert_eq!(resp["result"]["instructions"], SERVER_INSTRUCTIONS);
    }

    let fallback = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": "init-fallback",
            "method": "initialize",
            "params": {"protocolVersion": "1999-01-01"}
        }))
        .await
        .unwrap();
    assert_eq!(fallback["result"]["protocolVersion"], "2025-06-18");

    let ping = runner
        .dispatch_message(json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
        .await
        .unwrap();
    assert_eq!(ping["result"], json!({}));

    let list = runner
        .dispatch_message(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
        .await
        .unwrap();
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 27);

    // Duplicate JSON keys and NaN rejected with -32700 Parse error.
    let dup_bytes = runner
        .dispatch_frame(br#"{"jsonrpc":"2.0","id":4,"id":5,"method":"ping"}"#)
        .await
        .unwrap();
    let dup_val: Value = serde_json::from_slice(&dup_bytes).unwrap();
    assert_eq!(dup_val["error"]["code"], -32700);

    let nan_bytes = runner
        .dispatch_frame(br#"{"jsonrpc":"2.0","id":4,"method":"ping","params":{"x":NaN}}"#)
        .await
        .unwrap();
    let nan_val: Value = serde_json::from_slice(&nan_bytes).unwrap();
    assert_eq!(nan_val["error"]["code"], -32700);

    // Unknown method returns -32601.
    let missing = runner
        .dispatch_message(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/nope"}))
        .await
        .unwrap();
    assert_eq!(missing["error"]["code"], -32601);

    // Oversized frame exceeding MAX_MESSAGE over serve() stream emits -32600 and continues cleanly.
    let mut stream_in = vec![b'a'; MAX_MESSAGE + 100];
    stream_in.push(b'\n');
    stream_in.extend_from_slice(br#"{"jsonrpc":"2.0","id":99,"method":"ping"}"#);
    stream_in.push(b'\n');

    let mut out = Vec::new();
    runner
        .serve(BufReader::new(stream_in.as_slice()), &mut out)
        .await
        .unwrap();
    assert!(out.is_ascii());
    let lines: Vec<&[u8]> = out
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(lines.len(), 2);
    let err_line: Value = serde_json::from_slice(lines[0]).unwrap();
    assert_eq!(err_line["error"]["code"], -32600);
    assert_eq!(
        err_line["error"]["message"],
        "Message exceeds maximum size limit."
    );
    let ok_line: Value = serde_json::from_slice(lines[1]).unwrap();
    assert_eq!(ok_line["id"], 99);
    assert_eq!(ok_line["result"], json!({}));
}

#[tokio::test]
async fn four_level_profile_resolution_isolation_and_ephemeral_blocking() {
    let root = private_tempdir();
    let broker = Arc::new(MockBrokerTransport::with_handler(|payload, _, _| {
        let op = payload["operation"].as_str().unwrap();
        match op {
            "request_access" => Ok(json!({"status": "pending"})),
            "workflow_request" => Ok(json!({
                "id": payload["request"]["id"],
                "expires_in": 1800,
                "receipts": {"step1": uuid::Uuid::new_v5(
                    &uuid::Uuid::parse_str(payload["request"]["id"].as_str().unwrap()).unwrap(),
                    b"step1"
                ).to_string()}
            })),
            "discover" => Ok(json!({"vaults": []})),
            _ => Ok(json!({"status": "active"})),
        }
    }));

    let mut runner = McpRunner::new(
        broker.clone(),
        RunnerMode::ProjectProfiles {
            profiles_root: root.path().to_path_buf(),
            connection_profiles: true,
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // Level 3 notification sent before initialize/tools/call.
    let notif_none = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "method": "keeper/profile",
            "params": {"name": "conn-alpha"}
        }))
        .await;
    assert!(notif_none.is_none());

    // Level 4 test on a fresh runner without keeper/profile, _meta, or arguments.profile.
    let mut eph_runner = McpRunner::new(
        broker.clone(),
        RunnerMode::ProjectProfiles {
            profiles_root: root.path().to_path_buf(),
            connection_profiles: true,
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // Ephemeral profile allows discover (no token) and access_status (uninitialized),
    // but blocks request_access and workflow_request with registration.
    let disc = eph_runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "discover", "arguments": {"note": "caf\u{00e9}"}}
        }))
        .await
        .unwrap();
    assert_eq!(disc["result"]["isError"], Value::Bool(false));

    let uninit = eph_runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "access_status", "arguments": {"details": true}}
        }))
        .await
        .unwrap();
    assert_eq!(uninit["result"]["isError"], Value::Bool(false));
    let status_json: Value =
        serde_json::from_str(uninit["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(status_json["status"], "uninitialized");

    let blocked_req = eph_runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "request_access",
                "arguments": {
                    "request": {
                        "identity": "agent",
                        "project": "proj",
                        "items": [{"vault": uuid_v4_str(1)}]
                    }
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(blocked_req["result"]["isError"], Value::Bool(true));
    assert!(blocked_req["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Pass a persistent profile parameter"));

    let blocked_wf = eph_runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "workflow_request",
                "arguments": {
                    "registration": {"identity": "agent", "project": "proj"},
                    "request": {
                        "id": uuid_v4_str(2),
                        "vault": uuid_v4_str(1),
                        "entry": uuid_v4_str(3),
                        "origin": "https://example.com/",
                        "steps": [{
                            "name": "step1",
                            "request": {"path": "/ok", "auth": "bearer", "method": "POST"},
                            "result": {"path": "/ok", "columns": ["state"]}
                        }]
                    }
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(blocked_wf["result"]["isError"], Value::Bool(true));
    assert!(blocked_wf["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Pass a persistent profile parameter"));

    // Level 3 (keeper/profile) IS allowed to enroll (not ephemeral), and creates sha256("connection:conn-alpha")/token.
    let conn_req = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "request_access",
                "arguments": {
                    "request": {
                        "identity": "agent",
                        "project": "proj",
                        "items": [{"vault": uuid_v4_str(1)}]
                    }
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(conn_req["result"]["isError"], Value::Bool(false));

    let expected_conn_hash = hex::encode(Sha256::digest(b"connection:conn-alpha"));
    let conn_token = std::fs::read_to_string(root.path().join(&expected_conn_hash).join("token"))
        .unwrap()
        .trim_end()
        .to_owned();
    assert_eq!(conn_token.len(), 64);

    // Attempting keeper/profile AFTER tools/call must be ignored (cannot switch connection profile).
    runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "method": "keeper/profile",
            "params": {"name": "conn-beta"}
        }))
        .await;
    let beta_hash = hex::encode(Sha256::digest(b"connection:conn-beta"));
    assert!(!root.path().join(&beta_hash).exists());

    // Level 2 (arguments.profile) overrides Level 3 and uses sha256("task:task-7").
    let task_req = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "request_access",
                "arguments": {
                    "profile": "task-7",
                    "request": {
                        "identity": "agent",
                        "project": "proj",
                        "items": [{"vault": uuid_v4_str(1)}]
                    }
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(task_req["result"]["isError"], Value::Bool(false));
    let expected_task_hash = hex::encode(Sha256::digest(b"task:task-7"));
    let task_token = std::fs::read_to_string(root.path().join(&expected_task_hash).join("token"))
        .unwrap()
        .trim_end()
        .to_owned();
    assert_ne!(task_token, conn_token);

    // Level 1 (_meta threadId/conversationId/sessionId/chatId) overrides BOTH Level 2 and Level 3!
    let meta_req = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "_meta": {"conversationId": "conv-42", "sessionId": "ignored"},
                "name": "request_access",
                "arguments": {
                    "profile": "task-7",
                    "request": {
                        "identity": "agent",
                        "project": "proj",
                        "items": [{"vault": uuid_v4_str(1)}]
                    }
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(meta_req["result"]["isError"], Value::Bool(false));
    let expected_meta_hash = hex::encode(Sha256::digest(b"conv-42"));
    let meta_token = std::fs::read_to_string(root.path().join(&expected_meta_hash).join("token"))
        .unwrap()
        .trim_end()
        .to_owned();
    assert_ne!(meta_token, task_token);
    assert_ne!(meta_token, conn_token);

    // Verify note is rejected on tools without note (e.g. access_status).
    let bad_note = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": {
                "name": "access_status",
                "arguments": {"profile": "task-7", "note": "should fail"}
            }
        }))
        .await
        .unwrap();
    assert_eq!(bad_note["result"]["isError"], Value::Bool(true));

    // Verify non-connection mode requires _meta chat ID.
    let mut strict_runner = McpRunner::new(
        broker.clone(),
        RunnerMode::ProjectProfiles {
            profiles_root: root.path().to_path_buf(),
            connection_profiles: false,
        },
        RunnerAttribution::default(),
    )
    .unwrap();
    let missing_meta = strict_runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 24,
            "method": "tools/call",
            "params": {"name": "discover", "arguments": {"profile": "task-7"}}
        }))
        .await
        .unwrap();
    assert_eq!(missing_meta["result"]["isError"], Value::Bool(true));
    assert!(missing_meta["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("thread or conversation ID"));

    // Verify discover did not send a token while request_access did.
    let calls = broker.calls();
    assert!(calls[0].payload.get("token").is_none());
    assert_eq!(calls[0].payload["context"]["note"], "café");
    assert_eq!(calls[1].payload["token"], conn_token);
    assert_eq!(calls[2].payload["token"], task_token);
    assert_eq!(calls[2].payload["context"]["chat_id"], "task-7");
    assert_eq!(calls[3].payload["token"], meta_token);
    assert_eq!(calls[3].payload["context"]["chat_id"], "conv-42");
}

#[tokio::test]
async fn console_view_image_content_block_and_status_mode() {
    let dir = tempfile::tempdir().unwrap();
    let png = minimal_png_b64();
    let png_clone = png.clone();
    let broker = Arc::new(MockBrokerTransport::with_handler(move |payload, _, _| {
        if payload.get("status_only") == Some(&Value::Bool(true)) {
            Ok(json!({"width": 1024, "height": 768, "changed": false}))
        } else {
            Ok(json!({"width": 1024, "height": 768, "scale": 1, "png_base64": png_clone}))
        }
    }));

    // Create active token in fixed profile.
    std::fs::write(dir.path().join("token"), format!("{}\n", "a".repeat(64))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            dir.path().join("token"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }

    let runner = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // image=true pops png_base64 and appends MCP image block.
    let res_img = runner
        .call_tool(&json!({
            "name": "console_view",
            "arguments": {"console": uuid_v4_str(9), "image": true}
        }))
        .await;
    assert_eq!(res_img["isError"], Value::Bool(false));
    let content = res_img["content"].as_array().unwrap();
    assert_eq!(content.len(), 2);
    let text_json: Value = serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text_json, json!({"width": 1024, "height": 768, "scale": 1}));
    assert!(text_json.get("png_base64").is_none());
    assert_eq!(
        content[1],
        json!({"type": "image", "data": png, "mimeType": "image/png"})
    );

    // image omitted -> status_only=true, single text block.
    let res_status = runner
        .call_tool(&json!({
            "name": "console_view",
            "arguments": {"console": uuid_v4_str(9)}
        }))
        .await;
    assert_eq!(res_status["isError"], Value::Bool(false));
    assert_eq!(res_status["content"].as_array().unwrap().len(), 1);
    assert_eq!(broker.calls()[1].payload["status_only"], Value::Bool(true));
}

#[tokio::test]
async fn guest_wait_exponential_backoff_strict_match_and_console_wait() {
    let default_backoff = WaitBackoff::default();
    assert_eq!(default_backoff.initial, Duration::from_secs(1));
    assert_eq!(default_backoff.max, Duration::from_secs(5));

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("token"), format!("{}\n", "b".repeat(64))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            dir.path().join("token"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }

    let step = Arc::new(AtomicUsize::new(0));
    let timestamps = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let start = tokio::time::Instant::now();

    let step_c = Arc::clone(&step);
    let ts_c = Arc::clone(&timestamps);
    let broker = Arc::new(MockBrokerTransport::with_handler(move |payload, _, _| {
        ts_c.lock()
            .push(tokio::time::Instant::now().duration_since(start));
        let n = step_c.fetch_add(1, Ordering::SeqCst);
        let op = payload["operation"].as_str().unwrap();
        if op == "guest_status" {
            // Poll 0: busy; Poll 1: bool true (must NOT match int 1!);
            // Poll 2: running; Poll 3: running; Poll 4: matched 1!
            match n {
                0 => Err(ProtocolError::new(ErrorCode::Busy, None)),
                1 => Ok(
                    json!({"id": payload["receipt"], "outcome": "succeeded", "http_status": 200, "data": [{"state": true}]}),
                ),
                2 | 3 => Ok(
                    json!({"id": payload["receipt"], "outcome": "succeeded", "http_status": 200, "data": [{"state": "running"}]}),
                ),
                _ => Ok(
                    json!({"id": payload["receipt"], "outcome": "succeeded", "http_status": 200, "data": [{"state": 1}]}),
                ),
            }
        } else {
            // console_view status_only polling
            if n < 2 {
                Ok(json!({"width": 800, "height": 600, "changed": false}))
            } else {
                Ok(json!({"width": 800, "height": 600, "changed": true}))
            }
        }
    }));

    let runner = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap()
    .with_backoff(WaitBackoff {
        initial: Duration::from_millis(15),
        max: Duration::from_millis(75),
    });

    let guest_res = runner
        .call_tool(&json!({
            "name": "guest_wait",
            "arguments": {
                "receipt": uuid_v4_str(10),
                "until": "state",
                "equals": 1,
                "timeout": 5
            }
        }))
        .await;
    assert_eq!(guest_res["isError"], Value::Bool(false));
    let body: Value =
        serde_json::from_str(guest_res["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["wait"], "matched");

    // Verify exponential doubling backoff: gap0 >= 15ms, gap1 >= 30ms, gap2 >= 60ms, gap3 >= 75ms (clamped at max).
    let ts = timestamps.lock().clone();
    assert_eq!(ts.len(), 5);
    assert!(ts[1] - ts[0] >= Duration::from_millis(12));
    assert!(ts[2] - ts[1] >= Duration::from_millis(25));
    assert!(ts[3] - ts[2] >= Duration::from_millis(50));
    assert!(ts[4] - ts[3] >= Duration::from_millis(65));

    // Test console_wait
    step.store(0, Ordering::SeqCst);
    let console_res = runner
        .call_tool(&json!({
            "name": "console_wait",
            "arguments": {"console": uuid_v4_str(11), "timeout": 5}
        }))
        .await;
    assert_eq!(console_res["isError"], Value::Bool(false));
    let console_body: Value =
        serde_json::from_str(console_res["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(console_body["wait"], "changed");
    assert_eq!(console_body["changed"], Value::Bool(true));

    // Test guest_wait timeout strips `data` and returns `wait: "timed_out"`.
    let timeout_broker = Arc::new(MockBrokerTransport::with_handler(|payload, _, _| {
        Ok(json!({
            "id": payload["receipt"],
            "outcome": "succeeded",
            "http_status": 200,
            "data": [{"state": "pending"}]
        }))
    }));
    let timeout_runner = McpRunner::new(
        timeout_broker,
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap()
    .with_backoff(WaitBackoff {
        initial: Duration::from_millis(40),
        max: Duration::from_millis(40),
    });
    let timed_out = timeout_runner
        .call_tool(&json!({
            "name": "guest_wait",
            "arguments": {
                "receipt": uuid_v4_str(12),
                "until": "state",
                "equals": "done",
                "timeout": 1
            }
        }))
        .await;
    assert_eq!(timed_out["isError"], Value::Bool(false));
    let to_body: Value =
        serde_json::from_str(timed_out["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(to_body["wait"], "timed_out");
    assert!(to_body.get("data").is_none());
}

#[test]
fn connect_input_path_validation_and_schema_interception() {
    assert!(validate_profile_name("valid_profile-1").is_ok());
    assert!(validate_profile_name("-bad").is_err());
    assert!(validate_profile_name(&"a".repeat(65)).is_err());
    assert!(validate_profile_name("bad/name").is_err());

    let notif = encode_profile_notification("my-agent").unwrap();
    let notif_val: Value = serde_json::from_slice(&notif).unwrap();
    assert_eq!(
        notif_val,
        json!({"jsonrpc": "2.0", "method": "keeper/profile", "params": {"name": "my-agent"}})
    );

    // tools/list interception injects input_path onto use_password & ssh_upload ONLY when missing.
    let list_reply = encode_ndjson_frame(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {"name": "list_vaults", "inputSchema": {"type": "object", "properties": {}}},
                    {"name": "use_password", "inputSchema": {"type": "object", "properties": {"entry": {"type": "string"}}}},
                    {"name": "ssh_upload", "inputSchema": {"type": "object", "properties": {"remote_path": {"type": "string"}}}}
                ]
            }
        }),
        MAX_LINE_BYTES,
    )
    .unwrap();
    let rewritten = process_incoming_line(&list_reply);
    let parsed: Value = serde_json::from_slice(&rewritten).unwrap();
    let tools = parsed["result"]["tools"].as_array().unwrap();
    assert!(tools[0]["inputSchema"]["properties"]
        .get("input_path")
        .is_none());
    assert_eq!(
        tools[1]["inputSchema"]["properties"]["input_path"]["type"],
        "string"
    );
    assert_eq!(
        tools[2]["inputSchema"]["properties"]["input_path"]["type"],
        "string"
    );

    let dir = tempfile::tempdir().unwrap();
    let regular_file = dir.path().join("payload.bin");
    std::fs::write(&regular_file, b"hello upload").unwrap();

    // Valid use_password rewrite strips input_path and writes input_base64.
    let valid_call = encode_ndjson_frame(
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "use_password",
                "arguments": {
                    "entry": uuid_v4_str(1),
                    "input_path": regular_file.to_str().unwrap()
                }
            }
        }),
        MAX_LINE_BYTES,
    )
    .unwrap();
    let (outgoing, local_err) = process_outgoing_line(&valid_call);
    assert!(local_err.is_none());
    let out_val: Value = serde_json::from_slice(&outgoing.unwrap()).unwrap();
    let args = out_val["params"]["arguments"].as_object().unwrap();
    assert!(!args.contains_key("input_path"));
    assert_eq!(args["input_base64"], B64_STANDARD.encode(b"hello upload"));

    // Mutual exclusion with input_base64 and content_base64.
    for conflict_key in ["input_base64", "content_base64"] {
        let bad = encode_ndjson_frame(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "ssh_upload",
                    "arguments": {
                        "input_path": regular_file.to_str().unwrap(),
                        conflict_key: "YWJj"
                    }
                }
            }),
            MAX_LINE_BYTES,
        )
        .unwrap();
        let (out, err) = process_outgoing_line(&bad);
        assert!(out.is_none());
        let err_val: Value = serde_json::from_slice(&err.unwrap()).unwrap();
        assert_eq!(err_val["result"]["isError"], Value::Bool(true));
        assert!(err_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Pass only one of"));
    }

    // Empty file rejection.
    let empty_file = dir.path().join("empty.bin");
    std::fs::write(&empty_file, b"").unwrap();
    let empty_req = encode_ndjson_frame(
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "ssh_upload",
                "arguments": {"input_path": empty_file.to_str().unwrap()}
            }
        }),
        MAX_LINE_BYTES,
    )
    .unwrap();
    let (out, err) = process_outgoing_line(&empty_req);
    assert!(out.is_none());
    let err_val: Value = serde_json::from_slice(&err.unwrap()).unwrap();
    assert!(err_val["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("empty"));

    // > 8 MiB file rejection.
    let big_file = dir.path().join("big.bin");
    {
        let f = std::fs::File::create(&big_file).unwrap();
        f.set_len((MAX_INPUT_BYTES as u64) + 1).unwrap();
    }
    let big_req = encode_ndjson_frame(
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "ssh_upload",
                "arguments": {"input_path": big_file.to_str().unwrap()}
            }
        }),
        MAX_LINE_BYTES,
    )
    .unwrap();
    let (out, err) = process_outgoing_line(&big_req);
    assert!(out.is_none());
    let err_val: Value = serde_json::from_slice(&err.unwrap()).unwrap();
    assert!(err_val["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("8 MiB"));

    // Directory (non-regular file) rejection.
    let dir_req = encode_ndjson_frame(
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "use_password",
                "arguments": {"input_path": dir.path().to_str().unwrap()}
            }
        }),
        MAX_LINE_BYTES,
    )
    .unwrap();
    let (out, err) = process_outgoing_line(&dir_req);
    assert!(out.is_none());
    let err_val: Value = serde_json::from_slice(&err.unwrap()).unwrap();
    assert_eq!(err_val["result"]["isError"], Value::Bool(true));

    // Symlink rejection.
    #[cfg(unix)]
    {
        let link_path = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&regular_file, &link_path).unwrap();
        let sym_req = encode_ndjson_frame(
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "use_password",
                    "arguments": {"input_path": link_path.to_str().unwrap()}
                }
            }),
            MAX_LINE_BYTES,
        )
        .unwrap();
        let (out, err) = process_outgoing_line(&sym_req);
        assert!(out.is_none());
        let err_val: Value = serde_json::from_slice(&err.unwrap()).unwrap();
        assert_eq!(err_val["result"]["isError"], Value::Bool(true));
        assert!(err_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("symlink"));
    }
}

#[tokio::test]
async fn end_to_end_connect_proxy_runner_and_local_pipe_broker_with_upload() {
    let temp = tempfile::tempdir().unwrap();
    let profiles_root = temp.path().join("profiles");
    std::fs::create_dir(&profiles_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&profiles_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // 1. Set up mock broker server over keeper_win_sandbox::ipc::MockPipeServer.
    let broker_cfg = PipeServerConfig::new(
        broker_pipe_path(TEST_OWNER_SID).unwrap(),
        build_pipe_sddl(TEST_OWNER_SID, TEST_RUNNER_SID).unwrap(),
        vec![TEST_OWNER_SID.to_owned(), TEST_RUNNER_SID.to_owned()],
    )
    .unwrap();
    let broker_pipe = Arc::new(MockPipeServer::bind(broker_cfg));
    let broker_client_ipc: Arc<dyn LocalTransportClient> =
        Arc::new(broker_pipe.client_for_peer(1001, TEST_RUNNER_SID));

    let received_upload = Arc::new(parking_lot::Mutex::new(None));
    let received_upload_c = Arc::clone(&received_upload);
    let broker_server_handle = tokio::spawn({
        let broker_pipe = Arc::clone(&broker_pipe);
        async move {
            // Request 1: request_access
            let conn1 = broker_pipe.accept().await.unwrap();
            let (r1, mut w1) = tokio::io::split(conn1);
            let mut br1 = BufReader::new(r1);
            let mut line1 = String::new();
            br1.read_line(&mut line1).await.unwrap();
            let req1: Value = serde_json::from_str(&line1).unwrap();
            assert_eq!(req1["operation"], "request_access");
            w1.write_all(&encode_ndjson_frame(&json!({"status": "active"}), 1024).unwrap())
                .await
                .unwrap();
            w1.flush().await.unwrap();

            // Request 2: ssh_upload with two-phase {"upload": true} handshake
            let conn2 = broker_pipe.accept().await.unwrap();
            let (r2, mut w2) = tokio::io::split(conn2);
            let mut br2 = BufReader::new(r2);
            let mut line2 = String::new();
            br2.read_line(&mut line2).await.unwrap();
            let req2: Value = serde_json::from_str(&line2).unwrap();
            assert_eq!(req2["operation"], "ssh_upload");
            let upload_size = req2["upload"]["size"].as_u64().unwrap() as usize;
            let upload_sha = req2["upload"]["sha256"].as_str().unwrap().to_owned();

            w2.write_all(&encode_ndjson_frame(&json!({"upload": true}), 1024).unwrap())
                .await
                .unwrap();
            w2.flush().await.unwrap();

            let mut uploaded = vec![0u8; upload_size];
            tokio::io::AsyncReadExt::read_exact(&mut br2, &mut uploaded)
                .await
                .unwrap();
            assert_eq!(hex::encode(Sha256::digest(&uploaded)), upload_sha);
            *received_upload_c.lock() = Some(uploaded.clone());

            let reply2 = json!({
                "outcome": "succeeded",
                "remote_path": req2["remote_path"],
                "bytes_written": upload_size
            });
            w2.write_all(&encode_ndjson_frame(&reply2, 1024).unwrap())
                .await
                .unwrap();
            w2.flush().await.unwrap();
        }
    });

    // 2. Wire McpRunner over LocalPipeBrokerClient -> connect::proxy over MockPipeServer.
    let broker_transport: Arc<dyn BrokerTransport> = Arc::new(LocalPipeBrokerClient::new(
        broker_pipe.endpoint().to_owned(),
        broker_client_ipc,
    ));
    let mut runner = McpRunner::new(
        broker_transport,
        RunnerMode::ProjectProfiles {
            profiles_root: profiles_root.clone(),
            connection_profiles: true,
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    let connect_cfg = PipeServerConfig::new(
        connect_pipe_path(TEST_OWNER_SID).unwrap(),
        build_connect_pipe_sddl(TEST_OWNER_SID).unwrap(),
        vec![TEST_OWNER_SID.to_owned()],
    )
    .unwrap();
    let connect_pipe = Arc::new(MockPipeServer::bind(connect_cfg));
    let connect_client = connect_pipe.client_for_peer(2002, TEST_OWNER_SID);

    let runner_handle = tokio::spawn({
        let connect_pipe = Arc::clone(&connect_pipe);
        async move {
            let conn = connect_pipe.accept().await.unwrap();
            let (r, w) = tokio::io::split(conn);
            runner.serve(BufReader::new(r), w).await.unwrap();
        }
    });

    // Prepare local upload file on client side.
    let upload_file = temp.path().join("deploy.txt");
    let mut f = std::fs::File::create(&upload_file).unwrap();
    f.write_all(b"secret-config-data").unwrap();
    drop(f);

    let mcp_requests = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "request_access",
                "arguments": {
                    "request": {
                        "identity": "claude",
                        "project": "KeeperWindows",
                        "items": [{"vault": uuid_v4_str(1), "entry": uuid_v4_str(2), "uses": ["ssh_sftp"], "origins": ["ssh://host.internal:22"]}]
                    }
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ssh_upload",
                "arguments": {
                    "vault": uuid_v4_str(1),
                    "entry": uuid_v4_str(2),
                    "origin": "ssh://host.internal",
                    "remote_path": "/etc/app/deploy.txt",
                    "input_path": upload_file.to_str().unwrap(),
                    "timeout": 45
                }
            }
        }),
    ];
    let mut stdin_bytes = Vec::new();
    for req in &mcp_requests {
        stdin_bytes.extend_from_slice(&encode_ndjson_frame(req, MAX_LINE_BYTES).unwrap());
    }

    let mut stdout_bytes = Vec::new();
    let pipe_stream = connect_client
        .connect(connect_pipe.endpoint())
        .await
        .unwrap();
    proxy(
        stdin_bytes.as_slice(),
        &mut stdout_bytes,
        pipe_stream,
        Some("e2e-conn"),
    )
    .await
    .unwrap();

    runner_handle.await.unwrap();
    broker_server_handle.await.unwrap();

    let lines: Vec<Value> = stdout_bytes
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(lines[1]["result"]["isError"], Value::Bool(false));
    assert_eq!(lines[2]["result"]["isError"], Value::Bool(false));
    let upload_res: Value =
        serde_json::from_str(lines[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(upload_res["outcome"], "succeeded");
    assert_eq!(upload_res["bytes_written"], 18);
    assert_eq!(
        received_upload.lock().as_deref(),
        Some(b"secret-config-data".as_slice())
    );

    // Ensure profile token was stored under sha256("connection:e2e-conn").
    let conn_dir = profiles_root.join(hex::encode(Sha256::digest(b"connection:e2e-conn")));
    assert!(conn_dir.join("token").exists());
}

#[tokio::test]
async fn runner_validates_ssh_use_password_and_provision_account_rules() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("token"), format!("{}\n", "c".repeat(64))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            dir.path().join("token"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }

    let broker = Arc::new(MockBrokerTransport::with_handler(|payload, _, _| {
        let op = payload["operation"].as_str().unwrap();
        match op {
            "use_password" => Ok(json!({"outcome": "dispatched"})),
            "ssh_exec" => {
                Ok(json!({"outcome": "succeeded", "exit_code": 0, "stdout": "ok", "stderr": ""}))
            }
            _ => Ok(json!({"outcome": "succeeded"})),
        }
    }));

    let runner = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // Reject /usr/bin paths on Windows runner, accept C:\Windows\System32\curl.exe.
    let bad_cmd = runner
        .call_tool(&json!({
            "name": "use_password",
            "arguments": {
                "entry": uuid_v4_str(1),
                "usage": {"type": "local_command", "command": ["/usr/bin/curl", "--version"]}
            }
        }))
        .await;
    assert_eq!(bad_cmd["isError"], Value::Bool(true));

    let good_cmd = runner
        .call_tool(&json!({
            "name": "use_password",
            "arguments": {
                "entry": uuid_v4_str(1),
                "usage": {
                    "type": "networked_command",
                    "command": ["C:\\Windows\\System32\\curl.exe", "https://api.example.com/"],
                    "origin": "https://api.example.com/",
                    "prompt_variable": "CURL_ASKPASS"
                },
                "input_base64": B64_STANDARD.encode(b"stdin-secret-arg")
            }
        }))
        .await;
    assert_eq!(good_cmd["isError"], Value::Bool(false));

    // Direct input_path to runner rejected cleanly.
    let direct_path = runner
        .call_tool(&json!({
            "name": "use_password",
            "arguments": {
                "entry": uuid_v4_str(1),
                "input_path": "/tmp/secret.txt"
            }
        }))
        .await;
    assert_eq!(direct_path["isError"], Value::Bool(true));
    assert!(direct_path["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("keeper-connect"));

    // ssh_exec timeout propagates CLIENT_TIMEOUT + timeout.
    let ssh_res = runner
        .call_tool(&json!({
            "name": "ssh_exec",
            "arguments": {
                "vault": uuid_v4_str(1),
                "entry": uuid_v4_str(2),
                "origin": "ssh://bastion.internal",
                "command": "uname -a",
                "sudo": true,
                "sudo_entry": uuid_v4_str(3),
                "timeout": 90
            }
        }))
        .await;
    assert_eq!(ssh_res["isError"], Value::Bool(false));

    // provision_account maps to wire operation "use_password" with "provision".
    let prov_res = runner
        .call_tool(&json!({
            "name": "provision_account",
            "arguments": {
                "vault": uuid_v4_str(1),
                "entry": uuid_v4_str(2),
                "account": uuid_v4_str(3),
                "receipt": uuid_v4_str(4),
                "body_type": "json",
                "fields": {"password": "pw", "username": "user"},
                "workflow": {
                    "type": "https_results",
                    "origin": "https://admin.example.com/",
                    "approve_write_once": true,
                    "request": {
                        "path": "/api/users",
                        "auth": "bearer",
                        "method": "POST",
                        "json": {"role": "viewer"}
                    },
                    "result": {"path": "/user", "columns": ["id"]}
                }
            }
        }))
        .await;
    assert_eq!(prov_res["isError"], Value::Bool(false));

    let calls = broker.calls();
    assert_eq!(
        calls[0].upload.as_deref(),
        Some(b"stdin-secret-arg".as_slice())
    );
    assert_eq!(calls[1].timeout, Duration::from_secs(CLIENT_TIMEOUT + 90));
    assert_eq!(calls[1].payload["origin"], "ssh://bastion.internal:22");
    assert_eq!(calls[2].payload["operation"], "use_password");
    assert_eq!(calls[2].payload["provision"]["entry"], uuid_v4_str(3));
    assert_eq!(calls[2].payload["provision"]["body_type"], "json");

    // Ensure max upload size boundary is checked (UPLOAD_LIMIT == 8 MiB).
    assert_eq!(MAX_INPUT_BYTES, UPLOAD_LIMIT);
}

#[tokio::test]
async fn remaining_tools_dispatch_and_error_formatting_and_proxy_line_limit() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("token"), format!("{}\n", "d".repeat(64))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            dir.path().join("token"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }

    let broker = Arc::new(MockBrokerTransport::with_handler(|payload, _, _| {
        let op = payload["operation"].as_str().unwrap();
        match op {
            "extend_access" => {
                Ok(json!({"status": "active", "expires_at": 1_800_000_000, "expires_in": 86400}))
            }
            "release_entry" => Ok(json!({"status": "released", "cancelled_change": false})),
            "request_edit" | "edit_status" => {
                Ok(json!({"id": uuid_v4_str(10), "status": "pending"}))
            }
            "write_status" => {
                Ok(json!({"id": payload["receipt"], "status": "succeeded", "http_status": 200}))
            }
            "guest_run" => {
                Ok(json!({"id": payload["receipt"], "outcome": "succeeded", "http_status": 202}))
            }
            "guest_status" => Ok(
                json!({"id": payload["receipt"], "outcome": "succeeded", "http_status": 200, "data": [{"state": "ok"}]}),
            ),
            "guest_release" => Ok(json!({"id": payload["receipt"], "outcome": "released"})),
            "console_open" => Ok(json!({"console": uuid_v4_str(20), "expires_in": 900})),
            "console_input" | "console_close" => Ok(json!({"outcome": "succeeded"})),
            "workflow_status" => {
                Ok(json!({"id": payload["workflow"], "expires_in": 1800, "receipts": {}}))
            }
            "workflow_run" => Ok(json!({"outcome": "succeeded", "http_status": 200, "data": []})),
            "list_vaults" => Ok(json!({"vaults": [{"id": uuid_v4_str(1), "name": "Work"}]})),
            "list_entries" => Ok(
                json!({"entries": [{"id": uuid_v4_str(2), "title": "SSH", "group_path": ["Prod"], "username": "ops"}]}),
            ),
            "ssh_download" => Ok(
                json!({"outcome": "succeeded", "remote_path": payload["remote_path"], "encoding": "text", "size": 5, "content": "hello"}),
            ),
            _ => Err(ProtocolError::new(
                ErrorCode::Declined,
                Some("Owner\nrefused\taccess"),
            )),
        }
    }));

    let runner = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    let tool_calls = vec![
        json!({"name": "extend_access", "arguments": {"days": 7, "extension_id": uuid_v4_str(1)}}),
        json!({"name": "release_entry", "arguments": {"vault": uuid_v4_str(1), "entry": uuid_v4_str(2)}}),
        json!({"name": "request_edit", "arguments": {"request": {"id": uuid_v4_str(10), "operation": "create_entry", "vault": uuid_v4_str(1), "parent": uuid_v4_str(3), "fields": {"title": "DB"}, "password_source": "generate"}}}),
        json!({"name": "edit_status", "arguments": {"id": uuid_v4_str(10)}}),
        json!({"name": "write_status", "arguments": {"receipt": uuid_v4_str(11)}}),
        json!({
            "name": "guest_run",
            "arguments": {
                "vault": uuid_v4_str(1),
                "entry": uuid_v4_str(2),
                "receipt": uuid_v4_str(12),
                "guest_command": "uname -r",
                "reuse_minutes": 10,
                "workflow": {
                    "origin": "https://pve.example.com/",
                    "body_type": "json",
                    "command_field": "command",
                    "job_query": "pid",
                    "submit": {"request": {"path": "/exec", "auth": "bearer", "method": "POST"}, "job_path": "/data"},
                    "poll": {"request": {"path": "/status", "auth": "bearer"}, "result": {"path": "/data", "columns": ["state"]}}
                }
            }
        }),
        json!({"name": "guest_status", "arguments": {"receipt": uuid_v4_str(12)}}),
        json!({"name": "guest_release", "arguments": {"receipt": uuid_v4_str(12)}}),
        json!({
            "name": "console_open",
            "arguments": {
                "vault": uuid_v4_str(1),
                "entry": uuid_v4_str(2),
                "reuse_minutes": 15,
                "request": {
                    "origin": "https://pve.example.com/",
                    "login": {
                        "path": "/api2/json/access/ticket",
                        "form": {"username": "{{username}}", "password": "{{password}}"},
                        "capture": {"cookie": "/data/ticket", "csrf": "/data/CSRFPreventionToken"}
                    },
                    "connect": {
                        "method": "POST",
                        "path": "/api2/json/nodes/pve/qemu/103/vncproxy",
                        "auth": "session",
                        "headers": {"Cookie": "PVEAuthCookie={{session.cookie}}", "CSRFPreventionToken": "{{session.csrf}}"},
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
        }),
        json!({"name": "console_input", "arguments": {"console": uuid_v4_str(20), "events": [{"key": "Ctrl+C"}, {"text": "ls"}, {"x": 10, "y": 20}]}}),
        json!({"name": "console_close", "arguments": {"console": uuid_v4_str(20)}}),
        json!({"name": "workflow_status", "arguments": {"workflow": uuid_v4_str(30)}}),
        json!({"name": "workflow_run", "arguments": {"workflow": uuid_v4_str(30), "step": "step_1"}}),
        json!({"name": "list_vaults", "arguments": {}}),
        json!({"name": "list_entries", "arguments": {"vault": uuid_v4_str(1), "fields": ["username", "username"]}}),
        json!({"name": "ssh_download", "arguments": {"vault": uuid_v4_str(1), "entry": uuid_v4_str(2), "origin": "ssh://host.internal", "remote_path": "/etc/hosts", "encoding": "base64", "max_bytes": 1024}}),
    ];

    for call in tool_calls {
        let res = runner.call_tool(&call).await;
        assert_eq!(
            res["isError"],
            Value::Bool(false),
            "failed tool {call:?}: {res:?}"
        );
    }

    // Verify list_entries deduplicated fields.
    let calls = broker.calls();
    let list_call = calls
        .iter()
        .find(|c| c.payload["operation"] == "list_entries")
        .unwrap();
    assert_eq!(list_call.payload["fields"], json!(["username"]));

    // Verify ProtocolError formatting on declined operation.
    let err_broker = Arc::new(MockBrokerTransport::with_handler(|_, _, _| {
        Err(ProtocolError::new(
            ErrorCode::Declined,
            Some("Owner\nrefused\taccess"),
        ))
    }));
    let err_runner = McpRunner::new(
        err_broker,
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();
    let declined = err_runner
        .call_tool(&json!({"name": "list_vaults", "arguments": {}}))
        .await;
    assert_eq!(declined["isError"], Value::Bool(true));
    assert_eq!(
        declined["content"][0]["text"],
        "The owner declined the request. Owner refused access"
    );

    // Verify connect::proxy enforces MAX_LINE_BYTES (16 MiB) and forwards tools/list injection.
    let (client_pipe, server_pipe) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let (r, mut w) = tokio::io::split(server_pipe);
        let mut br = BufReader::new(r);
        let mut line = String::new();
        br.read_line(&mut line).await.unwrap();
        let req: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(req["method"], "tools/list");
        let reply = encode_ndjson_frame(
            &json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "tools": [
                        {"name": "use_password", "inputSchema": {"type": "object", "properties": {"entry": {"type": "string"}}}}
                    ]
                }
            }),
            MAX_LINE_BYTES,
        )
        .unwrap();
        w.write_all(&reply).await.unwrap();
        w.flush().await.unwrap();
        w.shutdown().await.unwrap();
    });

    let mut proxy_in = vec![b'x'; MAX_LINE_BYTES + 8];
    proxy_in.push(b'\n');
    proxy_in.extend_from_slice(br#"{"jsonrpc":"2.0","id":77,"method":"tools/list"}"#);
    proxy_in.push(b'\n');
    let mut proxy_out = Vec::new();
    proxy(proxy_in.as_slice(), &mut proxy_out, client_pipe, None)
        .await
        .unwrap();
    server_task.await.unwrap();

    let out_msgs: Vec<Value> = proxy_out
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect();
    assert_eq!(out_msgs.len(), 2);
    assert_eq!(out_msgs[0]["error"]["code"], -32600);
    assert_eq!(
        out_msgs[1]["result"]["tools"][0]["inputSchema"]["properties"]["input_path"]["type"],
        "string"
    );

    // Unsafe directory permissions (e.g. 0o755) must fail closed on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let unsafe_dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(unsafe_dir.path(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let err = McpRunner::new(
            broker.clone(),
            RunnerMode::FixedProfile {
                profile_dir: unsafe_dir.path().to_path_buf(),
            },
            RunnerAttribution::default(),
        );
        assert!(err.is_err());
    }

    // request_access mode="add" validation and LocalPipeBrokerClient wire error mapping.
    let add_missing_cid = runner
        .call_tool(&json!({
            "name": "request_access",
            "arguments": {
                "request": {
                    "identity": "agent",
                    "project": "proj",
                    "mode": "add",
                    "items": [{"vault": uuid_v4_str(1)}]
                }
            }
        }))
        .await;
    assert_eq!(add_missing_cid["isError"], Value::Bool(true));

    let add_valid = runner
        .call_tool(&json!({
            "name": "request_access",
            "arguments": {
                "request": {
                    "change_id": uuid_v4_str(55),
                    "mode": "add",
                    "items": [{"vault": uuid_v4_str(1)}]
                }
            }
        }))
        .await;
    assert_eq!(add_valid["isError"], Value::Bool(true)); // mock returned Declined

    // Test LocalPipeBrokerClient wire error decoding over MockPipeServer.
    let broker_cfg = PipeServerConfig::new(
        broker_pipe_path(TEST_OWNER_SID).unwrap(),
        build_pipe_sddl(TEST_OWNER_SID, TEST_RUNNER_SID).unwrap(),
        vec![TEST_OWNER_SID.to_owned(), TEST_RUNNER_SID.to_owned()],
    )
    .unwrap();
    let pipe_srv = Arc::new(MockPipeServer::bind(broker_cfg));
    let pipe_cli: Arc<dyn LocalTransportClient> =
        Arc::new(pipe_srv.client_for_peer(1002, TEST_RUNNER_SID));
    let srv_handle = tokio::spawn({
        let pipe_srv = Arc::clone(&pipe_srv);
        async move {
            let conn = pipe_srv.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn);
            let mut br = BufReader::new(r);
            let mut req_line = String::new();
            br.read_line(&mut req_line).await.unwrap();
            let err_frame = encode_ndjson_frame(
                &json!({"error": "write_approval_required", "detail": "Approve\nonce"}),
                1024,
            )
            .unwrap();
            w.write_all(&err_frame).await.unwrap();
            w.flush().await.unwrap();
        }
    });
    let pipe_broker = LocalPipeBrokerClient::new(pipe_srv.endpoint().to_owned(), pipe_cli);
    let broker_err = pipe_broker
        .call(
            json!({"version": 1, "operation": "list_vaults"}),
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    srv_handle.await.unwrap();
    assert_eq!(broker_err.error, ErrorCode::WriteApprovalRequired);
    assert!(broker_err.message().ends_with("Approve once"));
}

#[tokio::test]
async fn connect_proxy_and_runner_exit_cleanly_on_stdin_eof_without_half_close() {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct NoHalfCloseStream<S>(S);

    impl<S: AsyncRead + Unpin> AsyncRead for NoHalfCloseStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for NoHalfCloseStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            // Simulate Win32 Named Pipe where write half-close is a no-op.
            Poll::Ready(Ok(()))
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let profiles_root = temp.path().join("profiles");
    std::fs::create_dir(&profiles_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&profiles_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let broker: Arc<dyn BrokerTransport> = Arc::new(MockBrokerTransport::default());
    let mut runner = McpRunner::new(
        broker,
        RunnerMode::ProjectProfiles {
            profiles_root,
            connection_profiles: true,
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
    let runner_handle = tokio::spawn(async move {
        let (r, w) = tokio::io::split(server_end);
        runner.serve(BufReader::new(r), w).await.unwrap();
    });

    let reqs = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}}),
    ];
    let mut stdin_bytes = Vec::new();
    for req in &reqs {
        stdin_bytes.extend_from_slice(&encode_ndjson_frame(req, MAX_LINE_BYTES).unwrap());
    }

    let mut stdout_bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        proxy(
            stdin_bytes.as_slice(),
            &mut stdout_bytes,
            NoHalfCloseStream(client_end),
            Some("no-half-close"),
        ),
    )
    .await
    .expect("proxy must terminate cleanly on stdin EOF even without TCP/Unix half-close")
    .unwrap();

    tokio::time::timeout(Duration::from_secs(5), runner_handle)
        .await
        .expect("runner must exit promptly on keeper/eof")
        .unwrap();

    let lines: Vec<Value> = stdout_bytes
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[1]["id"], 2);
}
