use std::sync::Arc;

use serde_json::{json, Value};

use keeper_core::protocol::MAX_LINE_BYTES;
use keeper_core::usage::{EditRequest, UsageDescriptor, WorkflowManifest};
use keeper_core::{
    validate_console_inputs, ConsoleInputEvent, ConsoleOpenDescriptor, GuestWorkflowDescriptor,
    ProvisionAccountPayload,
};
use keeper_mcp::broker::MockBrokerTransport;
use keeper_mcp::connect::process_incoming_line;
use keeper_mcp::runner::{
    McpRunner, RunnerAttribution, RunnerMode, SKILL_MD_CONTENT, SKILL_MD_NAME, SKILL_MD_URI,
};
use keeper_mcp::schemas::{all_tools, tool_definition, SERVER_INSTRUCTIONS};

fn uuid_v4(n: u8) -> String {
    format!("11111111-1111-4111-8111-1111111111{n:02x}")
}

fn private_tempdir_with_token() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let token_path = dir.path().join("token");
    std::fs::write(&token_path, format!("{}\n", "e".repeat(64))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    dir
}

/// Extracts every fenced ```json ... ``` code block from `markdown` along with its 1-based start line.
fn extract_json_code_blocks(markdown: &str) -> Vec<(usize, String)> {
    let mut blocks = Vec::new();
    let mut in_json = false;
    let mut start_line = 0usize;
    let mut current = String::new();

    for (idx, line) in markdown.lines().enumerate() {
        let trimmed = line.trim();
        if !in_json {
            if trimmed == "```json" {
                in_json = true;
                start_line = idx + 1;
                current.clear();
            }
        } else if trimmed == "```" {
            blocks.push((start_line, current.clone()));
            in_json = false;
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }
    assert!(!in_json, "unterminated ```json fence in SKILL.md");
    blocks
}

#[tokio::test]
async fn mcp_resources_list_and_read_serve_embedded_skill_md() {
    let dir = private_tempdir_with_token();
    let broker = Arc::new(MockBrokerTransport::new());
    let mut runner = McpRunner::new(
        broker,
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // initialize advertises resources capability and SERVER_INSTRUCTIONS points to keeper://skill/SKILL.md
    let init = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"}
        }))
        .await
        .unwrap();
    assert_eq!(
        init["result"]["capabilities"],
        json!({"tools": {}, "resources": {}})
    );
    let instructions = init["result"]["instructions"].as_str().unwrap();
    assert!(instructions.contains(SKILL_MD_URI));
    assert_eq!(instructions, SERVER_INSTRUCTIONS);

    // resources/list exposes keeper://skill/SKILL.md
    let list = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/list"
        }))
        .await
        .unwrap();
    let resources = list["result"]["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0]["uri"], SKILL_MD_URI);
    assert_eq!(resources[0]["name"], SKILL_MD_NAME);
    assert_eq!(resources[0]["mimeType"], "text/markdown");

    // resources/read returns exact SKILL.md contents
    let read = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": {"uri": SKILL_MD_URI}
        }))
        .await
        .unwrap();
    let contents = read["result"]["contents"].as_array().unwrap();
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["uri"], SKILL_MD_URI);
    assert_eq!(contents[0]["mimeType"], "text/markdown");
    assert_eq!(contents[0]["text"], SKILL_MD_CONTENT);
    assert!(contents[0]["text"]
        .as_str()
        .unwrap()
        .contains("MCP-first workflow"));

    // Unknown URI returns JSON-RPC -32002 Resource not found
    let missing = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": {"uri": "keeper://skill/DOES_NOT_EXIST.md"}
        }))
        .await
        .unwrap();
    assert_eq!(missing["error"]["code"], -32002);

    // Missing uri param returns -32602 Invalid params
    let bad_params = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": {}
        }))
        .await
        .unwrap();
    assert_eq!(bad_params["error"]["code"], -32602);
}

#[test]
fn schemas_are_pure_ascii_and_ergonomic_and_omit_direct_input_path() {
    assert!(
        SERVER_INSTRUCTIONS.is_ascii(),
        "SERVER_INSTRUCTIONS must be pure ASCII"
    );

    let tools = all_tools();
    let serialized = serde_json::to_string(&tools).unwrap();
    assert!(
        serialized.is_ascii(),
        "all_tools() JSON must not contain non-ASCII curly quotes or apostrophes"
    );

    // request_access clarifies entry/label/group mutual exclusion & origin trailing-slash normalization
    let req_access = tool_definition("request_access").unwrap();
    let item_schema =
        &req_access["inputSchema"]["properties"]["request"]["properties"]["items"]["items"];
    let item_desc = item_schema["description"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();
    assert!(item_desc.contains("mutually exclusive"));
    assert!(item_desc.contains("entry"));
    assert!(item_desc.contains("label"));
    assert!(item_desc.contains("group"));
    let origins_desc = item_schema["properties"]["origins"]["description"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();
    assert!(origins_desc.contains("trailing slash"));

    // use_password clarifies case-insensitive prompt_contains and omits input_path in direct runner schemas
    let use_pw = tool_definition("use_password").unwrap();
    let use_props = use_pw["inputSchema"]["properties"].as_object().unwrap();
    assert!(
        !use_props.contains_key("input_path"),
        "direct keeper-runner use_password schema must omit input_path"
    );
    let one_of = use_props["usage"]["oneOf"].as_array().unwrap();
    let net_cmd = one_of
        .iter()
        .find(|v| v["properties"]["type"]["enum"][0] == "networked_command")
        .unwrap();
    let pc_desc = net_cmd["properties"]["prompt_contains"]["description"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();
    assert!(pc_desc.contains("case-insensitive"));

    // ssh_upload also omits input_path in direct runner schemas
    let ssh_up = tool_definition("ssh_upload").unwrap();
    let ssh_up_props = ssh_up["inputSchema"]["properties"].as_object().unwrap();
    assert!(
        !ssh_up_props.contains_key("input_path"),
        "direct keeper-runner ssh_upload schema must omit input_path"
    );

    // keeper-connect injects input_path onto BOTH use_password and ssh_upload on tools/list
    let tools_list_frame = keeper_core::protocol::encode_ndjson_frame(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"tools": tools}
        }),
        MAX_LINE_BYTES,
    )
    .unwrap();
    let rewritten = process_incoming_line(&tools_list_frame);
    let parsed: Value = serde_json::from_slice(&rewritten).unwrap();
    let rewritten_tools = parsed["result"]["tools"].as_array().unwrap();
    for name in ["use_password", "ssh_upload"] {
        let t = rewritten_tools.iter().find(|t| t["name"] == name).unwrap();
        assert!(
            t["inputSchema"]["properties"].get("input_path").is_some(),
            "keeper-connect must inject input_path into {name}"
        );
    }
}

#[tokio::test]
async fn validation_diagnostics_preserve_specific_fields_and_multiline_guest_commands() {
    let dir = private_tempdir_with_token();
    let broker = Arc::new(MockBrokerTransport::with_handler(
        |payload, _, _| match payload["operation"].as_str().unwrap() {
            "guest_run" => Ok(json!({
                "id": payload["receipt"],
                "outcome": "succeeded",
                "http_status": 200
            })),
            _ => Ok(json!({"outcome": "succeeded"})),
        },
    ));
    let runner = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // 1. Unexpected top-level tool arguments name the exact keys (even >240 chars or non-ASCII).
    let long_key = format!("unexpected_café_{}", "x".repeat(260));
    let bad_args = runner
        .call_tool(&json!({
            "name": "list_vaults",
            "arguments": { long_key: true }
        }))
        .await;
    assert_eq!(bad_args["isError"], Value::Bool(true));
    let msg = bad_args["content"][0]["text"].as_str().unwrap();
    assert!(
        msg.contains("unexpected_café_") && msg.chars().count() > 260,
        "expected >240-char non-ASCII diagnostic to be preserved, not dropped: {msg}"
    );

    // Extremely long (>400 chars) diagnostic is cleanly truncated with "..." while preserving field name.
    let huge_key = format!("huge_field_{}", "y".repeat(450));
    let huge_bad_args = runner
        .call_tool(&json!({
            "name": "list_vaults",
            "arguments": { huge_key: true }
        }))
        .await;
    assert_eq!(huge_bad_args["isError"], Value::Bool(true));
    let huge_msg = huge_bad_args["content"][0]["text"].as_str().unwrap();
    assert!(huge_msg.contains("huge_field_"), "got: {huge_msg}");
    assert!(huge_msg.ends_with("..."), "got: {huge_msg}");

    // 2. request_access with both entry and label explains mutual exclusion explicitly.
    let both_selectors = runner
        .call_tool(&json!({
            "name": "request_access",
            "arguments": {
                "request": {
                    "identity": "Bot",
                    "project": "Proj",
                    "items": [{
                        "vault": uuid_v4(1),
                        "entry": uuid_v4(2),
                        "label": "Admin",
                        "metadata": true
                    }]
                }
            }
        }))
        .await;
    assert_eq!(both_selectors["isError"], Value::Bool(true));
    let sel_msg = both_selectors["content"][0]["text"].as_str().unwrap();
    assert!(sel_msg.contains("mutually exclusive"));
    assert!(sel_msg.contains("entry, label"));

    // 3. Unexpected field inside usage descriptor names the exact key.
    let bad_usage = runner
        .call_tool(&json!({
            "name": "use_password",
            "arguments": {
                "entry": uuid_v4(2),
                "usage": {
                    "type": "https",
                    "url": "https://api.example.invalid/ping",
                    "auth": "bearer",
                    "bogus_param": 123
                }
            }
        }))
        .await;
    assert_eq!(bad_usage["isError"], Value::Bool(true));
    let usage_msg = bad_usage["content"][0]["text"].as_str().unwrap();
    assert!(usage_msg.contains("bogus_param"), "got: {usage_msg}");

    // 4. Unexpected field inside request_edit.fields names the exact key.
    let bad_edit = runner
        .call_tool(&json!({
            "name": "request_edit",
            "arguments": {
                "request": {
                    "id": uuid_v4(3),
                    "operation": "update_entry",
                    "vault": uuid_v4(1),
                    "entry": uuid_v4(2),
                    "fields": {"title": "OK", "secret_password": "nope"}
                }
            }
        }))
        .await;
    assert_eq!(bad_edit["isError"], Value::Bool(true));
    let edit_msg = bad_edit["content"][0]["text"].as_str().unwrap();
    assert!(edit_msg.contains("secret_password"), "got: {edit_msg}");
    assert!(!edit_msg.contains("nope"));

    // 5. guest_run allows multiline/tab/CRLF in JSON body_type, rejects NUL/BEL, and rejects multiline in form.
    let json_wf = json!({
        "origin": "https://guest.example.invalid/",
        "body_type": "json",
        "command_field": "command",
        "job_query": "job",
        "submit": {
            "request": {"method": "POST", "path": "/exec", "auth": "bearer"},
            "job_path": "/data/id"
        },
        "poll": {
            "request": {"method": "GET", "path": "/status", "auth": "bearer"},
            "result": {"path": "/data", "columns": ["done"]}
        }
    });
    let multiline_ok = runner
        .call_tool(&json!({
            "name": "guest_run",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "receipt": uuid_v4(4),
                "workflow": json_wf,
                "guest_command": "echo line1\r\necho\tline2\n"
            }
        }))
        .await;
    assert_eq!(
        multiline_ok["isError"],
        Value::Bool(false),
        "got: {multiline_ok:?}"
    );

    let nul_bad = runner
        .call_tool(&json!({
            "name": "guest_run",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "receipt": uuid_v4(5),
                "workflow": json_wf,
                "guest_command": "echo bad\u{0000}nul"
            }
        }))
        .await;
    assert_eq!(nul_bad["isError"], Value::Bool(true));
    assert!(nul_bad["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("control characters"));

    let mut form_wf = json_wf.clone();
    form_wf["body_type"] = json!("form");
    let form_multiline_bad = runner
        .call_tool(&json!({
            "name": "guest_run",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "receipt": uuid_v4(6),
                "workflow": form_wf,
                "guest_command": "echo a\necho b"
            }
        }))
        .await;
    assert_eq!(form_multiline_bad["isError"], Value::Bool(true));
    assert!(form_multiline_bad["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("body_type 'form'"));
}

#[tokio::test]
async fn every_json_block_in_skill_md_validates_against_mcp_and_core_contracts() {
    let blocks = extract_json_code_blocks(SKILL_MD_CONTENT);
    assert_eq!(
        blocks.len(),
        23,
        "expected 23 JSON code blocks in skills/keeper/SKILL.md; update this test if SKILL.md changed"
    );

    let dir = private_tempdir_with_token();
    let broker = Arc::new(MockBrokerTransport::with_handler(|payload, _, _| {
        let op = payload["operation"].as_str().unwrap();
        match op {
            "request_access" => Ok(json!({"status": "pending"})),
            "use_password" => Ok(json!({"outcome": "dispatched"})),
            "ssh_exec" => {
                Ok(json!({"outcome": "succeeded", "exit_code": 0, "stdout": "", "stderr": ""}))
            }
            "ssh_upload" => Ok(
                json!({"outcome": "succeeded", "remote_path": payload["remote_path"], "bytes_written": 12}),
            ),
            "ssh_download" => Ok(
                json!({"outcome": "succeeded", "remote_path": payload["remote_path"], "encoding": "text", "size": 2, "content": "ok"}),
            ),
            "console_open" => Ok(json!({"console": uuid_v4(90), "expires_in": 900})),
            "console_view" => {
                let png = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake",
                );
                Ok(json!({"width": 800, "height": 600, "scale": 1, "png_base64": png}))
            }
            "console_input" => Ok(json!({"outcome": "succeeded"})),
            "guest_run" => {
                Ok(json!({"id": payload["receipt"], "outcome": "succeeded", "http_status": 200}))
            }
            "guest_status" => Ok(
                json!({"id": payload["receipt"], "outcome": "succeeded", "http_status": 200, "data": [{"done": true}]}),
            ),
            "workflow_request" => {
                Ok(json!({"id": payload["request"]["id"], "expires_in": 1800, "receipts": {}}))
            }
            "workflow_run" => Ok(json!({"outcome": "succeeded", "http_status": 200, "data": []})),
            "request_edit" => Ok(json!({"id": payload["request"]["id"], "status": "pending"})),
            other => panic!("unexpected broker operation in SKILL.md validation test: {other}"),
        }
    }));

    let runner = McpRunner::new(
        broker,
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    for (index, (line, raw)) in blocks.iter().enumerate() {
        let block_num = index + 1;
        let val: Value = serde_json::from_str(raw).unwrap_or_else(|e| {
            panic!("SKILL.md block #{block_num} (line {line}) invalid JSON: {e}")
        });

        let tool_call = match block_num {
            // 1. Initial request_access payload, 2. Incremental mode:"add" request_access payload
            1 | 2 => json!({
                "name": "request_access",
                "arguments": { "request": val }
            }),
            // 3-9. UsageDescriptor variants (https bearer, https template totp/attr, https_results multipart upload, https_results session, local_command, networked_command, browser)
            3..=9 => {
                let desc: UsageDescriptor = serde_json::from_value(val.clone()).unwrap_or_else(|e| {
                    panic!("SKILL.md block #{block_num} (line {line}) failed UsageDescriptor parse: {e}")
                });
                desc.validate().unwrap_or_else(|e| {
                    panic!("SKILL.md block #{block_num} (line {line}) failed UsageDescriptor::validate: {e}")
                });
                let mut args = json!({
                    "vault": uuid_v4(1),
                    "entry": uuid_v4(2),
                    "usage": val
                });
                if desc.requires_upload_payload() {
                    args.as_object_mut().unwrap().insert(
                        "input_base64".to_owned(),
                        Value::String("T2dnUw==".to_owned()),
                    );
                }
                json!({
                    "name": "use_password",
                    "arguments": args
                })
            }
            // 10. ssh_exec
            10 => json!({ "name": "ssh_exec", "arguments": val }),
            // 11. ssh_upload
            11 => json!({ "name": "ssh_upload", "arguments": val }),
            // 12. ssh_download
            12 => json!({ "name": "ssh_download", "arguments": val }),
            // 13. console_open request descriptor
            13 => {
                let desc: ConsoleOpenDescriptor =
                    serde_json::from_value(val.clone()).unwrap_or_else(|e| {
                        panic!("SKILL.md block #{block_num} (line {line}) failed ConsoleOpenDescriptor parse: {e}")
                    });
                desc.validate().unwrap_or_else(|e| {
                    panic!("SKILL.md block #{block_num} (line {line}) failed ConsoleOpenDescriptor::validate: {e}")
                });
                json!({
                    "name": "console_open",
                    "arguments": {
                        "vault": uuid_v4(1),
                        "entry": uuid_v4(2),
                        "request": val
                    }
                })
            }
            // 14. console_view MCP arguments
            14 => json!({ "name": "console_view", "arguments": val }),
            // 15. console_input events array
            15 => {
                let events: Vec<ConsoleInputEvent> =
                    serde_json::from_value(val.clone()).unwrap_or_else(|e| {
                        panic!("SKILL.md block #{block_num} (line {line}) failed ConsoleInputEvent parse: {e}")
                    });
                validate_console_inputs(&events).unwrap_or_else(|e| {
                    panic!("SKILL.md block #{block_num} (line {line}) failed validate_console_inputs: {e}")
                });
                json!({
                    "name": "console_input",
                    "arguments": {
                        "console": uuid_v4(60),
                        "events": val
                    }
                })
            }
            // 16. guest_run MCP arguments (vault + entry + receipt + guest_command + workflow)
            16 => {
                assert!(
                    val.get("guest_command").and_then(Value::as_str).is_some(),
                    "SKILL.md block #{block_num} (line {line}) must use MCP argument 'guest_command'"
                );
                assert!(
                    val.get("command").is_none(),
                    "SKILL.md block #{block_num} (line {line}) must not use legacy CLI key 'command'"
                );
                let wf: GuestWorkflowDescriptor =
                    serde_json::from_value(val["workflow"].clone()).unwrap_or_else(|e| {
                        panic!("SKILL.md block #{block_num} (line {line}) failed GuestWorkflowDescriptor parse: {e}")
                    });
                let norm = wf.validate().unwrap_or_else(|e| {
                    panic!("SKILL.md block #{block_num} (line {line}) failed GuestWorkflowDescriptor::validate: {e}")
                });
                let cmd = val["guest_command"].as_str().unwrap();
                norm.validate_command(cmd).unwrap_or_else(|e| {
                    panic!("SKILL.md block #{block_num} (line {line}) failed GuestWorkflowDescriptor::validate_command: {e}")
                });
                json!({
                    "name": "guest_run",
                    "arguments": val
                })
            }
            // 17. guest_status MCP arguments
            17 => json!({ "name": "guest_status", "arguments": val }),
            // 18. guest_wait MCP arguments
            18 => json!({ "name": "guest_wait", "arguments": val }),
            // 19. workflow_request manifest
            19 => {
                let manifest: WorkflowManifest =
                    serde_json::from_value(val.clone()).unwrap_or_else(|e| {
                        panic!("SKILL.md block #{block_num} (line {line}) failed WorkflowManifest parse: {e}")
                    });
                manifest.validate().unwrap_or_else(|e| {
                    panic!("SKILL.md block #{block_num} (line {line}) failed WorkflowManifest::validate: {e}")
                });
                json!({
                    "name": "workflow_request",
                    "arguments": { "request": val }
                })
            }
            // 20. workflow_run MCP arguments
            20 => json!({ "name": "workflow_run", "arguments": val }),
            // 21. provision_account
            21 => {
                let prov: ProvisionAccountPayload =
                    serde_json::from_value(val.clone()).unwrap_or_else(|e| {
                        panic!("SKILL.md block #{block_num} (line {line}) failed ProvisionAccountPayload parse: {e}")
                    });
                prov.validate().unwrap_or_else(|e| {
                    panic!("SKILL.md block #{block_num} (line {line}) failed ProvisionAccountPayload::validate: {e}")
                });
                json!({ "name": "provision_account", "arguments": val })
            }
            // 22-23. request_edit payloads (update_entry, create_entry)
            22 | 23 => {
                let edit: EditRequest = serde_json::from_value(val.clone()).unwrap_or_else(|e| {
                    panic!(
                        "SKILL.md block #{block_num} (line {line}) failed EditRequest parse: {e}"
                    )
                });
                edit.validate().unwrap_or_else(|e| {
                    panic!("SKILL.md block #{block_num} (line {line}) failed EditRequest::validate: {e}")
                });
                json!({
                    "name": "request_edit",
                    "arguments": { "request": val }
                })
            }
            _ => unreachable!("unexpected block #{block_num}"),
        };

        let result = runner.call_tool(&tool_call).await;
        assert_eq!(
            result["isError"],
            Value::Bool(false),
            "SKILL.md block #{block_num} (line {line}) failed MCP validation: {result:?}"
        );
    }
}

#[tokio::test]
async fn use_password_rejects_input_base64_unless_networked_command() {
    let dir = private_tempdir_with_token();
    let broker = Arc::new(MockBrokerTransport::with_handler(
        |payload, upload, _timeout| {
            assert_eq!(payload["operation"], "use_password");
            assert!(upload.is_some_and(|b| !b.is_empty()));
            Ok(json!({"outcome": "succeeded", "exit_code": 0}))
        },
    ));
    let runner = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    let b64 = "aGVsbG8="; // "hello"
    let rejected_cases = [
        (
            "local_command",
            json!({
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "usage": {
                    "type": "local_command",
                    "command": ["C:\\Windows\\System32\\whoami.exe"]
                },
                "input_base64": b64
            }),
        ),
        (
            "https",
            json!({
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "usage": {
                    "type": "https",
                    "url": "https://api.example.com/v1/me",
                    "auth": "bearer",
                    "method": "GET"
                },
                "input_base64": b64
            }),
        ),
        (
            "https_results",
            json!({
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "usage": {
                    "type": "https_results",
                    "origin": "https://api.example.com/",
                    "request": {"method": "GET", "path": "/v1/me", "auth": "bearer"},
                    "result": {"path": "/data", "columns": ["id"]}
                },
                "input_base64": b64
            }),
        ),
        (
            "browser",
            json!({
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "usage": {
                    "type": "browser",
                    "url": "https://portal.example.com/login",
                    "submit_url": "https://portal.example.com/session",
                    "form_id": "login",
                    "username_field": "username",
                    "password_field": "password",
                    "success_id": "signed-in"
                },
                "input_base64": b64
            }),
        ),
        (
            "legacy_action_only",
            json!({
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "action": "Run legacy command",
                "input_base64": b64
            }),
        ),
        (
            "legacy_action_with_command",
            json!({
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "action": "Run legacy command",
                "command": ["C:\\Windows\\System32\\curl.exe", "https://api.example.com"],
                "input_base64": b64
            }),
        ),
    ];

    for (label, arguments) in rejected_cases {
        let res = runner
            .call_tool(&json!({
                "name": "use_password",
                "arguments": arguments
            }))
            .await;
        assert_eq!(
            res["isError"],
            Value::Bool(true),
            "case {label} should have been rejected: {res:?}"
        );
        assert_eq!(
            res["content"][0]["text"].as_str(),
            Some("Invalid Keeper tool or arguments. input_base64 / input_path is only valid with networked_command or a write https / https_results usage (without json or form)."),
            "unexpected error for case {label}"
        );
    }
    assert!(
        broker.calls().is_empty(),
        "rejected input_base64 calls must not reach the broker"
    );

    // raw_body / multipart without an upload payload MUST be rejected cleanly.
    let missing_upload = runner
        .call_tool(&json!({
            "name": "use_password",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "usage": {
                    "type": "https_results",
                    "origin": "https://apis.roblox.com/",
                    "request": {
                        "path": "/assets/v1/assets",
                        "auth": "template",
                        "method": "POST",
                        "headers": { "X-API-Key": "{{password}}" },
                        "multipart": { "file_field": "fileContent" }
                    },
                    "result": { "path": "", "columns": ["operationId"] }
                }
            }
        }))
        .await;
    assert_eq!(missing_upload["isError"], Value::Bool(true));
    assert!(missing_upload["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("require input_path"));

    // networked_command, POST https (raw_body), and POST https_results (multipart) with input_base64 succeed.
    let ok = runner
        .call_tool(&json!({
            "name": "use_password",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "usage": {
                    "type": "networked_command",
                    "command": ["C:\\Windows\\System32\\curl.exe", "https://api.example.com"],
                    "origin": "https://api.example.com/",
                    "prompt_variable": "GIT_ASKPASS"
                },
                "input_base64": b64
            }
        }))
        .await;
    assert_eq!(ok["isError"], Value::Bool(false), "got: {ok:?}");

    let ok_https_mp = runner
        .call_tool(&json!({
            "name": "use_password",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "usage": {
                    "type": "https_results",
                    "origin": "https://apis.roblox.com/",
                    "request": {
                        "path": "/assets/v1/assets",
                        "auth": "template",
                        "method": "POST",
                        "headers": { "X-API-Key": "{{password}}" },
                        "multipart": {
                            "file_field": "fileContent",
                            "filename": "dojo_hub_theme.ogg",
                            "content_type": "audio/ogg",
                            "json_fields": {
                                "request": { "assetType": "Audio", "displayName": "Dojo Hub Theme" }
                            }
                        }
                    },
                    "result": { "path": "", "columns": ["operationId"] }
                },
                "input_base64": b64
            }
        }))
        .await;
    assert_eq!(
        ok_https_mp["isError"],
        Value::Bool(false),
        "got: {ok_https_mp:?}"
    );

    // Large file (> 8 MiB, <= 100 MiB) flows through keeper-connect as an inline binary
    // sideband stream (_connect_upload + raw bytes) with zero base64 inflation and zero
    // filesystem access from keeper-runner (so NT SERVICE\KeeperRunner never needs ACLs on
    // user-private directories).
    let large_len = keeper_core::protocol::UPLOAD_LIMIT + 64;
    let large_file = dir.path().join("dojo_place.rbxlx");
    let large_payload = vec![b'X'; large_len];
    std::fs::write(&large_file, &large_payload).unwrap();
    let rpc_line = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "use_password",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "input_path": large_file.to_string_lossy(),
                "usage": {
                    "type": "https",
                    "url": "https://apis.roblox.com/universes/v1/1/places/2/versions",
                    "auth": "template",
                    "method": "POST",
                    "headers": { "X-API-Key": "{{password}}" },
                    "raw_body": { "content_type": "application/xml" }
                }
            }
        }
    }))
    .unwrap();
    let (outgoing, local_err) = keeper_mcp::connect::process_outgoing_frame(&rpc_line);
    assert!(local_err.is_none(), "expected no connect error");
    let frame = outgoing.expect("expected forwarded frame");
    assert!(
        frame.json_line.len() < 4096,
        "large HTTPS input_path must NOT be base64-inflated in JSON-RPC (got {} bytes)",
        frame.json_line.len()
    );
    let forwarded: Value = serde_json::from_slice(&frame.json_line).unwrap();
    assert_eq!(
        forwarded["params"]["arguments"]["_connect_upload"]["size"].as_u64(),
        Some(large_len as u64)
    );
    assert!(forwarded["params"]["arguments"]["_connect_upload"]["sha256"].is_string());
    assert!(forwarded["params"]["arguments"]
        .get("input_base64")
        .is_none());
    assert!(forwarded["params"]["arguments"]
        .get("_connect_input_path")
        .is_none());
    let streamed_bytes = frame
        .binary_upload
        .expect("expected raw sideband binary upload");
    assert_eq!(streamed_bytes.len(), large_len);

    // Delete the source file BEFORE feeding the streamed bytes into McpRunner::serve to prove
    // keeper-runner never touches the user's filesystem (NT SERVICE\KeeperRunner isolation)!
    std::fs::remove_file(&large_file).unwrap();

    let (client_pipe, server_pipe) = tokio::io::duplex(256 * 1024);
    let mut runner_for_stream = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();
    let serve_task = tokio::spawn(async move {
        let (srv_read, srv_write) = tokio::io::split(server_pipe);
        runner_for_stream
            .serve(tokio::io::BufReader::new(srv_read), srv_write)
            .await
    });

    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let (cli_read, mut cli_write) = tokio::io::split(client_pipe);
        let mut cli_lines = tokio::io::BufReader::new(cli_read);

        // 1. Stream valid > 8 MiB sideband upload + follow-up ping on the same connection.
        cli_write.write_all(&frame.json_line).await.unwrap();
        cli_write.write_all(&streamed_bytes).await.unwrap();
        cli_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":100,\"method\":\"ping\"}\n")
            .await
            .unwrap();
        cli_write.flush().await.unwrap();

        let mut line1 = String::new();
        cli_lines.read_line(&mut line1).await.unwrap();
        let resp1: Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(resp1["id"], 99);
        assert_eq!(
            resp1["result"]["isError"],
            Value::Bool(false),
            "got: {resp1:?}"
        );

        let mut line2 = String::new();
        cli_lines.read_line(&mut line2).await.unwrap();
        let resp2: Value = serde_json::from_str(&line2).unwrap();
        assert_eq!(resp2["id"], 100);
        assert!(
            resp2.get("result").is_some(),
            "ping after binary upload failed: {resp2:?}"
        );

        // 2. Corrupted sideband checksum returns a clean tool error AND preserves NDJSON framing.
        let mut bad_bytes = streamed_bytes.clone();
        bad_bytes[0] ^= 0xFF;
        cli_write.write_all(&frame.json_line).await.unwrap();
        cli_write.write_all(&bad_bytes).await.unwrap();
        cli_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":101,\"method\":\"ping\"}\n")
            .await
            .unwrap();
        cli_write.flush().await.unwrap();

        let mut line3 = String::new();
        cli_lines.read_line(&mut line3).await.unwrap();
        let resp3: Value = serde_json::from_str(&line3).unwrap();
        assert_eq!(resp3["id"], 99);
        assert_eq!(
            resp3["result"]["isError"],
            Value::Bool(true),
            "got: {resp3:?}"
        );
        assert!(resp3["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("checksum"));

        let mut line4 = String::new();
        cli_lines.read_line(&mut line4).await.unwrap();
        let resp4: Value = serde_json::from_str(&line4).unwrap();
        assert_eq!(resp4["id"], 101);
        assert!(
            resp4.get("result").is_some(),
            "ping after bad checksum failed: {resp4:?}"
        );

        cli_write
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"keeper/eof\"}\n")
            .await
            .unwrap();
        cli_write.flush().await.unwrap();
    }
    serve_task.await.unwrap().unwrap();

    // 3. Full end-to-end keeper_mcp::connect::proxy -> McpRunner::serve with a 14 MiB file!
    let msi_like_len = 14 * 1024 * 1024;
    let msi_like_file = dir.path().join("KeeperWindows-0.2.2-x64.msi");
    std::fs::write(&msi_like_file, vec![0x5Au8; msi_like_len]).unwrap();
    let proxy_req = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 102,
        "method": "tools/call",
        "params": {
            "name": "use_password",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "input_path": msi_like_file.to_string_lossy(),
                "usage": {
                    "type": "https_results",
                    "origin": "https://uploads.github.com/",
                    "request": {
                        "path": "/repos/NathanJMF/KeeperWindows/releases/1/assets",
                        "method": "POST",
                        "auth": "bearer",
                        "query": { "name": "KeeperWindows-0.2.2-x64.msi" },
                        "raw_body": { "content_type": "application/octet-stream" }
                    },
                    "result": { "path": "", "columns": ["id", "state"] }
                }
            }
        }
    }))
    .unwrap()
        + "\n";

    let (proxy_pipe, runner_pipe) = tokio::io::duplex(256 * 1024);
    let mut runner_e2e = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();
    let runner_e2e_task = tokio::spawn(async move {
        let (srv_read, srv_write) = tokio::io::split(runner_pipe);
        runner_e2e
            .serve(tokio::io::BufReader::new(srv_read), srv_write)
            .await
    });
    let mut stdout_buf = Vec::new();
    keeper_mcp::connect::proxy(
        std::io::Cursor::new(proxy_req.into_bytes()),
        &mut stdout_buf,
        proxy_pipe,
        None,
    )
    .await
    .unwrap();
    runner_e2e_task.await.unwrap().unwrap();
    let e2e_reply: Value = serde_json::from_slice(&stdout_buf).unwrap();
    assert_eq!(e2e_reply["id"], 102);
    assert_eq!(
        e2e_reply["result"]["isError"],
        Value::Bool(false),
        "14 MiB proxy->runner upload failed: {e2e_reply:?}"
    );

    let calls = broker.calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].upload.as_deref(), Some(b"hello".as_slice()));
    assert_eq!(calls[1].upload.as_deref(), Some(b"hello".as_slice()));
    assert_eq!(calls[2].upload.as_ref().unwrap().len(), large_len);
    assert_eq!(calls[3].upload.as_ref().unwrap().len(), msi_like_len);
}

#[tokio::test]
async fn ssh_download_clamps_omitted_max_bytes_below_response_limit() {
    let dir = private_tempdir_with_token();
    let broker = Arc::new(MockBrokerTransport::with_handler(
        |payload, _upload, _timeout| {
            Ok(json!({
                "outcome": "succeeded",
                "remote_path": payload["remote_path"],
                "encoding": payload.get("encoding").and_then(Value::as_str).unwrap_or("text"),
                "size": 2,
                "content": "ok"
            }))
        },
    ));
    let runner = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // 1. Omitted encoding & omitted max_bytes -> defaults to text (262_144)
    let r1 = runner
        .call_tool(&json!({
            "name": "ssh_download",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "origin": "ssh://host.internal:22",
                "remote_path": "/etc/hosts"
            }
        }))
        .await;
    assert_eq!(r1["isError"], Value::Bool(false), "got: {r1:?}");

    // 2. Explicit encoding="text" & omitted max_bytes -> 262_144
    let r2 = runner
        .call_tool(&json!({
            "name": "ssh_download",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "origin": "ssh://host.internal:22",
                "remote_path": "/etc/hosts",
                "encoding": "text"
            }
        }))
        .await;
    assert_eq!(r2["isError"], Value::Bool(false), "got: {r2:?}");

    // 3. Explicit encoding="base64" & omitted max_bytes -> 524_288
    let r3 = runner
        .call_tool(&json!({
            "name": "ssh_download",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "origin": "ssh://host.internal:22",
                "remote_path": "/var/data.bin",
                "encoding": "base64"
            }
        }))
        .await;
    assert_eq!(r3["isError"], Value::Bool(false), "got: {r3:?}");

    // 4. Explicit max_bytes is preserved verbatim
    let r4 = runner
        .call_tool(&json!({
            "name": "ssh_download",
            "arguments": {
                "vault": uuid_v4(1),
                "entry": uuid_v4(2),
                "origin": "ssh://host.internal:22",
                "remote_path": "/var/data.bin",
                "encoding": "base64",
                "max_bytes": 4096
            }
        }))
        .await;
    assert_eq!(r4["isError"], Value::Bool(false), "got: {r4:?}");

    let calls = broker.calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].payload["max_bytes"], json!(262_144));
    assert_eq!(calls[1].payload["max_bytes"], json!(262_144));
    assert_eq!(calls[2].payload["max_bytes"], json!(524_288));
    assert_eq!(calls[3].payload["max_bytes"], json!(4096));
}
