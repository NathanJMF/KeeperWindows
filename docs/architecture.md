# KeeperWindows — Rust Architecture & Linux-Parity Blueprint

**Status:** Approved Stack Blueprint (Pure Rust + Tauri v2 Default Windows UI)  
**Source of Truth:** Linux `Keeper` (~23.7k LOC across 60 Python modules, `keeper-connect`, `SKILL.md`, `docs/guide.md`)  
**Target Repository:** [`NathanJMF/KeeperWindows`](https://github.com/NathanJMF/KeeperWindows) (Rust Cargo workspace targeting native Windows 10/11 `x86_64-pc-windows-msvc`)

> [!IMPORTANT]
> Existing `SKILL.md` agent instructions and MCP clients (`Antigravity`, `Codex`, `Claude Code`) work **without protocol divergence**: `keeper-connect.exe`, `keeper-runner.exe`, and `keeper-agent.exe` preserve all 27 MCP tools, 32 wire error codes, JSON-RPC framing, `input_path` 8 MiB rewrites, policy invariants, and SQLite schemas.

---

## Visual Overview — Workspace & Windows Security Boundaries

```mermaid
flowchart TD
    Agent["Agent Client (Antigravity / Codex / Claude)"] -->|stdio JSON-RPC + input_path| KC["keeper-connect.exe (keeper-mcp)"]
    CLI["keeper-agent.exe / keepassxc-agent.exe (keeper-cli)"] --> PipeConnect
    KC -->|"Named Pipe: keeper-connect-SID (SDDL + ClientPID SID)"| KR["keeper-runner.exe / KeeperConnectService"]
    KR -->|"Named Pipe: keeper-broker-SID"| KB["keeper-broker (ScopedBroker)"]

    UI["keeper.exe — Tauri v2 Desktop + Tray + Pre-warmed Review Modal (keeper-ui)"] -->|"WorkspaceService facade"| KB
    UI --> KP["keeper-policy (access.json, tokens.json, activity.sqlite)"]
    KB --> KP
    KB --> KT["keeper-transports (hyper+rustls PIN, russh/SFTP, RFB/WS)"]
    KB --> KV["keeper-vault -> keeper-vault-worker.exe (Job Object + WER off + Zeroize)"]

    KV -->|Local / Network Cmd| WS["keeper-win-sandbox (AppContainer + Job Object 192MiB/64procs + WFP ALE)"]
    WS -->|"Loopback SOCKS5 + RFC1929"| PR["keeper-prompt.exe (_ASKPASS / --proxy-stdio)"]
    KT -->|"Script-disabled HTML5 DOM"| HW["keeper-html-worker.exe (Zero-cap AppContainer + html5ever)"]
    UI -->|Secrets| DPAPI["DPAPI CryptProtectData + CredMan (CRED_PERSIST_LOCAL_MACHINE)"]
    UI -->|Lock State| WTS["WTSRegisterSessionNotification + OpenInputDesktop"]
```

---

## Executive Summary & Core Architectural Decisions

1. **Identical MCP & Broker Contract:** `keeper-connect.exe` exposes the exact 27 MCP tools, JSON-RPC 2.0 framing, `keeper/profile` handshake, `input_path` 8 MiB rewrite, and structured error codes/responses of Linux `keeper-connect` + `agent_runner.py`. `keeper-agent.exe` provides CLI parity (`begin`, `--profile`, `--note`, `discover`, `access`, `edits`, `results`, `workflows`, `vaults`, `entries`, `use`, `accounts`, `console`, `guest`, `run`, `ssh`).
2. **Native Windows Security Boundaries (No Python, No WSL):**
   - **IPC & Peer Auth:** Owner-controlled Windows Named Pipes (`\\.\pipe\keeper-connect-<OwnerSID>` and `\\.\pipe\keeper-broker-<OwnerSID>`) with `PIPE_REJECT_REMOTE_CLIENTS`, explicit SDDL DACLs, `FILE_FLAG_FIRST_PIPE_INSTANCE`, and `GetNamedPipeClientProcessId` + process token SID verification.
   - **Vault Memory Isolation:** Decrypted KDBX 4 databases live exclusively inside a per-vault child process (`keeper-vault-worker.exe`) attached to a `KILL_ON_JOB_CLOSE` Job Object with WER crash-dump exclusion, `SetProcessMitigationPolicy`, and `zeroize` memory scrubbing.
   - **Keyring:** Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN` + per-item entropy) wrapped inside Windows Credential Manager (`CredWriteW` / `CredReadW` / `CredDeleteW`, `CRED_PERSIST_LOCAL_MACHINE`), retaining `pending_items` cleanup journaling.
   - **Command Sandbox:** Ephemeral **AppContainer** (`CreateAppContainerProfile`) + **Job Object** (`KILL_ON_JOB_CLOSE`, memory/PID/CPU limits, `JOB_OBJECT_UILIMIT_ALL`) + **WFP (`fwpuclnt.dll`) dynamic `ALE_AUTH_CONNECT` filter** for `networked_command` pinning outbound TCP strictly to `127.0.0.1:<relay_port>` (paired with a 256-bit per-job SOCKS5 username/password token). Zero-capability AppContainers provide kernel-enforced zero-network isolation for `local_command` and `ProxyCommand`-over-Named-Pipe jobs without admin privileges.
   - **Browser Form Inspection:** Pure-Rust script-disabled HTML5 DOM analyzer (`html5ever` + `scraper`) in a zero-capability AppContainer worker (`keeper-html-worker.exe`) over pinned `rustls` — eliminating WebKit2/Xvfb/WebView2 runtime overhead and JS attack surface while matching `browser_document.py` DOM rules 1:1.
   - **Confirmed Desktop UI Layer:** **Tauri v2 (`tauri` 2.x + Edge WebView2 + `tauri::tray` / `tray-icon` + `muda`)** is confirmed as the default Windows UI (hardened CSP/XSS/mouse-only popup controls and trade-offs vs `Slint` and `egui` in §3.5), kept strictly decoupled behind a Rust `WorkspaceService` facade in `keeper-ui` so all 8 backend Rust crates remain 100% UI-agnostic and independently testable.

---

## 1. Complete Linux-Parity Matrix

### 1.1 Wire Limits, Timeouts & Error Codes (`protocol.py`)

Every constant below matches Linux Keeper to preserve client timeouts, payload guards, and `SKILL.md` behavior:

| Constant | Value | Where Enforced |
| --- | --- | --- |
| `REQUEST_LIMIT` | `131_072` bytes (128 KiB) | Broker/CLI single JSON request frame |
| `UPLOAD_LIMIT` | `8_388_608` bytes (8 MiB) | `use_password` `networked_command` artifact & `ssh_upload` |
| `RESPONSE_LIMIT` | `1_048_576` bytes (1 MiB) | Broker reply frame & `owner_snapshot` / `entry_listing` |
| `MAX_LINE_BYTES` (`keeper-connect`) | `16_777_216` bytes (16 MiB) | Stdio JSON-RPC proxy line cap |
| `MAX_MESSAGE` (`agent_runner`) | `4 * ((UPLOAD_LIMIT + 2) / 3) + REQUEST_LIMIT * 4` (`11_709_096` bytes) | MCP runner stdio frame cap |
| `REQUEST_TIMEOUT` | `5s` | Initial frame read / upload stream |
| `WORKER_TIMEOUT` | `3s` | Vault worker IPC control calls |
| `APPROVAL_TIMEOUT` | `60s` | Owner approval queue wait |
| `CLIENT_TIMEOUT` | `95s` (`APPROVAL_TIMEOUT + 35`) | Client request deadline (extended by `+ timeout` for `ssh_*`) |
| `CONSOLE_SECONDS` | `900s` (15 min) | Active VNC WebSocket console lifetime |
| `MAX_CONSOLE_REUSE_MINUTES` | `60` | Console reconnect permit window |
| `MAX_GUEST_REUSE_MINUTES` | `60` | Guest command endpoint reuse window |
| `MAX_SSH_REUSE_MINUTES` | `60` | SSH/SFTP endpoint reuse window |
| `MAX_SSH_TIMEOUT` | `120s` | `ssh_exec` / `ssh_upload` / `ssh_download` |
| `MAX_WAIT_SECONDS` | `60s` | `guest_wait` / `console_wait` |
| `MAX_TOKEN_LIFESPAN_DAYS` | `365` (`DEFAULT_TOKEN_LIFESPAN_DAYS = 3`, min `1`) | Grant TTL & `extend_access` |
| `MAX_GUEST_TEXT` | `2048` chars | Guest command length & projected scalar string limit |
| `MCP PROTOCOLS` | `("2025-06-18", "2025-03-26", "2024-11-05")` | `initialize` negotiation |

**Exact JSON-RPC / Broker Error Codes (`protocol.py` `ERRORS`, 32 codes):**
`unavailable`, `invalid_request`, `invalid_response`, `declined`, `expired`, `revoked`, `busy`, `ineligible`, `choose_entry_group`, `write_approval_required`, `receipt_exists`, `receipt_conflict`, `receipt_limit`, `console_closed`, `console_timeout`, `console_failed`, `guest_job_unavailable`, `workflow_unavailable`, `dependency_unavailable`, `wait_elapsed`, `credential_changed`, `token_change_pending`, `token_extension_pending`, `identity_in_use`, `token_required`, `paused`, `select_vault`, `token_storage`, `audit_unavailable`, `too_large`, `host_key_mismatch`, `ssh_failed` (error messages match `protocol.py:31-64` verbatim, with `sanitize_error_detail` stripping non-printable chars, collapsing whitespace, and truncating to 240 chars).

**JSON Parsing Hardening (`protocol.py` `_unique_object`, `result_delivery.py` `_decode`):**
- Reject duplicate JSON object keys.
- Enforce max JSON nesting depth (`24` in `result_delivery`, `16` in `canonical_request_json`).
- Reject `NaN` / `Infinity` / `-Infinity`.
- Strip trailing newline / reject trailing non-whitespace bytes after frame.

### 1.2 MCP JSON-RPC Protocol & All 27 MCP Tools (`keeper-connect` + `agent_runner.py`)

#### Transport & Profile Routing
1. `keeper-connect.exe [--profile NAME]`:
   - Proxies newline-delimited ASCII JSON-RPC 2.0 (`\n`-framed) between `stdin`/`stdout` and the Windows Named Pipe (`\\.\pipe\keeper-connect-<OwnerSID>`).
   - If `--profile NAME` (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`) is passed, immediately sends notification `{"jsonrpc":"2.0","method":"keeper/profile","params":{"name":"..."}}` before `initialize`/`tools/call`.
   - Intercepts `tools/list` responses and injects `input_path` into `inputSchema.properties` for `use_password` and `ssh_upload`.
   - Intercepts `tools/call` for `use_password` and `ssh_upload` when `arguments.input_path` is present: validates mutual exclusion with `input_base64`/`content_base64`, opens regular file (rejecting symlinks/reparse points/devices, empty files, and `> 8 MiB`), base64-encodes to `input_base64`, and strips `input_path`.
2. `keeper-runner.exe` (Server-side MCP dispatcher, parity with `ProjectRunner` + `AgentRunner`):
   - `initialize`: returns `protocolVersion`, `capabilities: {"tools": {}}`, `serverInfo: {"name": "Keeper", "version": "1"}`, and `SERVER_INSTRUCTIONS`.
   - `ping`: returns `{}`.
   - `tools/list`: returns all 27 tool definitions with `annotations.readOnlyHint` and `additionalProperties: false`.
   - **Profile Resolution Order** (`ProjectRunner.call_tool`):
     1. `_meta` key in `("threadId", "conversationId", "sessionId", "chatId")` -> SHA-256 hex directory under `project_profiles` (`[A-Za-z0-9][A-Za-z0-9_-]{0,127}`).
     2. Connection mode (`--connection-profiles`) + `arguments.profile` (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`) -> SHA-256 of `"task:" + profile`.
     3. Connection mode + `keeper/profile` notification -> SHA-256 of `"connection:" + name`.
     4. Connection mode fallback -> ephemeral temp profile directory (blocks `request_access` and `workflow_request` with `registration`, returning `"Pass a persistent profile parameter..."`).
   - **Common Auto-Injected Tool Schema Properties:**
     - `profile`: optional string `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$` on **all 27 tools**.
     - `note`: optional printable string (1..180 chars) on **20 tools** (omitted on `access_status`, `edit_status`, `write_status`, `guest_status`, `guest_wait`, `console_wait`, `workflow_status`).
   - **`console_view` Special MCP Result:** When `image: true` and success, pops `png_base64` from JSON text block and appends `{"type": "image", "data": "<b64>", "mimeType": "image/png"}` to `content[]`.

#### Complete 27-Tool Parity Matrix

| # | MCP Tool | `readOnlyHint` | CLI Equivalent (`keepassxc-agent`) | Required Args | Optional Args | Broker Wire `operation` & Response Shape |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `discover` | `true` | `discover --json [--vault] [--summary] [--query]` | `—` | `vault`, `summary`, `query`, `profile`, `note` | `discover` -> `{"vaults":[{"id","name","locked","cached","available","groups":[{"id","name","parent"}],"entries":[{"id","title","group"}]}]}` |
| 2 | `access_status` | `true` | `access status [--details] --json` | `—` | `details`, `profile` | `access_status` -> `{"status"}` or full details (`identity`, `project`, `model`, `chat`, `chat_id`, `scope[]`, `requested_items[]`, `pending_change`, `pending_extension`, `expires_at`, `expires_in`, `paused`, `last_change`, `last_extension`, `workflow`) |
| 3 | `request_access` | `false` | `access request --json < req.json` | `request` (`items[]`, opt `identity`, `project`, `change_id`, `mode`: `replace\|add`) | `profile`, `note` | `request_access` -> `{"status": "pending\|active\|disabled\|denied\|removed\|expired"}` |
| 4 | `extend_access` | `false` | `access extend [--days N] [--id UUID] --json` | `—` | `days` (1..365), `extension_id`, `profile`, `note` | `extend_access` -> `{"status": "pending\|active\|denied", "expires_at", "expires_in"}` |
| 5 | `release_entry` | `false` | `access release --vault V --entry E --json` | `vault`, `entry` | `profile`, `note` | `release_entry` -> `{"status":"released","cancelled_change": bool}` |
| 6 | `request_edit` | `false` | `edits request --json < edit.json` | `request` (`id`, `operation`, `vault`, target/parent, `fields`, `password_source`) | `profile`, `note` | `request_edit` -> `{"id","status":"pending\|applying\|applied\|denied\|stale\|interrupted\|failed", "result"?}` |
| 7 | `edit_status` | `true` | `edits status --request UUID --json` | `id` | `profile` | `edit_status` -> `{"id","status","result"?}` |
| 8 | `write_status` | `true` | `results status --receipt UUID --json` | `receipt` | `profile` | `write_status` -> `{"id","status":"pending\|dispatching\|not_sent\|succeeded\|failed\|uncertain\|acknowledged","http_status"?}` |
| 9 | `guest_run` | `false` | `guest run --vault V --entry E --receipt R [--reuse-for M] --json < g.json` | `vault`, `entry`, `receipt`, `workflow`, `guest_command` | `reuse_minutes` (1..60), `profile`, `note` | `guest_run` -> `{"id","outcome","http_status"?,"reuse_expires_in"?}` |
| 10 | `guest_status` | `true` | `guest status --receipt R --json` | `receipt` | `profile` | `guest_status` -> `{"id","outcome","http_status"?,"data"?}` |
| 11 | `guest_release` | `false` | `guest release --receipt R --json` | `receipt` | `profile`, `note` | `guest_release` -> `{"id","outcome":"released"}` |
| 12 | `guest_wait` | `true` | `guest wait --receipt R --until F --equals-json V [--timeout T] --json` | `receipt`, `until`, `equals` | `timeout` (1..60, def 30), `profile` | Loops `guest_status` w/ exp backoff `1s->2s->4s->5s` -> `{..., "wait":"matched\|failed\|timed_out"}` |
| 13 | `console_open` | `false` | `console open --vault V --entry E [--reuse-for M] --json < c.json` | `vault`, `entry`, `request` (`origin`, `login`, `connect`, `socket`, opt `certificate_sha256`) | `reuse_minutes` (1..60), `profile`, `note` | `console_open` -> `{"console":UUID,"expires_in":1..900,"reuse_expires_in"?}` |
| 14 | `console_view` | `true` | `console view --console C (--status\|--json\|--png)` | `console` | `image` (bool), `profile`, `note` | `console_view` -> `{"width","height","changed"}` (status) or `{"width","height","scale":1\|2\|4\|8,"png_base64"}` (+ MCP image block) |
| 15 | `console_wait` | `true` | `console wait --console C [--timeout T] --json` | `console` | `timeout` (1..60, def 30), `profile` | Loops `console_view (status_only:true)` -> `{"width","height","changed","wait":"changed\|timed_out"}` |
| 16 | `console_input` | `false` | `console input --console C --json < ev.json` | `console`, `events` (1..16 items: `{key}\|{text}\|{x,y}`) | `profile`, `note` | `console_input` -> `{"outcome":"succeeded"}` |
| 17 | `console_close` | `false` | `console close --console C --json` | `console` | `profile`, `note` | `console_close` -> `{"outcome":"succeeded"}` |
| 18 | `workflow_request` | `false` | `workflows request [--register] --json < wf.json` | `request` (`id`,`vault`,`entry`,`origin`,`steps` 1..8, opt `login`,`certificate_sha256`,`minutes` 1..60) | `registration` (`identity`,`project`), `profile`, `note` | `workflow_request` -> `{"id","expires_in":1..3600,"receipts":{step: uuid5(id, step)}}` |
| 19 | `workflow_status` | `true` | `workflows status --workflow W --json` | `workflow` | `profile` | `workflow_status` -> `{"id","expires_in","receipts":{...}}` |
| 20 | `workflow_run` | `false` | `workflows run --workflow W --step S --json` | `workflow`, `step` | `profile`, `note` | `workflow_run` -> delegates to `console_open`, `guest_run`, or `https_results` |
| 21 | `provision_account` | `false` | `accounts provision --vault V --entry A --account ACC --receipt R --json < p.json` | `vault`, `entry`, `account`, `receipt`, `workflow`, `body_type`, `fields` (`password`, opt `username`) | `profile`, `note` | `use_password` w/ `provision` -> `https_results` outcome |
| 22 | `list_vaults` | `true` | `vaults list --json` | `—` | `profile`, `note` | `list_vaults` -> `{"vaults":[{"id","name"}]}` |
| 23 | `list_entries` | `true` | `entries list [--vault V] [--field F]... --json` | `—` | `vault`, `fields` (`username`, `url`, `notes`, `has_totp`, `custom_attribute_keys`, `attachments`), `profile`, `note` | `list_entries` -> `{"entries":[{"id","title","group_path", <approved optional fields>}]}` |
| 24 | `use_password` | `false` | `use` / `run` | `entry` (+ exactly one of `usage` or `action`) | `vault`, `usage`, `action`, `receipt`, `command`, `input_path` (via `keeper-connect`), `input_base64`, `profile`, `note` | `use_password` -> HTTPS outcome, `https_results` w/ `data` & `headers`, or `{"outcome":"dispatched"}` for commands |
| 25 | `ssh_exec` | `false` | `ssh exec --vault V --entry E --origin O [--command C] [--sudo] [--sudo-entry S] [--attachment A] [--host-key-sha256 H] [--timeout T] [--reuse-for M] --json` | `vault`, `entry`, `origin`, `command` | `sudo`, `sudo_entry`, `attachment`, `host_key_sha256`, `timeout` (1..120), `reuse_minutes` (1..60), `profile`, `note` | `ssh_exec` -> `{"outcome":"succeeded\|failed","exit_code","stdout","stderr","truncated"?,"reuse_expires_in"?}` |
| 26 | `ssh_upload` | `false` | `ssh upload --vault V --entry E --origin O --remote-path P [--mode M] (--input\|--content-base64 B) ... --json` | `vault`, `entry`, `origin`, `remote_path` (+ one of `input_path`/`input_base64`/`content_base64`) | `mode` (`0600`), `attachment`, `host_key_sha256`, `timeout`, `reuse_minutes`, `profile`, `note` | `ssh_upload` -> `{"outcome","remote_path","bytes_written","reuse_expires_in"?}` |
| 27 | `ssh_download` | `true` | `ssh download --vault V --entry E --origin O --remote-path P [--encoding text\|base64] [--max-bytes N] ... --json` | `vault`, `entry`, `origin`, `remote_path` | `encoding` (`text`), `max_bytes` (text <= 1 MiB, b64 <= 512 KiB, def 256 KiB), `attachment`, `host_key_sha256`, `timeout`, `reuse_minutes`, `profile`, `note` | `ssh_download` -> `{"outcome","remote_path","encoding","size","content","truncated"?,"reuse_expires_in"?}` |

#### Windows Command-Path Adaptation for `local_command` & `networked_command`
Linux `validate_command` enforces `/usr/bin/[A-Za-z0-9._+-]+` (`protocol.py:90`). On Windows:
- **Broker & CLI Path Validation (`keeper-policy` / `keeper-win-sandbox`):** Accept canonical absolute Windows executable paths (`.exe` / `.com`) residing strictly under **admin-owned, non-user-writable system/program directories**:
  - `%SystemRoot%\System32\...` (e.g., `C:\Windows\System32\curl.exe`, `C:\Windows\System32\OpenSSH\ssh.exe`, `C:\Windows\System32\OpenSSH\scp.exe`)
  - `%ProgramFiles%\...` and `%ProgramFiles(x86)%\...` (e.g., `C:\Program Files\Git\cmd\git.exe`, `C:\Program Files\Git\mingw64\bin\git.exe`)
  - Verify via `GetFinalPathNameByHandleW` (resolving junctions/symlinks), reject UNC paths (`\\...`), reject relative/`.`/`..` components, verify DACL owner is `NT SERVICE\TrustedInstaller`, `NT AUTHORITY\SYSTEM`, or `BUILTIN\Administrators` with **no write ACE** for `Users` / `Everyone` / `Authenticated Users` / current user, and compute/pin SHA-256 digest before and inside sandbox prep.
- **No `USE_TYPES` Schema Breakage:** The `USAGE` schema keeps `"type": "local_command" | "networked_command"` and `"command": [...]` unchanged; update `description` text on Windows builds to mention Windows trusted system/Program Files executables instead of `/usr/bin`.

### 1.3 `keeper-agent` CLI Subcommands (`agent_entrypoint.py` + `agent_cli.py`)

Installed beside `SKILL.md` (`%USERPROFILE%\Documents\Skills\Keeper\keeper-agent.exe` and `SKILL.md`):
- `keeper-agent.exe begin --identity NAME --project PROJECT [--model MODEL] [--chat CHAT]`
  - Creates `%LOCALAPPDATA%\Keeper\agent-sessions\agent-<uuid4_hex>.json` (strict owner-only ACL) and empty profile anchor dir `agent-<uuid4_hex>\` -> prints `{"profile":"agent-...","identity":...,"project":..., ...}`.
- `keeper-agent.exe --profile agent-<hex> [--note NOTE] <subcommand>`
  - Connects via the fixed owner-installed broker endpoint (no env overrides allowed in `keeper-agent.exe`, preserving Linux's untrusted-caller boundary; `keeper-agent-cli.exe` / internal CLI accepts `KEEPASSXC_AGENT_PIPE` / `KEEPASSXC_AGENT_TOKEN_FILE` for runner/service use).
  - Subcommands, flags, stdin payloads, stdout JSON (or raw PNG bytes for `console view --png`), and exit codes (`0` on success/dispatched/uninitialized `access status`, `1` on `failed`/`uncertain`/CLI errors) match `agent_cli.py` 1:1.

### 1.4 Grant, Scope, Origin & Edit Rules (`grants.py`, `access_settings.py`, `edit_requests.py`)

#### `CREDENTIAL_USES` (9 capabilities) & Origin Rules
| Use Key | Owner Label | Origin Scheme(s) Required | Additional Rules |
| --- | --- | --- | --- |
| `local_command` | `Use Password in Local Commands` | **None** (forbids origins) | Runs with zero network |
| `networked_command` | `Use Password in Networked Commands` | `https://` (`path == "/"`) or `tcp://host:port` (explicit port required) | Single TCP peer relay + `_ASKPASS` |
| `https` | `Use Password in HTTPS Requests` | `https://` (`path == "/"`) | Authorizes direct `https` & writes on `https_results` |
| `https_body` | `API Request Bodies (Credential Disclosure)` | Inherits `https`/`https_results` | **Requires** `https` or `https_results` in same item; needed for `https_results.login`, `template` bodies with credential refs, `console_open`, `workflow_request` w/ `login`, `provision_account` (account entry) |
| `https_results` | `Read Selected HTTPS Results` | `https://` (`path == "/"`) | Covers `GET`/`HEAD`/`OPTIONS`; writes need `https` or `approve_write_once: true` |
| `browser` | `Use Password in Browser Sign-ins` | `https://` (`path == "/"`) | `url`, `submit_url`, `success_url` must all share approved origin |
| `ssh_exec` | `Run SSH Commands` | `ssh://host[:port]` (def `22`) | TOFU host key pinning per `(token, entry, use_revision, origin)` |
| `ssh_sftp` | `Transfer Files Over SSH` | `ssh://host[:port]` (def `22`) | Covers `ssh_upload` & `ssh_download` |
| `ssh_sudo` | `Run Elevated SSH Commands (sudo)` | `ssh://host[:port]` | **Requires** `ssh_exec` in same item (`grants.py:70` & `agent_cli.py:389` enforce `"ssh_sudo" in use_set and "ssh_exec" not in use_set` on any single `Item`, so even when requesting `ssh_sudo` on a separate `sudo_entry`, the grant item must include `uses: ["ssh_exec", "ssh_sudo"]` — preserve this exact rule) |

#### Subtle Validation & Revision Invariants
- **`credential_revision`:** `sha256("Keeper credential-use revision v1\0" + (credential_epoch || vault.id) + "\0" + entry_uuid + "\0" + (entry_nonce || ""))` lowercase hex.
  - Modifying an entry's `username` or `password` (via owner edit or approved agent edit) rotates `entry_nonce` and `Binding.revision` **before** publishing the KDBX save + fsyncs directory.
  - External KDBX file fingerprint change on unlock rotates `credential_epoch`, clears `credential_nonces`, and rotates all legacy `Binding.revision`s.
- **Token `generation` vs `revocation_generation` (`grants.py:948-956`):**
  - `mode: "add"` merges incoming `items` into existing `token.scope` (max 32 items).
  - `_scope_covers(old_scope, new_scope)` checks whether every old `Scope` is covered by a new `Scope` (preserving `use_revision`, `action.revision`, pins, metadata, edits, uses, origins). If covered (`additive == true`), **`revocation_generation` is NOT incremented**, keeping active SSH reuse permits, guest jobs, workflows, and consoles alive! Otherwise (`replace` dropping/shrinking anything), `revocation_generation += 1`.
  - `_preserve_trusted_pins` copies previously pinned `result_certificates` and `ssh_host_keys` onto matching new scopes during `change_id` approvals.
- **Token Expiration & Retention:**
  - `expires_at = now + token_lifespan_days * 86400`. Expired tokens transition to `status = "expired"`, clear `scope`/`items`/`change`/`extension`/`released_entries`, bump `generation` & `revocation_generation`, and log `Expire token`.
  - `extend_access` (`extension_target`): `max(record.expires_at or now, now + days * 86400)` (auto-approves if `!paused && auto_approve_tokens_acknowledged && auto_approve_token_extensions && (days <= token_lifespan_days || auto_approve_extended_lifespans)`).
  - Terminal grants (`expired`, `removed`, `denied`) are pruned from `tokens.json` after `retention_days` past `max(expires_at || requested, last_used || 0)`.
- **Edit Operations (`edit_requests.py`):**
  - `ENTRY_EDITS`: `update_entry`, `move_entry`, `recycle_entry`, `replace_password`.
  - `GROUP_EDITS`: `create_entry`, `create_group`, `rename_group`, `move_group`, `recycle_group`, `move_into`.
  - `create_entry` and `move_entry` forbid vault root as `parent` (`choose_entry_group`).
  - `move_entry` and `move_group` require both the source permission AND `move_into` on destination `parent` group for auto-approval.
  - `password_source: "owner"` NEVER auto-approves; always opens owner review with password entry.
  - `recycle_entry` and `recycle_group` fail if `Meta/RecycleBinEnabled != "True"`.
- **`template` Placeholder Parity & Hardening:**
  - Support `{{password}}`, `{{username}}`, `{{totp}}`, and `{{attr.<name>}}` in both `headers` and `request_json`, treating any credential placeholder inside `request_json` as requiring `https_body` permission.

### 1.5 Auto-Approval Settings Matrix (`access_settings.py`, `workspace.py`, `review_popups.py`)

All persisted in `access.json` (plus `desktop-notifications.json` for `Request Pop-Ups`):

| Setting Group | JSON Key (`access.json`) | Default | UI Label | Prerequisites / Behavior |
| --- | --- | --- | --- | --- |
| **Pop-Ups** | `desktop_notifications` (`desktop-notifications.json`) | `true` | `Request Pop-Ups` | Auto-opens review modal for pending requests |
| **Master** | `agent_paused` | `true` | `Pause / Resume Agent Access` | Blocks discovery & all operations while paused (enrollment & `release_entry` still work) |
| **Master** | `review_usage` | `false` (`Auto Approve: On`) | `Enable Auto Approve` (inverse) | When `true` (`Auto Approve: Off`), overrides ALL action, guest, scoped, and token auto-approvals |
| **Listing/Edits** | `review_actions` (array of strings) | `[]` | `Vaults - List`, `Groups - Create`, `Groups and Entries - Read`, `Groups - Update Name`, `Groups - Move`, `Groups - Delete (Move to Recycle Bin)`, `Entries - Create`, `Entries - Update`, `Entries - Move`, `Entries - Delete (Move to Recycle Bin)`, `Passwords - Replace` | Checked = NOT in `review_actions`. Legacy `"use_password"` expands to all 6 `CREDENTIAL_REVIEW_ACTIONS` on read. |
| **Transports** | `review_actions` (cont.) | `[]` | `Passwords - HTTPS Requests`, `Local Commands`, `Networked Commands`, `Browser Sign-ins`, `SSH Commands`, `SSH File Transfers` | Checked = NOT in `review_actions` |
| **Results** | `review_results` | `true` | `Results - Read` (`read_results`) | **Starts OFF (`review_results: true`)**, never auto-enabled on upgrade |
| **Guest** | `auto_approve_guest_actions` | `[]` | `Guest Consoles - Open and Reconnect`, `Guest Commands - Run` | Requires `!review_usage` |
| **Scoped** | `auto_approve_scoped_actions` | `[]` | `tls_first_pin`, `tls_cert_repin`, `ssh_first_pin`, `ssh_key_repin`, `ssh_reuse`, `https_write_once`, `workflow`, `guest_first_use`, `provision_account` | Requires `!review_usage` + transport prerequisites |
| **Token Danger Gate** | `token_auto_approval_acknowledged` | `false` | `I Understand` | Toggling off resets all 9 `TOKEN_AUTO_APPROVAL_OPTIONS` to `false` |
| **Danger Switches** | `auto_approve_tokens`, `auto_approve_token_changes`, `auto_approve_token_extensions`, `auto_approve_extended_lifespans`, `auto_approve_token_credential_uses`, `auto_approve_token_rotations`, `auto_approve_released_entry_restores`, `auto_approve_expanded_scoped_actions`, `auto_approve_unscoped_edits` | `false` (all 9) | `Access Tokens - Create`, `Update Permissions`, `Extend Life Span`, `Extensions Beyond Default Life Span`, `Credential Uses`, `Re-Approve Rotated Passwords`, `Restore Released Entries`, `Expand Scoped Actions`, `Vault Edits - Outside Token Permissions` | Requires `!review_usage && token_auto_approval_acknowledged` |
| **Lifecycle** | `token_lifespan_days`, `retention_days`, `start_unlocked`, `unlock_on_desktop_unlock`, `resume_on_desktop_unlock` | `3`, `30`, `true`, `false`, `false` | `Default Token Life Span`, `Activity Retention`, `Start Unlocked`, `Unlock Vaults on Desktop Unlock`, `Resume Agent Access on Unlock` | — |

### 1.6 Persistence & SQLite Schema Parity

#### Configuration Directory (`%LOCALAPPDATA%\Keeper\config\`)
All JSON writes go through `write_private_json` (temp file in same dir, flush/fsync, `ReplaceFileW` / `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`):
- `workspace.json`, `access.json`, `tokens.json`, `discovery.json`, `desktop-notifications.json`

#### SQLite Database (`%LOCALAPPDATA%\Keeper\config\activity.sqlite`)
Exact SQLite schema (`PRAGMA foreign_keys=ON`, `busy_timeout=250`, `journal_mode=WAL`):
- **`sessions`**: `(id INTEGER PRIMARY KEY, uid INTEGER NOT NULL, chat_id TEXT NOT NULL, os_sid TEXT, UNIQUE(uid, chat_id, os_sid))`
- **`activity`**: Full 27-column audit schema + index `activity_requested ON activity(requested DESC, id DESC)`.
- **`write_receipts`**: `(token, id, generation, vault, entry, revision, digest, stage, http_status, captured_id, captured_value, secondary_entry, PRIMARY KEY (token, id))` (`WRITE_RECEIPTS_PER_TOKEN = 512`).
- **`reviewed_workflows`**: `(token, id, digest, PRIMARY KEY (token, id))`.
- **`edit_requests`**: `(token, id, generation, digest, payload BLOB, context BLOB, requested REAL, identity, project, status, result, PRIMARY KEY (token, id))` + index `edit_requests_status`.
- **Startup Crash Recovery (`recover(retention_days)`):** Uncompleted activity rows become `'Interrupted · outcome unknown'` or `'Revoked'`; `write_receipts` `pending -> not_sent`, `dispatching -> uncertain`; `edit_requests` `applying -> stale`, `dispatched -> interrupted`; clears payloads/contexts and prunes expired records beyond `retention_days`.

---

## 2. Rust Workspace Crate Layout & Crate Recommendations

| Crate | Responsibility | Produces |
| --- | --- | --- |
| `keeper-core` | Wire protocol (`version: 1`, `ERRORS`, frame codec), strict JSON parser (dup-key check, depth <= 24, finite float), `Destination` origin normalization, `UsageDescriptor` / `EditRequest` / `WorkflowManifest` validation, RFC 6238 TOTP (`SHA1/256/512`), secret scrubbing & `Zeroizing<String>` helpers, command-line validation | Library |
| `keeper-vault` | KDBX 4 read/edit engine (`keepass` wrapper), isolated `keeper-vault-worker.exe` IPC client/server (two-phase gates), duplicate UUID check, `owner_snapshot`, `RecycleBin` check, KDBX header IV/seed renewal, atomic temp+fsync+`ReplaceFileW` publish | Library + `keeper-vault-worker.exe` |
| `keeper-policy` | `AccessSettings`, `Grants` (additive merge, `revocation_generation`, lifespan expiry/extension, TOFU TLS & SSH pins), `EditRequests`, `ActivityStore` (`rusqlite` bundled WAL), `DiscoveryCatalog`, `ApprovalQueue`, `Workspace` registry | Library |
| `keeper-transports` | Pinned `rustls` + `hyper` HTTPS & `https_results` projection/login cache, `account_provision`, `russh` + `russh-sftp` SSH/SFTP + sudo, `tokio-tungstenite` RFB (VNC) client + PNG renderer, pure-Rust script-disabled HTML5 form analyzer + `keeper-html-worker.exe` | Library + `keeper-html-worker.exe` |
| `keeper-win-sandbox` | Windows security primitives (`cfg(unix)` stubs for Linux tests): Named Pipe server/client with SDDL DACLs & `GetNamedPipeClientProcessId` token check, DPAPI + CredMan keyring, AppContainer + Job Objects (`KILL_ON_JOB_CLOSE`) + dynamic WFP ALE filter (`KeeperBrokerService`), loopback SOCKS5 relay with RFC 1929 auth, `keeper-prompt.exe`, `WTSRegisterSessionNotification` lock monitor, clipboard history exclusion | Library + `keeper-prompt.exe` + `keeper-service.exe` |
| `keeper-broker` | `ScopedBroker` (`discover`, `request_access`, `access_status`, `extend_access`, `release_entry`, `request_edit`, `edit_status`, `write_status`, `list_vaults`, `list_entries`, `use_password`), `GuestAccess`, `ConsoleAccess`, `SshAccess`, `WorkflowAccess`, token/broker rate limits (`48`/`240` per 60s), `BoundedSemaphore(2)` | Library |
| `keeper-mcp` | `keeper-connect.exe` (Named Pipe <-> stdio proxy + `input_path` 8 MiB rewrite + `--profile`) and `keeper-runner.exe` (MCP JSON-RPC 2.0 server, 27 tool schemas, profile SHA-256 isolation) | `keeper-connect.exe`, `keeper-runner.exe` |
| `keeper-cli` | `keeper-agent.exe` (fixed-endpoint session launcher `begin` + `--profile` + `--note`) and `keepassxc-agent.exe` | `keeper-agent.exe`, `keepassxc-agent.exe` |
| `keeper-ui` | **Tauri v2** desktop application (`keeper.exe`: Rust `WorkspaceService` host + hardened WebView2 TypeScript frontend), system tray (`tauri::tray` / `tray-icon` + `muda`), pre-warmed mouse-only Review Pop-Ups, Settings, Auto-Updater (`keeper-updater.exe`), client setup (`Antigravity`, `Codex`, `Claude Code`) | `keeper.exe` |

### Key Crate Choices
- **Async/Sync:** `tokio`, `parking_lot`
- **KDBX 4:** `keepass` (`0.8+`), `argon2`, `rand` *(M1 check: verify outer IV/seed renewal on save & history pruning)*
- **Secrets:** `zeroize`, `secrecy`
- **SQLite:** `rusqlite` (`bundled`)
- **TLS & HTTP:** `rustls` (`ring`), `tokio-rustls`, `rustls-platform-verifier`, `hyper` (`1.x`), `flate2` *(explicit pre-resolved IPs, zero redirects, 2 MiB decompression cap)*
- **SSH & SFTP:** `russh`, `russh-sftp`, `russh-keys` *(pure-Rust, keys strictly in `Zeroizing` memory)*
- **VNC Console:** `tokio-tungstenite`, `des`, `ecb`, `png`
- **HTML Form Parser:** `html5ever`, `scraper`, `url` *(zero-JS pure-Rust parser inside AppContainer)*
- **Windows & UI:** `windows` (`0.58+`), `tauri` (`2.x`), `tray-icon`, `muda`, `tauri-plugin-single-instance`

---

## 3. Windows Security Boundary Mapping

| Subsystem | Linux Primitive | Windows Equivalent |
| --- | --- | --- |
| **IPC & Peer Auth** | Unix socket + `SO_PEERCRED` + `systemd` | Named Pipes (`\\.\pipe\keeper-{connect,broker}-<OwnerSID>`) with `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, explicit SDDL DACLs, `GetNamedPipeClientProcessId` token SID verification, and `KeeperConnectService` |
| **Keyring** | `libsecret` / `gnome-keyring` | `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`, per-item entropy) stored via `CredWriteW` (`CRED_PERSIST_LOCAL_MACHINE`, non-roaming) |
| **Local Command** | `bwrap` + `libseccomp2` + `systemd-run` | Zero-capability AppContainer (kernel blocks 100% of sockets without admin!) + Job Object (`KILL_ON_JOB_CLOSE`, 192 MiB, 64 procs, `UILIMIT_ALL`) |
| **Networked Command** | `bwrap` + Unix SOCKS5 relay | AppContainer + Job Object + dynamic WFP `FWPM_SESSION_FLAG_DYNAMIC` ALE filter (`KeeperBrokerService`) permitting ONLY `127.0.0.1:<relay_port>` + RFC 1929 SOCKS5 relay + `C:\ProgramData\Keeper\bin\keeper-prompt.exe` (`_ASKPASS` / `--proxy-stdio`) |
| **Browser Form Sign-In** | `WebKit2` + `Xvfb` (JS off) | Pinned `hyper`/`rustls` fetch + `keeper-html-worker.exe` (`html5ever` + `scraper` in zero-cap AppContainer, ~2ms cold start) |
| **Desktop Lock & Clipboard** | `ScreenSaver`/`login1` + GTK Clipboard | `WTSRegisterSessionNotification` + `OpenInputDesktop` probe; Win32 Clipboard with `ExcludeClipboardContentFromMonitorProcessing` + `CanIncludeInClipboardHistory = 0` + `CanUploadClipboardDataToCloud = 0` |
| **Desktop UI & Popups** | GTK3 + `AyatanaAppIndicator3` | **Tauri v2** (strict CSP, zero `innerHTML`, release DevTools disabled, `on_navigation` blocked, pre-warmed reused review modal, mouse-only `isTrusted` + Rust-side checks) |

---

## 4. Phased Vertical Milestones (Parallel Swarm Layout)

Each milestone splits cleanly into **4 zero-collision worker tracks** owning disjoint crates:

### Milestone 1 (M1): Core, Vault, Grants, Activity, Named Pipe MCP & Desktop MVP
- **Worker A (`keeper-core`, `keeper-win-sandbox` IPC/Keyring/WTS):** Wire protocol, strict JSON parser, TOTP, Named Pipe SDDL + token SID auth, DPAPI + CredMan, WTS session lock monitor.
- **Worker B (`keeper-vault`, `keeper-policy`):** KDBX 4 + `keeper-vault-worker.exe` (`KILL_ON_JOB_CLOSE`, atomic `ReplaceFileW`, `credential_revision`), `AccessSettings`, `Grants`, `EditRequests`, `ActivityStore` (`rusqlite` bundled WAL + recovery).
- **Worker C (`keeper-broker`, `keeper-mcp`, `keeper-cli`):** `ScopedBroker` M1 ops, `keeper-connect.exe` + `keeper-runner.exe` (all 27 schemas), `keeper-agent.exe` + `keepassxc-agent.exe`.
- **Worker D (`keeper-ui`):** Tauri v2 workspace host, Cobalt `#456de7` UI (Vaults, Access, Activity, Settings, Connect an Agent), Tray icon, pre-warmed mouse-only Review Popups, secure clipboard.

### Milestone 2 (M2): HTTPS/Results, Cert Pinning, SSH/SFTP, Browser Forms & AppContainer Sandbox
- **Worker A (`keeper-win-sandbox` Sandbox/WFP):** AppContainer manager, Job Objects, `KeeperBrokerService` dynamic WFP ALE filter, loopback SOCKS5 relay, `keeper-prompt.exe`, exe path/DACL/SHA-256 validator.
- **Worker B (`keeper-transports` HTTP/HTML):** `rustls`+`hyper` custom SHA-256 cert pinning, `https_action`, `result_delivery` (`login` capture, 2 MiB `gzip`/`deflate` cap, 32-col/512-row projection, secret scrubbing), `write_receipts`, `browser_action` + `keeper-html-worker.exe`.
- **Worker C (`keeper-transports` SSH + `keeper-broker` SSH/Use):** `russh` + `russh-sftp`, host-key TOFU, `sudo`, `SshPermit` reuse windows, `CommandSlot` semaphore.
- **Worker D (`keeper-ui` M2):** Usage review modals (`Approve Write Once`, `Approve and Trust Certificate`, `Approve and Trust Host Key`, reuse badges), legacy action viewer, write receipt & SSH Activity badges.

### Milestone 3 (M3): Guest Exec, VNC Console, Workflows, Account Provisioning, Updater & Installer
- **Worker A (`keeper-transports` RFB + `keeper-broker` Guest/Console):** `tokio-tungstenite` RFB 3.7/3.8 + PNG renderer, `ConsoleAccess`, `GuestLoginCache`, `GuestAccess` & `guest_wait`.
- **Worker B (`keeper-broker` + `keeper-policy` Workflows/Provision):** `WorkflowAccess` (`1..8` steps, `uuid5` receipts, `{step}` / `$from` resolution, `--register`), `account_provision`.
- **Worker C (`keeper-ui` Updater/Setup + `keeper-mcp` Service):** Antigravity/Codex/Claude client setup + `keeper-updater.exe` SHA-256/Authenticode fast-forward updater.
- **Worker D (`packaging/`):** WiX v4 MSI (Program Files + `C:\ProgramData\Keeper\bin\keeper-prompt.exe` + Evergreen WebView2 bootstrapper + `KeeperConnectService`/`KeeperBrokerService` + clean uninstall with `--keep-data`).

---

## 5. Verification & Cross-Build Plan

1. **Continuous Linux Inner Loop (`cargo test`):** Run cross-platform unit & fixture tests for `keeper-core`, `keeper-vault`, `keeper-policy`, `keeper-transports`, `keeper-broker`, and `keeper-mcp` on Linux (`cargo test --workspace --exclude keeper-win-sandbox --exclude keeper-ui`), plus `cargo xwin check --target x86_64-pc-windows-msvc` once `rustup` + `cargo-xwin` are installed.
2. **Native Windows MSVC & Security Integration Suite (Zeus `keeper-win-test` VM):**
   - Native MSVC build + WebView2/Tauri bundle + WiX v4 MSI smoke test.
   - Live Win32 security boundary probes: Named Pipe SDDL & remote-client rejection, DPAPI + CredMan `CRED_PERSIST_LOCAL_MACHINE`, `local_command` zero-network AppContainer probe, `networked_command` WFP single-destination block check, `KILL_ON_JOB_CLOSE` + `UILIMIT_ALL`, `CanIncludeInClipboardHistory=0`, and `WTS_SESSION_LOCK` lock/clear verification.
   - End-to-end synthetic KDBX + local TLS/SSH/RFB/HTML5 fixture parity runs against `keeper-connect.exe` + `keeper-runner.exe` + `keeper.exe`.
