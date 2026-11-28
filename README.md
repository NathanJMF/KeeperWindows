# KeeperWindows

Native Windows 10/11 (`x86_64-pc-windows-msvc`) implementation of [Keeper](https://github.com/NathanJMF/Keeper) in Rust, preserving full MCP protocol, CLI, policy, and audit parity while enforcing native Windows security boundaries.

See [docs/architecture.md](docs/architecture.md) for the complete architecture blueprint, Linux-parity matrix, Windows security boundary mapping, and milestone plan.

## Workspace Layout

- `crates/keeper-core` — Wire protocol constants/frames, strict JSON parser, destination origin normalization, usage/edit/workflow validation, TOTP, and secret scrubbing helpers.
- `crates/keeper-vault` — KDBX 4 read/edit engine and isolated `keeper-vault-worker` subprocess client/server.
- `crates/keeper-policy` — Access settings, scoped grant lifecycle, edit requests, approval queue, discovery catalog, and SQLite audit store.
- `crates/keeper-transports` — Pinned HTTPS/`https_results`, account provisioning, SSH/SFTP, RFB VNC console, and script-disabled HTML5 DOM worker (`keeper-html-worker`).
- `crates/keeper-win-sandbox` — Windows security primitives (Named Pipes with SDDL + client token verification, DPAPI + CredMan keyring, AppContainer + Job Objects + dynamic WFP ALE filtering, loopback SOCKS5 relay, WTS session lock monitor, clipboard history exclusion, `keeper-prompt`, `keeper-service`), with `cfg(unix)` stubs for cross-platform testing.
- `crates/keeper-broker` — Scoped broker operations, rate limits, command concurrency limits, and session/workflow coordinators.
- `crates/keeper-mcp` — `keeper-connect` (stdio <-> Named Pipe MCP proxy with `input_path` rewrite) and `keeper-runner` (27-tool JSON-RPC 2.0 server).
- `crates/keeper-cli` — `keeper-agent` and `keepassxc-agent` command-line interfaces.
- `crates/keeper-ui` — UI-agnostic `WorkspaceService` facade and DTOs; the Tauri v2 desktop host (`crates/keeper-ui/src-tauri`) and React/TypeScript frontend (`crates/keeper-ui/ui`) sit outside the core Rust workspace check so Linux backend tests do not require WebKitGTK headers.

## Development & Verification

Check and test the cross-platform Rust workspace on Linux or Windows:

```bash
cargo check --workspace
cargo test --workspace
```
