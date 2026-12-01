# KeeperWindows Packaging & Release Guide

This directory contains native Windows 10/11 (`x86_64-pc-windows-msvc`) installer definitions and release packaging documentation for **KeeperWindows**.

## Packaged Executables

All 9 Windows binaries are staged into `target\staging\<Configuration>\bin\` and installed into `C:\Program Files\Keeper\` (with `keeper-prompt.exe` also staged to `C:\ProgramData\Keeper\bin\keeper-prompt.exe` for sandboxed AppContainer access, and `skills/keeper/SKILL.md` staged into `target\staging\<Configuration>\skills\SKILL.md` and installed to `C:\Program Files\Keeper\skills\SKILL.md`):

| Binary | Crate / Source | Role |
| --- | --- | --- |
| `keeper.exe` | `crates/keeper-ui/src-tauri` (`keeper-desktop`) | Tauri v2 desktop application, system tray, pre-warmed review modal |
| `keeper-vault-worker.exe` | `crates/keeper-vault` | Isolated per-vault KDBX 4 subprocess (`KILL_ON_JOB_CLOSE`, WER disabled) |
| `keeper-html-worker.exe` | `crates/keeper-transports` | Script-disabled pure-Rust HTML5 form inspection worker |
| `keeper-prompt.exe` | `crates/keeper-win-sandbox` | `_ASKPASS` credential prompt verifier and `--proxy-stdio` relay client |
| `keeper-service.exe` | `crates/keeper-win-sandbox` | Windows Service dispatcher (`KeeperWfpHelper` / `KeeperBrokerService` / `KeeperConnectService`) |
| `keeper-agent.exe` | `crates/keeper-cli` | Fixed-endpoint isolated agent task CLI (`begin` + `--profile`) |
| `keepassxc-agent.exe` | `crates/keeper-cli` | Direct scoped CLI interface |
| `keeper-runner.exe` | `crates/keeper-mcp` | 27-tool JSON-RPC 2.0 MCP server |
| `keeper-connect.exe` | `crates/keeper-mcp` | Stdio `<->` Named Pipe MCP proxy (`input_path` 8 MiB rewrite) |

## Prerequisites (Windows Build Host)

1. **MSVC Toolchain & Windows SDK:**
   - Visual Studio 2022 (or Build Tools for Visual Studio 2022) with **Desktop development with C++** and **Windows 10/11 SDK** (`signtool.exe` included).
   - Rust (`rustup`) with `x86_64-pc-windows-msvc` default toolchain.
2. **Node.js & Vite UI Bundle:**
   - Node.js 20 LTS or newer (`npm` available on `PATH`).
3. **Tauri v2 & WebView2:**
   - Tauri CLI (`cargo install tauri-cli --version "^2.0"` or workspace local `@tauri-apps/cli`).
   - Microsoft Edge WebView2 Evergreen Runtime (preinstalled on Windows 11; required at runtime on Windows 10).
4. **Installer Tooling:**
   - **WiX Toolset v4** (recommended primary MSI): `dotnet tool install --global wix` (`wix --version`).
   - **NSIS 3.x** (optional `.exe` fallback): `choco install nsis` or `winget install NSIS.NSIS` (`makensis /VERSION`).

## Building

Run the PowerShell build script from the repository root:

```powershell
# Full Release build (UI + Rust workspace + Tauri desktop + staged binaries)
.\scripts\build-windows.ps1 -Configuration Release

# Full Release build + WiX v4 MSI installer
.\scripts\build-windows.ps1 -Configuration Release -PackageWix

# Debug build skipping Vite UI rebuild (requires existing crates/keeper-ui/ui/dist)
.\scripts\build-windows.ps1 -Configuration Debug -SkipUi
```

Outputs:
- Staged binaries: `target\staging\<Configuration>\bin\*.exe`
- Staged agent skill: `target\staging\<Configuration>\skills\SKILL.md`
- WiX v4 MSI: `target\packages\KeeperWindows-<Configuration>-x64.msi` (version read dynamically from workspace `Cargo.toml` as `X.Y.Z.0`)

## Manual Packaging Commands

### WiX v4 (`.msi`)

```powershell
wix build packaging\wix\KeeperWindows.wxs `
  -arch x64 `
  -d BinDir="target\staging\Release\bin" `
  -d SkillDir="target\staging\Release\skills" `
  -d Version="0.1.0.0" `
  -d WfpServiceStart="auto" `
  -d PathScope="machine" `
  -o target\packages\KeeperWindows-Release-x64.msi
```

Options:
- `-d WfpServiceStart=auto` (delayed auto-start via `ServiceConfig/@DelayedAutoStart`, **default**) or `-d WfpServiceStart=demand` (manual start).
- `-d PathScope=machine` (HKLM system `PATH`, default) or `-d PathScope=user` (HKCU user `PATH`).
- At install time, `KEEPER_OWNER_SID` automatically resolves to the interactive desktop (`explorer.exe`) user SID when elevated via UAC from a standard account (falling back to the current user SID). To bind the helper service to an explicit owner SID:
  `msiexec /i KeeperWindows-Release-x64.msi KEEPER_OWNER_SID=S-1-5-21-...`

### NSIS Fallback (`.exe`)

```powershell
makensis /DBIN_DIR="target\staging\Release\bin" `
  /DSKILL_DIR="target\staging\Release\skills" `
  /DOUT_FILE="target\packages\KeeperSetup-Release-x64.exe" `
  /DWFP_SERVICE_START="auto" `
  packaging\nsis\keeper.nsi
```

Optional installer switches: `/OWNERSID=S-1-5-21-...`, `/PATHSCOPE=machine|user`, `/S` (silent install).

## Code Signing (Authenticode)

Sign **all 9 staged executables before building the MSI or NSIS package**, then sign the resulting installer artifact (`KeeperWindows-*.msi` or `KeeperSetup-*.exe`):

```powershell
$TimestampUrl = "http://timestamp.digicert.com"
$Thumbprint = "<CODE_SIGNING_CERT_THUMBPRINT>"

# 1. Sign every staged binary prior to packaging
Get-ChildItem target\staging\Release\bin\*.exe | ForEach-Object {
  signtool sign /sha1 $Thumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 /v $_.FullName
}

# 2. Build MSI / NSIS package using the signed staged binaries
.\scripts\build-windows.ps1 -Configuration Release -SkipUi -PackageWix

# 3. Sign the final MSI (and/or NSIS .exe)
signtool sign /sha1 $Thumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 /v target\packages\KeeperWindows-Release-x64.msi

# 4. Verify Authenticode signatures and timestamp chains
Get-ChildItem target\staging\Release\bin\*.exe, target\packages\KeeperWindows-Release-x64.msi | ForEach-Object {
  signtool verify /pa /v $_.FullName
}
```

Notes:
- Keeper enforces strict executable path/ACL/SHA-256 verification on trusted binaries; signing binaries before WiX/NSIS packaging ensures installed binaries on `C:\Program Files\Keeper\` and `C:\ProgramData\Keeper\bin\keeper-prompt.exe` carry valid Authenticode signatures.
- Use an EV or Azure Trusted Signing / organization-validated Authenticode certificate with RFC 3161 SHA-256 timestamping (`/tr ... /td SHA256`) to establish SmartScreen reputation.

## Native Windows Verification Harness

Run the full MSVC test suite and live Windows security boundary probes (Named Pipes, DPAPI/CredMan, zero-capability AppContainer, WFP/SOCKS5 relay, clipboard history exclusion, and Tauri single-instance smoke test) on Zeus VM `104`:

```powershell
.\scripts\test-windows-vm.ps1
```
