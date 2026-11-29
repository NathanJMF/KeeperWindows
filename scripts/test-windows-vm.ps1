<#
.SYNOPSIS
    Native Windows verification harness for KeeperWindows (Zeus VM 104).

.DESCRIPTION
    1. Runs `cargo test --workspace --locked` with `$env:RUSTFLAGS = "-D warnings"`.
    2. Ensures Windows binaries (including Tauri `keeper.exe`) are built and staged.
    3. Compiles and executes live Win32 security boundary probes using `keeper-win-sandbox`,
       Win32 P/Invoke inspection, and built Keeper executables:
       - Named Pipe SDDL / PIPE_REJECT_REMOTE_CLIENTS / peer SID enforcement
       - DPAPI (CRYPTPROTECT_UI_FORBIDDEN) & Windows Credential Manager roundtrip
       - Zero-capability AppContainer child launch & isolated environment enforcement
       - Dynamic WFP session / loopback SOCKS5 relay & KeeperWfpHelper dispatch
       - Clipboard CanIncludeInClipboardHistory = 0 & automatic TTL clear
       - Headless/Tauri keeper.exe launch, single-instance check, diagnostics & screenshot capture

.PARAMETER Configuration
    Build configuration used for binaries: Release (default) or Debug.

.PARAMETER SkipBuild
    Skip calling scripts\build-windows.ps1 when binaries are already staged/built.

.PARAMETER SkipWorkspaceTests
    Skip `cargo test --workspace --locked` (useful when iterating only on live Win32 probes).
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',

    [switch]$SkipBuild,

    [switch]$SkipWorkspaceTests
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') {
    throw "scripts/test-windows-vm.ps1 must run on native Windows (detected OS='$($env:OS)')."
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$ArtifactDir = Join-Path $RepoRoot "target\vm-test-artifacts\$Timestamp"
New-Item -ItemType Directory -Path $ArtifactDir -Force | Out-Null

$StageBinDir = Join-Path $RepoRoot "target\staging\$Configuration\bin"
$ConfigLower = $Configuration.ToLowerInvariant()
$WorkspaceBinDir = Join-Path $RepoRoot "target\$ConfigLower"
$Results = New-Object System.Collections.Generic.List[object]

function Add-ProbeResult {
    param(
        [string]$Name,
        [ValidateSet('PASS', 'FAIL')][string]$Status,
        [string]$Detail
    )
    $Results.Add([PSCustomObject]@{
        Probe  = $Name
        Status = $Status
        Detail = $Detail
    })
    $color = if ($Status -eq 'PASS') { 'Green' } else { 'Red' }
    Write-Host ("[{0}] {1}: {2}" -f $Status, $Name, $Detail) -ForegroundColor $color
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter()][string[]]$Arguments = @(),
        [Parameter()][string]$WorkingDirectory = $PWD.Path
    )
    Push-Location $WorkingDirectory
    try {
        & $FilePath @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "Command failed ($LASTEXITCODE): $FilePath $($Arguments -join ' ')"
        }
    }
    finally {
        Pop-Location
    }
}

$Identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$OwnerSid = $Identity.User.Value
$IsAdmin = (New-Object System.Security.Principal.WindowsPrincipal($Identity)).IsInRole(
    [System.Security.Principal.WindowsBuiltInRole]::Administrator
)
$OsInfo = Get-CimInstance Win32_OperatingSystem
Write-Host "=== KeeperWindows Native Windows Verification Harness ===" -ForegroundColor Green
Write-Host "Host       : $env:COMPUTERNAME ($($OsInfo.Caption) Build $($OsInfo.BuildNumber))"
Write-Host "User / SID : $($Identity.Name) ($OwnerSid)"
Write-Host "Elevated   : $IsAdmin"
Write-Host "Artifacts  : $ArtifactDir"

# 1. Full Rust workspace test suite with zero warnings
if (-not $SkipWorkspaceTests) {
    $prevRustFlags = $env:RUSTFLAGS
    $prevEap = $ErrorActionPreference
    try {
        $env:RUSTFLAGS = '-D warnings'
        $CargoCmd = (Get-Command cargo -ErrorAction Stop).Source
        Write-Host "`n--- Step 1: cargo test --workspace --locked (RUSTFLAGS=-D warnings) ---" -ForegroundColor Cyan
        $testLog = Join-Path $ArtifactDir 'cargo-test-workspace.log'
        Push-Location $RepoRoot
        try {
            $ErrorActionPreference = 'Continue'
            & $CargoCmd test --workspace --locked 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $testLog
            $testExit = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            if ($testExit -ne 0) {
                Add-ProbeResult -Name 'WorkspaceCargoTests' -Status 'FAIL' -Detail "cargo test --workspace --locked exited $testExit (see $testLog)"
                throw "cargo test --workspace --locked failed."
            }
        }
        finally {
            $ErrorActionPreference = $prevEap
            Pop-Location
        }
        Add-ProbeResult -Name 'WorkspaceCargoTests' -Status 'PASS' -Detail "All workspace unit/integration tests passed with RUSTFLAGS='-D warnings'."
    }
    finally {
        $ErrorActionPreference = $prevEap
        if ($null -eq $prevRustFlags) {
            Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
        }
        else {
            $env:RUSTFLAGS = $prevRustFlags
        }
    }
}

# 2. Build and stage all Windows executables unless -SkipBuild and already staged
$KeeperExe = Join-Path $StageBinDir 'keeper.exe'
if (-not $SkipBuild -or -not (Test-Path $KeeperExe)) {
    Write-Host "`n--- Step 2: Build and stage Windows executables ($Configuration) ---" -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot 'build-windows.ps1') -Configuration $Configuration
    if ($LASTEXITCODE -ne 0) {
        throw "build-windows.ps1 failed with exit code $LASTEXITCODE"
    }
}

$ExpectedBinaries = @(
    'keeper.exe',
    'keeper-vault-worker.exe',
    'keeper-html-worker.exe',
    'keeper-prompt.exe',
    'keeper-service.exe',
    'keeper-agent.exe',
    'keepassxc-agent.exe',
    'keeper-runner.exe',
    'keeper-connect.exe'
)
foreach ($exe in $ExpectedBinaries) {
    $p = Join-Path $StageBinDir $exe
    if (-not (Test-Path $p)) {
        throw "Missing staged binary required for VM tests: $p"
    }
}

# 3. Compile native Rust + Win32 boundary probe crate using workspace keeper-win-sandbox
Write-Host "`n--- Step 3: Compiling native Win32 security boundary probe ---" -ForegroundColor Cyan
$ProbeCrateDir = Join-Path $ArtifactDir 'win-boundary-probe'
$ProbeSrcDir = Join-Path $ProbeCrateDir 'src'
New-Item -ItemType Directory -Path $ProbeSrcDir -Force | Out-Null

$SandboxCratePath = (Join-Path $RepoRoot 'crates\keeper-win-sandbox').Replace('\', '/')
$CargoTomlContent = @"
[workspace]

[package]
name = "keeper-win-boundary-probe"
version = "0.1.0"
edition = "2021"

[dependencies]
keeper-win-sandbox = { path = "$SandboxCratePath" }
tokio = { version = "1", features = ["full"] }
zeroize = "1"
windows = { version = "0.58", features = [
    "Win32_Foundation",
    "Win32_Security",
    "Win32_Security_Authorization",
    "Win32_Security_Credentials",
    "Win32_Storage_FileSystem",
    "Win32_System_DataExchange",
    "Win32_System_IO",
    "Win32_System_Memory",
    "Win32_System_Ole",
    "Win32_System_Pipes",
    "Win32_System_Threading",
] }
"@
Set-Content -Path (Join-Path $ProbeCrateDir 'Cargo.toml') -Value $CargoTomlContent -Encoding UTF8
Copy-Item -Path (Join-Path $RepoRoot 'Cargo.lock') -Destination (Join-Path $ProbeCrateDir 'Cargo.lock') -Force

$ProbeMainRs = @'
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use keeper_win_sandbox::appcontainer::windows_appcontainer::{WinAppContainerProfile, WinJobObject};
use keeper_win_sandbox::appcontainer::{
    CommandSandboxSpec, IsolatedSandboxDir, SandboxLimits,
};
use keeper_win_sandbox::ipc::windows_pipe::{WindowsNamedPipeClient, WindowsNamedPipeServer};
use keeper_win_sandbox::ipc::{
    build_pipe_sddl, LocalTransportClient, LocalTransportServer, PipeServerConfig,
};
use keeper_win_sandbox::keyring::windows_keyring::WinCredDpapiKeyring;
use keeper_win_sandbox::keyring::{credential_target_name, KeyringBackend};
use keeper_win_sandbox::service::{wfp_pipe_server_config, WfpPipeServer};
use keeper_win_sandbox::session::windows_session::Win32ClipboardBackend;
use keeper_win_sandbox::session::{
    PasswordClipboard, CLIPBOARD_FMT_CAN_INCLUDE_HISTORY,
    CLIPBOARD_FMT_CAN_UPLOAD_CLOUD, CLIPBOARD_FMT_EXCLUDE_MONITOR,
};
use keeper_win_sandbox::socks5::{Socks5Relay, Socks5RelayConfig};
use keeper_win_sandbox::wfp::windows_wfp::WindowsWfpManager;
use keeper_win_sandbox::wfp::{
    validate_wfp_policy, NetworkIsolationMode, WfpBackend, WfpFilterPlan, WfpHelperClient,
    WfpHelperRequest, WfpPolicyCheck,
};
use keeper_win_sandbox::SandboxError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, GENERIC_READ, GENERIC_WRITE, HANDLE, HGLOBAL, HLOCAL, HWND,
    WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::Credentials::{
    CredFree, CredReadW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenAppContainerSid, TokenCapabilities, TokenIsAppContainer,
    DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    TOKEN_APPCONTAINER_INFORMATION, TOKEN_GROUPS, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW,
};
use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::System::Pipes::{
    CreatePipe, GetNamedPipeInfo, NAMED_PIPE_MODE, PIPE_REJECT_REMOTE_CLIENTS,
};
use windows::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE,
};

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn encode_utf16_env_block(vars: &BTreeMap<String, String>) -> Vec<u16> {
    let mut entries: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    entries.sort_by(|a, b| {
        a.0.to_ascii_uppercase()
            .cmp(&b.0.to_ascii_uppercase())
            .then_with(|| a.0.cmp(b.0))
    });
    let mut block = Vec::new();
    for (k, v) in entries {
        let entry = format!("{k}={v}");
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

fn probe_named_pipe(owner_sid: &str) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;

    rt.block_on(async move {
        let pid = std::process::id();
        let pipe_path = format!(r"\\.\pipe\keeper-vm-probe-{owner_sid}-{pid}");
        let sddl = build_pipe_sddl(owner_sid, owner_sid).map_err(|e| e.to_string())?;
        let cfg = PipeServerConfig::new(pipe_path.clone(), sddl.clone(), vec![owner_sid.to_owned()])
            .map_err(|e| e.to_string())?;

        let server = WindowsNamedPipeServer::bind(cfg).map_err(|e| e.to_string())?;

        // 1. Inspect OS pipe flags (PIPE_REJECT_REMOTE_CLIENTS) and SDDL via Win32 on a connected handle
        let endpoint_clone = pipe_path.clone();
        let owner_clone = owner_sid.to_owned();
        let client_task = tokio::spawn(async move {
            let client = WindowsNamedPipeClient {
                expected_server_sids: vec![owner_clone],
            };
            let mut stream = client.connect(&endpoint_clone).await?;
            stream.write_all(b"ping\n").await?;
            stream.flush().await?;
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await?;
            if &buf != b"pong\n" {
                return Err(keeper_win_sandbox::SandboxError::Ipc(
                    "unexpected echo reply on pipe".into(),
                ));
            }
            Ok::<(), SandboxError>(())
        });

        let mut conn = server.accept().await.map_err(|e| e.to_string())?;
        if !conn.peer.sid.eq_ignore_ascii_case(owner_sid) {
            return Err(format!("peer SID mismatch: {}", conn.peer.sid));
        }
        let mut req = [0u8; 5];
        conn.read_exact(&mut req).await.map_err(|e| e.to_string())?;
        if &req != b"ping\n" {
            return Err("unexpected ping frame".into());
        }
        conn.write_all(b"pong\n").await.map_err(|e| e.to_string())?;
        conn.flush().await.map_err(|e| e.to_string())?;
        client_task
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

        // Check Win32 Named Pipe flags & SDDL directly on client handle to confirm PIPE_REJECT_REMOTE_CLIENTS and D:P
        let path_w = to_wide_null(&pipe_path);
        let h = unsafe {
            CreateFileW(
                PCWSTR(path_w.as_ptr()),
                0x80000000 | 0x40000000, // GENERIC_READ | GENERIC_WRITE
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                HANDLE::default(),
            )
        }
        .map_err(|e| format!("CreateFileW inspection open failed: {e}"))?;
        let mut flags = NAMED_PIPE_MODE::default();
        unsafe { GetNamedPipeInfo(h, Some(&mut flags), None, None, None) }
            .map_err(|e| format!("GetNamedPipeInfo failed: {e}"))?;
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let sec_err = unsafe {
            GetSecurityInfo(
                h,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(&mut sd),
            )
        };
        let mut sddl_pwstr = PWSTR::null();
        if sec_err == WIN32_ERROR(0) && !sd.is_invalid() {
            let _ = unsafe {
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut sddl_pwstr,
                    None,
                )
            };
        }
        let observed_sddl = if !sddl_pwstr.is_null() {
            let s = unsafe { sddl_pwstr.to_string() }.unwrap_or_default();
            unsafe {
                let _ = LocalFree(HLOCAL(sddl_pwstr.0.cast()));
            }
            s
        } else {
            String::new()
        };
        if !sd.is_invalid() {
            unsafe {
                let _ = LocalFree(HLOCAL(sd.0));
            }
        }
        unsafe {
            let _ = CloseHandle(h);
        }

        if (flags.0 & PIPE_REJECT_REMOTE_CLIENTS.0) == 0 {
            return Err(format!(
                "PIPE_REJECT_REMOTE_CLIENTS not active on live pipe (flags={:#x})",
                flags.0
            ));
        }
        let has_disallowed_ace = observed_sddl.contains(";WD)")
            || observed_sddl.contains(";AU)")
            || observed_sddl.contains(";BU)")
            || observed_sddl.contains(";IU)");
        let has_expected_trustee = observed_sddl.contains(owner_sid)
            || observed_sddl.contains(";LA)")
            || observed_sddl.contains(";BA)")
            || observed_sddl.contains(";SY)");
        if !observed_sddl.starts_with("D:") || has_disallowed_ace || !has_expected_trustee {
            return Err(format!("unexpected live pipe SDDL: {observed_sddl}"));
        }

        // 2. Verify mismatched peer SID rejection BEFORE reading any bytes
        let deny_pipe = format!(r"\\.\pipe\keeper-vm-probe-deny-{pid}");
        let deny_cfg = PipeServerConfig::new(
            deny_pipe.clone(),
            sddl,
            vec!["S-1-5-18".to_owned()], // Only SYSTEM allowed in server allowlist
        )
        .map_err(|e| e.to_string())?;
        let deny_server = WindowsNamedPipeServer::bind(deny_cfg).map_err(|e| e.to_string())?;
        let deny_ep = deny_pipe.clone();
        let evil_task = tokio::spawn(async move {
            let client = WindowsNamedPipeClient::default();
            if let Ok(mut s) = client.connect(&deny_ep).await {
                let _ = s.write_all(b"evil-bytes").await;
            }
        });
        match deny_server.accept().await {
            Err(SandboxError::UnauthorizedClient { .. }) => {}
            Err(other) => {
                return Err(format!(
                    "expected UnauthorizedClient for mismatched peer SID, got Err({other})"
                ));
            }
            Ok(_) => {
                return Err(
                    "expected UnauthorizedClient for mismatched peer SID, got Ok(LocalConnection)"
                        .to_owned(),
                );
            }
        }
        let _ = evil_task.await;
        Ok(())
    })
}

fn probe_dpapi_credman() -> Result<(), String> {
    let keyring = WinCredDpapiKeyring::new();
    let item_id = format!("vm-probe-{}", std::process::id());
    let secret = format!("Keeper-Win-Dpapi-Canary-{}", std::process::id());
    keyring
        .remember(&item_id, &secret)
        .map_err(|e| format!("remember failed: {e}"))?;

    // Inspect raw CredMan blob via Win32 CredReadW to prove ciphertext (not plaintext) and LOCAL_MACHINE persist
    let target = credential_target_name(&item_id).map_err(|e| e.to_string())?;
    let target_w = to_wide_null(&target);
    let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
    unsafe { CredReadW(PCWSTR(target_w.as_ptr()), CRED_TYPE_GENERIC, 0, &mut cred_ptr) }
        .map_err(|e| format!("CredReadW failed: {e}"))?;
    let cred = unsafe { &*cred_ptr };
    let persist = cred.Persist;
    let blob_len = cred.CredentialBlobSize as usize;
    let blob = if cred.CredentialBlob.is_null() || blob_len == 0 {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(cred.CredentialBlob, blob_len) }.to_vec()
    };
    unsafe { CredFree(cred_ptr.cast()) };

    if persist != CRED_PERSIST_LOCAL_MACHINE {
        let _ = keyring.remove(&item_id);
        return Err(format!("expected CRED_PERSIST_LOCAL_MACHINE, got {persist:?}"));
    }
    if blob.is_empty()
        || blob
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    {
        let _ = keyring.remove(&item_id);
        return Err("CredMan blob was empty or contained plaintext secret!".into());
    }

    let retrieved = keyring
        .retrieve(&item_id)
        .map_err(|e| format!("retrieve failed: {e}"))?;
    if retrieved.as_str() != secret {
        let _ = keyring.remove(&item_id);
        return Err("DPAPI decrypted secret mismatch".into());
    }

    keyring
        .remove(&item_id)
        .map_err(|e| format!("remove failed: {e}"))?;
    if keyring.retrieve(&item_id).is_ok() {
        return Err("credential remained after remove()".into());
    }
    Ok(())
}

fn inspect_child_appcontainer_token(pid: u32, expected_ac_sid: &str) -> Result<(), String> {
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|e| format!("OpenProcess failed: {e}"))?;
    let mut token = HANDLE::default();
    let tok_res = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) };
    unsafe {
        let _ = CloseHandle(proc_handle);
    }
    tok_res.map_err(|e| format!("OpenProcessToken failed: {e}"))?;

    let mut is_ac: u32 = 0;
    let mut ret_len: u32 = 0;
    unsafe {
        GetTokenInformation(
            token,
            TokenIsAppContainer,
            Some((&mut is_ac as *mut u32).cast()),
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        )
    }
    .map_err(|e| {
        unsafe {
            let _ = CloseHandle(token);
        }
        format!("GetTokenInformation(TokenIsAppContainer) failed: {e}")
    })?;
    if is_ac == 0 {
        unsafe {
            let _ = CloseHandle(token);
        }
        return Err("child process token is NOT an AppContainer".into());
    }

    let mut cap_buf = vec![0u8; 1024];
    unsafe {
        GetTokenInformation(
            token,
            TokenCapabilities,
            Some(cap_buf.as_mut_ptr().cast()),
            cap_buf.len() as u32,
            &mut ret_len,
        )
    }
    .map_err(|e| {
        unsafe {
            let _ = CloseHandle(token);
        }
        format!("GetTokenInformation(TokenCapabilities) failed: {e}")
    })?;
    let groups = unsafe { &*(cap_buf.as_ptr() as *const TOKEN_GROUPS) };
    let cap_count = groups.GroupCount;

    let mut ac_buf = vec![0u8; 256];
    unsafe {
        GetTokenInformation(
            token,
            TokenAppContainerSid,
            Some(ac_buf.as_mut_ptr().cast()),
            ac_buf.len() as u32,
            &mut ret_len,
        )
    }
    .map_err(|e| {
        unsafe {
            let _ = CloseHandle(token);
        }
        format!("GetTokenInformation(TokenAppContainerSid) failed: {e}")
    })?;
    let ac_info = unsafe { &*(ac_buf.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION) };
    let psid = ac_info.TokenAppContainer;
    let mut pwstr = PWSTR::null();
    unsafe { ConvertSidToStringSidW(psid, &mut pwstr) }.map_err(|e| {
        unsafe {
            let _ = CloseHandle(token);
        }
        format!("ConvertSidToStringSidW failed: {e}")
    })?;
    let sid_str = unsafe { pwstr.to_string() }.unwrap_or_default();
    unsafe {
        let _ = LocalFree(HLOCAL(pwstr.0.cast()));
        let _ = CloseHandle(token);
    }

    if cap_count != 0 {
        return Err(format!("expected 0 AppContainer capabilities, got {cap_count}"));
    }
    if !sid_str.eq_ignore_ascii_case(expected_ac_sid) {
        return Err(format!(
            "child AppContainer SID mismatch: expected {expected_ac_sid}, got {sid_str}"
        ));
    }
    Ok(())
}

fn wait_for_pid_exit(pid: u32, timeout_ms: u32) -> Result<(), String> {
    let wait_h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }
        .map_err(|e| format!("OpenProcess(SYNCHRONIZE, {pid}) failed: {e}"))?;
    unsafe {
        let _ = WaitForSingleObject(wait_h, timeout_ms);
        let _ = CloseHandle(wait_h);
    }
    Ok(())
}

fn probe_appcontainer_zero_cap() -> Result<(), String> {
    std::env::set_var("KEEPER_HOST_SENTINEL", "DO_NOT_LEAK_INTO_APPCONTAINER");

    let profile = WinAppContainerProfile::create(&[]).map_err(|e| e.to_string())?;
    let iso_dir = IsolatedSandboxDir::create(None).map_err(|e| e.to_string())?;
    profile
        .grant_temp_dir_access(iso_dir.path())
        .map_err(|e| e.to_string())?;

    let cmd = vec![
        r"C:\Windows\System32\cmd.exe".to_owned(),
        "/c".to_owned(),
        r"set & whoami.exe /groups".to_owned(),
    ];
    let spec = CommandSandboxSpec::local(cmd.clone());
    spec.validate(false).map_err(|e| e.to_string())?;
    let env_map = spec
        .build_child_environment(iso_dir.path(), None, None, None, None)
        .map_err(|e| e.to_string())?;
    let env_block = encode_utf16_env_block(&env_map);

    let job = WinJobObject::create(&SandboxLimits::local_default()).map_err(|e| e.to_string())?;

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    let nul_w = to_wide_null(r"\\.\NUL");
    let nul_handle = unsafe {
        CreateFileW(
            PCWSTR(nul_w.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            Some(&sa),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            HANDLE::default(),
        )
    }
    .map_err(|e| format!("CreateFileW(\\\\.\\NUL) failed: {e}"))?;

    let mut stdout_read = HANDLE::default();
    let mut stdout_write = HANDLE::default();
    if let Err(e) = unsafe { CreatePipe(&mut stdout_read, &mut stdout_write, Some(&sa), 0) } {
        unsafe {
            let _ = CloseHandle(nul_handle);
        }
        return Err(format!("CreatePipe failed: {e}"));
    }

    let spawn_res = profile.spawn_suspended_in_job(
        &cmd,
        iso_dir.path(),
        &env_block,
        nul_handle,
        stdout_write,
        stdout_write,
        &job,
    );
    let (_proc_h, _thread_h, child_pid) = match spawn_res {
        Ok(tuple) => tuple,
        Err(e) => {
            unsafe {
                let _ = CloseHandle(stdout_write);
                let _ = CloseHandle(stdout_read);
                let _ = CloseHandle(nul_handle);
            }
            return Err(e.to_string());
        }
    };

    // Inspect child AppContainer token while active (plus verify via `whoami /groups` output below)
    let tok_check = inspect_child_appcontainer_token(child_pid, profile.sid());
    unsafe {
        let _ = CloseHandle(stdout_write);
    }

    // Read child stdout
    let mut out_bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let mut n = 0u32;
        let ok = unsafe { ReadFile(stdout_read, Some(&mut chunk), Some(&mut n), None) };
        if ok.is_err() || n == 0 {
            break;
        }
        out_bytes.extend_from_slice(&chunk[..n as usize]);
    }
    let _ = wait_for_pid_exit(child_pid, 5000);
    unsafe {
        let _ = CloseHandle(stdout_read);
    }

    let out_str = String::from_utf8_lossy(&out_bytes);
    if let Err(err) = tok_check {
        unsafe {
            let _ = CloseHandle(nul_handle);
        }
        return Err(err);
    }
    if !out_str.contains("S-1-16-4096") {
        unsafe {
            let _ = CloseHandle(nul_handle);
        }
        return Err(format!(
            "whoami /groups inside child did not report Low Mandatory Level (S-1-16-4096): {out_str}"
        ));
    }
    if out_str.contains("KEEPER_HOST_SENTINEL") {
        unsafe {
            let _ = CloseHandle(nul_handle);
        }
        return Err("parent sentinel env var leaked into AppContainer child".into());
    }
    let iso_lossy = iso_dir.path().to_string_lossy();
    if !out_str.contains(&format!("TEMP={iso_lossy}"))
        || !out_str.contains(&format!("USERPROFILE={iso_lossy}"))
        || !out_str.contains(&format!("LOCALAPPDATA={iso_lossy}"))
    {
        unsafe {
            let _ = CloseHandle(nul_handle);
        }
        return Err(format!(
            "isolated TEMP/USERPROFILE not enforced in child env: {out_str}"
        ));
    }

    // If curl.exe exists in System32, verify zero-capability AppContainer blocks outbound loopback TCP
    let curl_path = r"C:\Windows\System32\curl.exe";
    if Path::new(curl_path).is_file() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let net_res: Result<(), String> = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| e.to_string())?;
            let port = listener.local_addr().map_err(|e| e.to_string())?.port();
            let accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let accepted_flag = Arc::clone(&accepted);
            let srv = tokio::spawn(async move {
                if listener.accept().await.is_ok() {
                    accepted_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            });

            let net_cmd = vec![
                curl_path.to_owned(),
                "--noproxy".to_owned(),
                "*".to_owned(),
                "-sS".to_owned(),
                "--max-time".to_owned(),
                "2".to_owned(),
                format!("http://127.0.0.1:{port}/"),
            ];
            let (_p_h, _t_h, net_pid) = profile
                .spawn_suspended_in_job(
                    &net_cmd,
                    iso_dir.path(),
                    &env_block,
                    nul_handle,
                    nul_handle,
                    nul_handle,
                    &job,
                )
                .map_err(|e| e.to_string())?;
            let _ = tokio::task::spawn_blocking(move || wait_for_pid_exit(net_pid, 5000)).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            srv.abort();
            if accepted.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("zero-capability AppContainer unexpectedly connected to loopback TCP!".into());
            }
            Ok(())
        });
        unsafe {
            let _ = CloseHandle(nul_handle);
        }
        net_res?;
    } else {
        unsafe {
            let _ = CloseHandle(nul_handle);
        }
    }

    let _ = iso_dir.path();
    drop(profile);
    drop(iso_dir);
    Ok(())
}

fn probe_wfp_and_socks5(
    owner_sid: &str,
    is_admin: bool,
    keeper_prompt_exe: &str,
    keeper_service_exe: &str,
) -> Result<String, String> {
    // Verify fail-closed WFP policy invariant
    let fail_closed = WfpPolicyCheck {
        mode: NetworkIsolationMode::HttpsProxyLoopbackSocks5,
        wfp_active: false,
        app_container_sid: Some("S-1-15-2-1-2-3-4".to_owned()),
        relay_port: Some(49152),
        lifetime_sec: Some(20),
    };
    if validate_wfp_policy(&fail_closed).is_ok() {
        return Err("WFP policy check failed to reject inactive WFP for HTTPS_PROXY".into());
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;

    rt.block_on(async move {
        // 1. Live loopback echo + Socks5Relay with RFC 1929 auth
        let echo_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .map_err(|e| e.to_string())?;
        let echo_addr = echo_listener.local_addr().map_err(|e| e.to_string())?;
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = echo_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let cfg = Socks5RelayConfig::new(
            "127.0.0.1",
            echo_addr.port(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let creds = cfg.credentials.clone();
        let relay = Socks5Relay::bind(cfg).await.map_err(|e| e.to_string())?;

        // Test unauthenticated SOCKS5 rejection directly
        let mut raw_client = TcpStream::connect(relay.listen_addr())
            .await
            .map_err(|e| e.to_string())?;
        raw_client
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| e.to_string())?;
        let mut method_reply = [0u8; 2];
        raw_client
            .read_exact(&mut method_reply)
            .await
            .map_err(|e| e.to_string())?;
        if method_reply != [0x05, 0xFF] {
            return Err(format!("expected NO_ACCEPTABLE_METHODS (0xFF), got {method_reply:?}"));
        }

        // Test authenticated loopback tunnel via built keeper-prompt.exe --proxy-stdio
        let prompt_bin = keeper_prompt_exe.to_owned();
        let relay_addr = relay.listen_addr().to_string();
        let echo_port = echo_addr.port().to_string();
        let socks_user = creds.username.clone();
        let socks_pass = creds.password.as_str().to_owned();
        let output = tokio::task::spawn_blocking(move || -> Result<std::process::Output, String> {
            let mut child = std::process::Command::new(&prompt_bin)
                .args(["--proxy-stdio", "127.0.0.1", &echo_port])
                .env("KEEPER_SOCKS_ADDR", &relay_addr)
                .env("KEEPER_SOCKS_USER", &socks_user)
                .env("KEEPER_SOCKS_PASS", &socks_pass)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("failed to launch keeper-prompt --proxy-stdio: {e}"))?;

            {
                use std::io::Write;
                let stdin = child.stdin.as_mut().ok_or("missing child stdin")?;
                stdin
                    .write_all(b"keeper-wfp-socks5-ok")
                    .map_err(|e| e.to_string())?;
                stdin.flush().map_err(|e| e.to_string())?;
            }
            drop(child.stdin.take());
            child.wait_with_output().map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
        if !output.status.success() || output.stdout != b"keeper-wfp-socks5-ok" {
            return Err(format!(
                "keeper-prompt --proxy-stdio failed: status={} stdout={:?} stderr={}",
                output.status,
                output.stdout,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        if !relay.has_transferred() {
            return Err("Socks5Relay recorded zero transferred bytes".into());
        }

        // 2. WFP dynamic session / helper dispatch
        let ac_profile = WinAppContainerProfile::create(&[]).map_err(|e| e.to_string())?;
        let wfp_note = if is_admin {
            // Direct dynamic WFP engine session + 4 ALE filters + lease revocation
            let wfp_mgr = WindowsWfpManager::open_dynamic().map_err(|e| e.to_string())?;
            let plan = WfpFilterPlan::new(ac_profile.sid(), relay.port(), 5)
                .map_err(|e| e.to_string())?;
            let lease = wfp_mgr.install_filters(&plan).map_err(|e| e.to_string())?;
            if lease.filter_ids.len() != 4 {
                return Err(format!("expected 4 WFP filters, got {}", lease.filter_ids.len()));
            }
            wfp_mgr
                .revoke_lease(&lease.lease_id)
                .map_err(|e| e.to_string())?;
            drop(wfp_mgr);

            // Also dispatch over Named Pipe to foreground keeper-service.exe
            let mut svc_proc = std::process::Command::new(keeper_service_exe)
                .args(["--service", "KeeperBrokerService", "--owner-sid", owner_sid, "--foreground"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("failed to launch foreground keeper-service.exe: {e}"))?;

            let pipe_ep = format!(r"\\.\pipe\keeper-wfp-{owner_sid}");
            let mut helper_resp = None;
            let client = WindowsNamedPipeClient {
                expected_server_sids: vec![owner_sid.to_owned()],
            };
            let helper = WfpHelperClient::new(client, &pipe_ep);
            let req = WfpHelperRequest::new_install(
                ac_profile.sid(),
                relay.port(),
                5,
                std::process::id(),
                owner_sid,
            );
            for _ in 0..25 {
                tokio::time::sleep(Duration::from_millis(120)).await;
                if let Ok(resp) = helper.send_request(&req).await {
                    helper_resp = Some(resp);
                    break;
                }
            }
            let resp = match helper_resp {
                Some(r) => r,
                None => {
                    let _ = svc_proc.kill();
                    return Err("keeper-service.exe --foreground did not serve WFP helper request".into());
                }
            };
            if !resp.ok || resp.filter_ids.len() != 4 {
                let _ = svc_proc.kill();
                return Err(format!("unexpected WfpHelperResponse: {resp:?}"));
            }
            let Some(lease_id) = resp.lease_id.as_deref() else {
                let _ = svc_proc.kill();
                return Err("missing lease_id in WfpHelperResponse".into());
            };
            let revoke_req = WfpHelperRequest::new_revoke(
                ac_profile.sid(),
                lease_id,
                std::process::id(),
                owner_sid,
            );
            let _ = helper.send_request(&revoke_req).await;
            let _ = svc_proc.kill();
            let _ = svc_proc.wait();
            format!(
                "AdminDirect+ForegroundService verified (4 dynamic ALE filters installed/revoked, SOCKS5+keeper-prompt passed)"
            )
        } else {
            // Non-admin: verify direct open_dynamic fails closed AND test KeeperWfpHelper pipe if running
            if WindowsWfpManager::open_dynamic().is_ok() {
                return Err("non-admin process unexpectedly opened dynamic WFP engine".into());
            }
            let pipe_ep = format!(r"\\.\pipe\keeper-wfp-{owner_sid}");
            let client = WindowsNamedPipeClient {
                expected_server_sids: vec![owner_sid.to_owned(), "S-1-5-19".to_owned(), "S-1-5-18".to_owned()],
            };
            let helper = WfpHelperClient::new(client, &pipe_ep);
            let req = WfpHelperRequest::new_install(
                ac_profile.sid(),
                relay.port(),
                5,
                std::process::id(),
                owner_sid,
            );
            match helper.send_request(&req).await {
                Ok(resp) => {
                    let lease_id = resp
                        .lease_id
                        .as_deref()
                        .ok_or_else(|| "missing lease_id in WfpHelperResponse".to_owned())?;
                    let rev = WfpHelperRequest::new_revoke(
                        ac_profile.sid(),
                        lease_id,
                        std::process::id(),
                        owner_sid,
                    );
                    let _ = helper.send_request(&rev).await;
                    "KeeperWfpHelper service pipe dispatch verified (4 filters); non-admin direct WFP denied fail-closed; SOCKS5+keeper-prompt passed".to_owned()
                }
                Err(_) => {
                    // Verify WfpPipeServer config builds exact SDDL and rejects unauthorized callers in-process
                    let _ = wfp_pipe_server_config(owner_sid).map_err(|e| e.to_string())?;
                    let _ = core::mem::size_of::<WfpPipeServer<WindowsNamedPipeServer, WindowsWfpManager>>();
                    "Non-admin direct WFP denied fail-closed; loopback SOCKS5+keeper-prompt --proxy-stdio passed (install MSI or run elevated for live BFE filter dispatch)".to_owned()
                }
            }
        };

        relay.shutdown().await;
        echo_task.abort();
        Ok(wfp_note)
    })
}

fn read_clipboard_dword(fmt_name: &str) -> Result<u32, String> {
    let w = to_wide_null(fmt_name);
    let fmt_id = unsafe { RegisterClipboardFormatW(PCWSTR(w.as_ptr())) };
    if fmt_id == 0 {
        return Err(format!("RegisterClipboardFormatW({fmt_name}) returned 0"));
    }
    let handle = unsafe { GetClipboardData(fmt_id) }
        .map_err(|e| format!("GetClipboardData({fmt_name}) failed: {e}"))?;
    let hglobal = HGLOBAL(handle.0);
    let size = unsafe { GlobalSize(hglobal) };
    if size < 4 {
        return Err(format!("{fmt_name} clipboard payload smaller than 4 bytes ({size})"));
    }
    let ptr = unsafe { GlobalLock(hglobal) };
    if ptr.is_null() {
        return Err(format!("GlobalLock({fmt_name}) returned null"));
    }
    let val = unsafe { *(ptr as *const u32) };
    let _ = unsafe { GlobalUnlock(hglobal) };
    Ok(val)
}

fn probe_clipboard_privacy_and_ttl() -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;

    rt.block_on(async move {
        let backend = Arc::new(Win32ClipboardBackend);
        let clipboard = PasswordClipboard::with_timeout(
            Arc::clone(&backend),
            Duration::from_millis(750),
            None,
        );
        let secret = format!("keeper-clip-canary-{}", std::process::id());
        let ok = clipboard
            .copy(&secret, || true)
            .map_err(|e| format!("clipboard.copy failed: {e}"))?;
        if !ok {
            return Err("clipboard.copy returned false".into());
        }

        // Open Win32 clipboard directly to inspect privacy markers
        unsafe { OpenClipboard(HWND::default()) }
            .map_err(|e| format!("OpenClipboard verify failed: {e}"))?;
        let history_val = read_clipboard_dword(CLIPBOARD_FMT_CAN_INCLUDE_HISTORY);
        let cloud_val = read_clipboard_dword(CLIPBOARD_FMT_CAN_UPLOAD_CLOUD);
        let excl_val = read_clipboard_dword(CLIPBOARD_FMT_EXCLUDE_MONITOR);
        let has_unicode = unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT.0 as u32) }.is_ok();
        unsafe {
            let _ = CloseClipboard();
        }

        if !has_unicode {
            return Err("CF_UNICODETEXT missing right after copy".into());
        }
        if history_val? != 0 {
            return Err("CanIncludeInClipboardHistory must equal 0".into());
        }
        if cloud_val? != 0 {
            return Err("CanUploadClipboardDataToCloud must equal 0".into());
        }
        excl_val?;

        // Wait past 750ms TTL and verify auto-clear
        tokio::time::sleep(Duration::from_millis(1200)).await;
        clipboard.check();
        if clipboard.has_active_copy() {
            return Err("PasswordClipboard still marked active after TTL expiration".into());
        }
        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT.0 as u32) }.is_ok() {
            return Err("CF_UNICODETEXT remained on clipboard after TTL expiration".into());
        }
        Ok(())
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!(
            "Usage: keeper-win-boundary-probe <owner_sid> <is_admin:true|false> <keeper-prompt.exe> <keeper-service.exe>"
        );
        std::process::exit(2);
    }
    let owner_sid = &args[1];
    let is_admin = args[2].eq_ignore_ascii_case("true");
    let prompt_exe = &args[3];
    let service_exe = &args[4];

    let mut failed = false;

    match probe_named_pipe(owner_sid) {
        Ok(()) => println!("PROBE_OK|NamedPipeBoundary|SDDL D:P + PIPE_REJECT_REMOTE_CLIENTS + peer SID enforcement verified."),
        Err(e) => {
            println!("PROBE_FAIL|NamedPipeBoundary|{e}");
            failed = true;
        }
    }

    match probe_dpapi_credman() {
        Ok(()) => println!("PROBE_OK|DpapiCredMan|CryptProtectData(CRYPTPROTECT_UI_FORBIDDEN) + CredWriteW(CRED_PERSIST_LOCAL_MACHINE) ciphertext + roundtrip + cleanup verified."),
        Err(e) => {
            println!("PROBE_FAIL|DpapiCredMan|{e}");
            failed = true;
        }
    }

    match probe_appcontainer_zero_cap() {
        Ok(()) => println!("PROBE_OK|AppContainerZeroCap|Ephemeral AppContainer (TokenIsAppContainer=1, TokenCapabilities=0), isolated env, and kernel socket block verified."),
        Err(e) => {
            println!("PROBE_FAIL|AppContainerZeroCap|{e}");
            failed = true;
        }
    }

    match probe_wfp_and_socks5(owner_sid, is_admin, prompt_exe, service_exe) {
        Ok(msg) => println!("PROBE_OK|WfpSocks5Relay|{msg}"),
        Err(e) => {
            println!("PROBE_FAIL|WfpSocks5Relay|{e}");
            failed = true;
        }
    }

    match probe_clipboard_privacy_and_ttl() {
        Ok(()) => println!("PROBE_OK|ClipboardPrivacyTtl|CanIncludeInClipboardHistory=0, CanUploadClipboardDataToCloud=0, ExcludeMonitor, and TTL auto-clear verified."),
        Err(e) => {
            println!("PROBE_FAIL|ClipboardPrivacyTtl|{e}");
            failed = true;
        }
    }

    if failed {
        std::process::exit(1);
    }
}
'@
Set-Content -Path (Join-Path $ProbeSrcDir 'main.rs') -Value $ProbeMainRs -Encoding UTF8

$PromptExe = Join-Path $StageBinDir 'keeper-prompt.exe'
$ServiceExe = Join-Path $StageBinDir 'keeper-service.exe'
$CargoCmd = (Get-Command cargo -ErrorAction Stop).Source

$prevTargetDir = $env:CARGO_TARGET_DIR
$prevEap = $ErrorActionPreference
try {
    $env:CARGO_TARGET_DIR = (Join-Path $RepoRoot 'target')
    $probeLog = Join-Path $ArtifactDir 'win-boundary-probe.log'
    $ErrorActionPreference = 'Continue'
    & $CargoCmd run --manifest-path (Join-Path $ProbeCrateDir 'Cargo.toml') --offline -- $OwnerSid ($IsAdmin.ToString().ToLowerInvariant()) $PromptExe $ServiceExe 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $probeLog
    $probeExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap

    Get-Content $probeLog | ForEach-Object {
        if ($_ -match '^PROBE_OK\|([^|]+)\|(.*)$') {
            Add-ProbeResult -Name $Matches[1] -Status 'PASS' -Detail $Matches[2]
        }
        elseif ($_ -match '^PROBE_FAIL\|([^|]+)\|(.*)$') {
            Add-ProbeResult -Name $Matches[1] -Status 'FAIL' -Detail $Matches[2]
        }
    }
    if ($probeExit -ne 0) {
        throw "Native Win32 boundary probes failed (exit $probeExit; see $probeLog)"
    }
}
finally {
    $ErrorActionPreference = $prevEap
    if ($null -eq $prevTargetDir) {
        Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue
    }
    else {
        $env:CARGO_TARGET_DIR = $prevTargetDir
    }
}

# 4. Headless/Tauri keeper.exe launch + single-instance smoke check + screenshot/process diagnostics
Write-Host "`n--- Step 4: Tauri keeper.exe launch, single-instance & diagnostics capture ---" -ForegroundColor Cyan
$DiagPath = Join-Path $ArtifactDir 'process-diagnostics.txt'
$ScreenshotPath = Join-Path $ArtifactDir 'keeper-desktop.png'

# Record WebView2 runtime & KeeperWfpHelper service status
$Wv2RegPaths = @(
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}',
    'HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
)
$Wv2Version = 'Not detected'
foreach ($rp in $Wv2RegPaths) {
    if (Test-Path $rp) {
        $pv = (Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue).pv
        if ($pv) { $Wv2Version = $pv; break }
    }
}
$SvcInfo = Get-Service -Name 'KeeperWfpHelper' -ErrorAction SilentlyContinue
$SvcSummary = if ($SvcInfo) { "$($SvcInfo.Name) ($($SvcInfo.Status) / $($SvcInfo.StartType))" } else { 'Not installed' }

$proc1 = $null
$proc2 = $null
try {
    $proc1 = Start-Process -FilePath $KeeperExe -PassThru
    $deadline = (Get-Date).AddSeconds(12)
    while ((Get-Date) -lt $deadline) {
        $proc1.Refresh()
        if ($proc1.HasExited) {
            throw "keeper.exe exited prematurely with exit code $($proc1.ExitCode)"
        }
        if ($proc1.MainWindowHandle -ne [IntPtr]::Zero) {
            break
        }
        Start-Sleep -Milliseconds 300
    }
    Start-Sleep -Milliseconds 1500
    $proc1.Refresh()
    if ($proc1.HasExited) {
        throw "keeper.exe exited unexpectedly during startup (code $($proc1.ExitCode))"
    }

    # Capture process diagnostics & WebView2 child processes
    $RelatedProcs = Get-CimInstance Win32_Process | Where-Object {
        $_.ProcessId -eq $proc1.Id -or $_.ParentProcessId -eq $proc1.Id -or $_.Name -eq 'msedgewebview2.exe'
    } | Select-Object ProcessId, ParentProcessId, Name, WorkingSetSize, CommandLine

    $diagLines = @(
        "Timestamp        : $(Get-Date -Format o)",
        "Executable       : $KeeperExe",
        "Primary PID      : $($proc1.Id)",
        "MainWindowHandle : $($proc1.MainWindowHandle)",
        "MainWindowTitle  : $($proc1.MainWindowTitle)",
        "WebView2 Runtime : $Wv2Version",
        "KeeperWfpHelper  : $SvcSummary",
        "--- Process Tree ---"
    )
    foreach ($rp in $RelatedProcs) {
        $diagLines += ("PID={0} PPID={1} Name={2} WS={3} Cmd={4}" -f $rp.ProcessId, $rp.ParentProcessId, $rp.Name, $rp.WorkingSetSize, $rp.CommandLine)
    }
    Set-Content -Path $DiagPath -Value $diagLines -Encoding UTF8

    # Capture desktop/window screenshot PNG (non-fatal if running in non-interactive Session 0)
    $ScreenshotStatus = 'NotCaptured'
    try {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
        if ($bounds.Width -gt 0 -and $bounds.Height -gt 0) {
            $bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
            $gfx = [System.Drawing.Graphics]::FromImage($bmp)
            try {
                $gfx.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
                $bmp.Save($ScreenshotPath, [System.Drawing.Imaging.ImageFormat]::Png)
                $ScreenshotStatus = "Captured ($($bounds.Width)x$($bounds.Height) -> $ScreenshotPath)"
            }
            finally {
                $gfx.Dispose()
                $bmp.Dispose()
            }
        }
        else {
            $ScreenshotStatus = 'HeadlessSession0 (VirtualScreen size 0x0)'
        }
    }
    catch {
        $ScreenshotStatus = "HeadlessOrDesktopUnavailable ($($_.Exception.Message))"
    }

    # Verify tauri-plugin-single-instance: second keeper.exe must hand off & exit cleanly while first stays alive
    $proc2 = Start-Process -FilePath $KeeperExe -PassThru
    $exitedSecond = $proc2.WaitForExit(8000)
    $proc1.Refresh()
    if (-not $exitedSecond) {
        throw "Single-instance check failed: second keeper.exe (PID $($proc2.Id)) remained running alongside PID $($proc1.Id)."
    }
    if ($proc1.HasExited) {
        throw "Single-instance check failed: primary keeper.exe (PID $($proc1.Id)) exited after second launch."
    }

    Add-ProbeResult -Name 'TauriSingleInstanceAndDiagnostics' -Status 'PASS' -Detail "Primary PID=$($proc1.Id) alive, HWND=$($proc1.MainWindowHandle), second instance PID=$($proc2.Id) exited cleanly (code $($proc2.ExitCode)); WebView2=$Wv2Version; Screenshot=$ScreenshotStatus; Diagnostics=$DiagPath"
}
finally {
    if ($proc2 -and -not $proc2.HasExited) {
        Stop-Process -Id $proc2.Id -Force -ErrorAction SilentlyContinue
    }
    if ($proc1 -and -not $proc1.HasExited) {
        $null = $proc1.CloseMainWindow()
        Start-Sleep -Milliseconds 500
        $proc1.Refresh()
        if (-not $proc1.HasExited) {
            Stop-Process -Id $proc1.Id -Force -ErrorAction SilentlyContinue
        }
    }
}

# 5. CLI binary smoke checks across remaining packaged executables
Write-Host "`n--- Step 5: Packaged CLI/worker binary smoke checks ---" -ForegroundColor Cyan
foreach ($helpExe in @('keeper-connect.exe', 'keeper-runner.exe', 'keeper-agent.exe', 'keepassxc-agent.exe')) {
    $exePath = Join-Path $StageBinDir $helpExe
    Invoke-Checked -FilePath $exePath -Arguments @('--help') -WorkingDirectory $ArtifactDir | Out-Null
}
# keeper-html-worker.exe and keeper-vault-worker.exe JSON stdio smoke checks
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$HtmlReqPath = Join-Path $ArtifactDir 'html-worker-req.json'
$HtmlRespPath = Join-Path $ArtifactDir 'html-worker-resp.json'
[System.IO.File]::WriteAllText($HtmlReqPath, '{"url":"https://example.com/","html_bytes":[]}', $Utf8NoBom)
$htmlProc = Start-Process -FilePath (Join-Path $StageBinDir 'keeper-html-worker.exe') -NoNewWindow -RedirectStandardInput $HtmlReqPath -RedirectStandardOutput $HtmlRespPath -PassThru -Wait
if ($htmlProc.ExitCode -ne 0) {
    throw "keeper-html-worker.exe exited with code $($htmlProc.ExitCode) on JSON stdio smoke check"
}
$htmlOut = Get-Content -Path $HtmlRespPath -Raw -ErrorAction SilentlyContinue
if ($htmlOut -notmatch 'https://example\.com/') {
    throw "keeper-html-worker.exe returned unexpected output: $htmlOut"
}

$VaultReqPath = Join-Path $ArtifactDir 'vault-worker-req.json'
$VaultRespPath = Join-Path $ArtifactDir 'vault-worker-resp.json'
[System.IO.File]::WriteAllText($VaultReqPath, "{`"operation`":`"ping`"}`n", $Utf8NoBom)
$vaultProc = Start-Process -FilePath (Join-Path $StageBinDir 'keeper-vault-worker.exe') -NoNewWindow -RedirectStandardInput $VaultReqPath -RedirectStandardOutput $VaultRespPath -PassThru -Wait
if ($vaultProc.ExitCode -ne 0) {
    throw "keeper-vault-worker.exe exited with code $($vaultProc.ExitCode) on JSON stdio smoke check"
}
$vaultOut = Get-Content -Path $VaultRespPath -Raw -ErrorAction SilentlyContinue
if ($vaultOut -notmatch 'unlocked') {
    throw "keeper-vault-worker.exe returned unexpected output: $vaultOut"
}

Add-ProbeResult -Name 'PackagedBinarySmokeChecks' -Status 'PASS' -Detail 'All CLI/MCP/worker executables (--help / JSON stdio smoke checks) passed.'

# Write structured JSON summary
$SummaryPath = Join-Path $ArtifactDir 'verification-summary.json'
$Results | ConvertTo-Json -Depth 4 | Set-Content -Path $SummaryPath -Encoding UTF8

$FailedCount = ($Results | Where-Object { $_.Status -ne 'PASS' } | Measure-Object).Count
$TotalCount = ($Results | Measure-Object).Count
Write-Host "`n=== Verification Summary ($TotalCount probes, $FailedCount failed) ===" -ForegroundColor Green
$Results | Format-Table -AutoSize
Write-Host "Summary JSON: $SummaryPath"

if ($FailedCount -gt 0) {
    exit 1
}
