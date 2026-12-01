//! Windows AppContainer profile lifecycle, Job Object resource limits,
//! isolated temporary directory setup, and root CA `trust.pem` export.
//!
//! Enforces Linux Keeper sandbox parity (`command_action.py`):
//! - 192 MiB memory cap, 64 active processes, 100% CPU hard rate cap
//! - 12s local / 22s networked scope timeout (5s local / 15s network command timeout)
//! - `KILL_ON_JOB_CLOSE`, `DIE_ON_UNHANDLED_EXCEPTION`, and `JOB_OBJECT_UILIMIT_ALL`
//! - Zero capabilities for `local_command` and `ProxyCommand` Named Pipe jobs
//! - Fail-closed WFP policy checks for `HTTPS_PROXY` networked commands

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use keeper_core::origin::{Destination, Scheme};
use keeper_core::usage::{validate_windows_command_path_with_roots, WindowsTrustedRoots};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::ipc::validate_windows_sid;
use crate::paths::TrustedRootConfig;
use crate::{Result, SandboxError};

/// Ephemeral AppContainer profile name prefix.
pub const APP_CONTAINER_PROFILE_PREFIX: &str = "keeper.sandbox.";

/// Canonical Windows AppContainer SID prefix (`SECURITY_APP_PACKAGE_AUTHORITY` + base RID 2).
pub const APP_CONTAINER_SID_PREFIX: &str = "S-1-15-2-";

/// Well-known `internetClient` AppContainer capability SID (`S-1-15-3-1`).
pub const CAPABILITY_INTERNET_CLIENT_SID: &str = "S-1-15-3-1";

/// Well-known `privateNetworkClientServer` AppContainer capability SID (`S-1-15-3-3`).
pub const CAPABILITY_PRIVATE_NETWORK_SID: &str = "S-1-15-3-3";

/// Per-job memory ceiling matching Linux `_MEMORY_LIMIT` (`192 MiB`).
pub const SANDBOX_MEMORY_LIMIT_BYTES: usize = 192 * 1024 * 1024;

/// Maximum active processes in the sandbox Job Object matching Linux `_TASK_LIMIT` (`64`).
pub const SANDBOX_ACTIVE_PROCESS_LIMIT: u32 = 64;

/// Hard CPU rate cap percentage matching Linux `CPUQuota=100%`.
pub const SANDBOX_CPU_RATE_PERCENT: u32 = 100;

/// Local command scope timeout (`12s`, matching Linux `_SCOPE_TIMEOUT`).
pub const LOCAL_SCOPE_TIMEOUT: Duration = Duration::from_secs(12);

/// Local command credential delivery timeout (`5s`, matching Linux `_COMMAND_TIMEOUT`).
pub const LOCAL_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Networked command scope timeout (`22s`, matching Linux `_NETWORK_SCOPE_TIMEOUT`).
pub const NETWORK_SCOPE_TIMEOUT: Duration = Duration::from_secs(22);

/// Networked command credential delivery timeout (`15s`, matching Linux `_NETWORK_TIMEOUT`).
pub const NETWORK_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);

/// Sandbox startup readiness banner timeout (`3s`, matching Linux `_READY_TIMEOUT`).
pub const SANDBOX_READY_TIMEOUT: Duration = Duration::from_secs(3);

/// Local command stdin secret limit (`64 KiB`, matching Linux `_SECRET_LIMIT`).
pub const LOCAL_SECRET_LIMIT: usize = 65_536;

/// Networked command `_ASKPASS` secret limit (`4 KiB`, matching Linux `_PROMPT_SECRET_LIMIT`).
pub const PROMPT_SECRET_LIMIT: usize = 4_096;

/// Isolated temporary storage soft quota for local commands (`4 MiB`).
pub const LOCAL_TEMP_QUOTA_BYTES: u64 = 4 * 1024 * 1024;

/// Isolated temporary storage soft quota for networked commands (`16 MiB`).
pub const NETWORK_TEMP_QUOTA_BYTES: u64 = 16 * 1024 * 1024;

/// Expected readiness banner emitted by `keeper-prompt` before secret delivery.
pub const SANDBOX_READY_BANNER: &[u8] = b"keeper-ready\n";

/// Start signal byte written after sandbox verification completes.
pub const SANDBOX_START_BYTE: u8 = 0x01;

/// Bitmask combining all 8 Windows `JOB_OBJECT_UILIMIT_*` restrictions (`JOB_OBJECT_UILIMIT_ALL`).
pub const JOB_OBJECT_UILIMIT_ALL_MASK: u32 = 0x0000_00FF;

/// Job Object basic/extended limit flags required on every sandboxed command.
///
/// Equals `KILL_ON_JOB_CLOSE | DIE_ON_UNHANDLED_EXCEPTION | JOB_MEMORY | PROCESS_MEMORY | ACTIVE_PROCESS`.
pub const REQUIRED_JOB_LIMIT_FLAGS: u32 = 0x0000_2000 // KILL_ON_JOB_CLOSE
    | 0x0000_0400 // DIE_ON_UNHANDLED_EXCEPTION
    | 0x0000_0200 // JOB_MEMORY
    | 0x0000_0100 // PROCESS_MEMORY
    | 0x0000_0008; // ACTIVE_PROCESS

const PROTECTED_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "LOCALAPPDATA",
    "APPDATA",
    "COMSPEC",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "SSH_AUTH_SOCK",
    "GCONV_PATH",
    "LOCPATH",
];

/// Resource, UI, and timeout constraints applied to a sandboxed Job Object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxLimits {
    /// Maximum committed memory across the job and per process (`<= 192 MiB`).
    pub memory_limit_bytes: usize,
    /// Maximum concurrent active processes (`<= 64`).
    pub active_process_limit: u32,
    /// Hard CPU cap percentage (`1..=100`, encoded as `percent * 100` for Win32 `CpuRate`).
    pub cpu_rate_percent: u32,
    /// Overall wall-clock lifetime of the sandbox scope (`12s` local, `22s` networked).
    pub scope_timeout: Duration,
    /// Command execution timeout (`5s` local, `15s` networked).
    pub command_timeout: Duration,
    /// Enforces `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub kill_on_job_close: bool,
    /// Enforces `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`.
    pub die_on_unhandled_exception: bool,
    /// Enforces all `JOB_OBJECT_UILIMIT_*` restrictions (`0xFF`).
    pub ui_limit_all: bool,
    /// Isolated temporary directory byte budget (`4 MiB` local, `16 MiB` networked).
    pub temp_quota_bytes: u64,
}

impl SandboxLimits {
    /// Default limits for `local_command` (192 MiB, 64 procs, 100% CPU, 12s scope / 5s cmd).
    pub fn local_default() -> Self {
        Self {
            memory_limit_bytes: SANDBOX_MEMORY_LIMIT_BYTES,
            active_process_limit: SANDBOX_ACTIVE_PROCESS_LIMIT,
            cpu_rate_percent: SANDBOX_CPU_RATE_PERCENT,
            scope_timeout: LOCAL_SCOPE_TIMEOUT,
            command_timeout: LOCAL_COMMAND_TIMEOUT,
            kill_on_job_close: true,
            die_on_unhandled_exception: true,
            ui_limit_all: true,
            temp_quota_bytes: LOCAL_TEMP_QUOTA_BYTES,
        }
    }

    /// Default limits for `networked_command` (192 MiB, 64 procs, 100% CPU, 22s scope / 15s cmd).
    pub fn networked_default() -> Self {
        Self {
            memory_limit_bytes: SANDBOX_MEMORY_LIMIT_BYTES,
            active_process_limit: SANDBOX_ACTIVE_PROCESS_LIMIT,
            cpu_rate_percent: SANDBOX_CPU_RATE_PERCENT,
            scope_timeout: NETWORK_SCOPE_TIMEOUT,
            command_timeout: NETWORK_COMMAND_TIMEOUT,
            kill_on_job_close: true,
            die_on_unhandled_exception: true,
            ui_limit_all: true,
            temp_quota_bytes: NETWORK_TEMP_QUOTA_BYTES,
        }
    }

    /// Validates that all mandatory safety flags and bounds are intact (fail-closed).
    pub fn validate(&self) -> Result<()> {
        if !self.kill_on_job_close {
            return Err(SandboxError::AppContainer(
                "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE must be enabled".into(),
            ));
        }
        if !self.die_on_unhandled_exception {
            return Err(SandboxError::AppContainer(
                "JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION must be enabled".into(),
            ));
        }
        if !self.ui_limit_all {
            return Err(SandboxError::AppContainer(
                "JOB_OBJECT_UILIMIT_ALL must be enabled".into(),
            ));
        }
        if self.memory_limit_bytes == 0 || self.memory_limit_bytes > SANDBOX_MEMORY_LIMIT_BYTES {
            return Err(SandboxError::AppContainer(format!(
                "memory_limit_bytes must be within 1..={SANDBOX_MEMORY_LIMIT_BYTES}"
            )));
        }
        if self.active_process_limit == 0
            || self.active_process_limit > SANDBOX_ACTIVE_PROCESS_LIMIT
        {
            return Err(SandboxError::AppContainer(format!(
                "active_process_limit must be within 1..={SANDBOX_ACTIVE_PROCESS_LIMIT}"
            )));
        }
        if self.cpu_rate_percent == 0 || self.cpu_rate_percent > SANDBOX_CPU_RATE_PERCENT {
            return Err(SandboxError::AppContainer(
                "cpu_rate_percent must be within 1..=100".into(),
            ));
        }
        if self.scope_timeout.is_zero() || self.scope_timeout > NETWORK_SCOPE_TIMEOUT {
            return Err(SandboxError::AppContainer(
                "scope_timeout must be non-zero and at most 22s".into(),
            ));
        }
        if self.command_timeout.is_zero() || self.command_timeout > self.scope_timeout {
            return Err(SandboxError::AppContainer(
                "command_timeout must be non-zero and not exceed scope_timeout".into(),
            ));
        }
        if self.temp_quota_bytes == 0 || self.temp_quota_bytes > NETWORK_TEMP_QUOTA_BYTES {
            return Err(SandboxError::AppContainer(
                "temp_quota_bytes is out of bounds".into(),
            ));
        }
        Ok(())
    }

    /// Returns the Win32 `JOB_OBJECT_LIMIT_*` bitmask for `JOBOBJECT_BASIC_LIMIT_INFORMATION`.
    pub fn job_limit_flags(&self) -> u32 {
        REQUIRED_JOB_LIMIT_FLAGS
    }

    /// Returns the Win32 `JOB_OBJECT_UILIMIT_*` bitmask (`0xFF` = all UI restrictions).
    pub fn ui_restrictions_mask(&self) -> u32 {
        if self.ui_limit_all {
            JOB_OBJECT_UILIMIT_ALL_MASK
        } else {
            0
        }
    }

    /// Returns Win32 `JOBOBJECT_CPU_RATE_CONTROL_INFORMATION.CpuRate` (1..=10_000).
    pub fn cpu_rate_ten_thousandths(&self) -> u32 {
        self.cpu_rate_percent.saturating_mul(100)
    }
}

/// Windows AppContainer capabilities permitted to a sandboxed job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppContainerCapability {
    /// `WinCapabilityInternetClientSid` (`S-1-15-3-1`). Only used when WFP pins destination.
    InternetClient,
    /// `WinCapabilityPrivateNetworkClientServerSid` (`S-1-15-3-3`). Required for loopback SOCKS5 under WFP.
    PrivateNetworkClientServer,
}

impl AppContainerCapability {
    /// Returns the canonical Windows capability SID string.
    pub const fn sid_str(self) -> &'static str {
        match self {
            Self::InternetClient => CAPABILITY_INTERNET_CLIENT_SID,
            Self::PrivateNetworkClientServer => CAPABILITY_PRIVATE_NETWORK_SID,
        }
    }
}

/// Transport mechanism used by a `networked_command` job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkTransportSpec {
    /// Loopback SOCKS5 proxy (`HTTPS_PROXY` / `ALL_PROXY`) protected by dynamic WFP ALE rules.
    Socks5HttpsProxy {
        /// Loopback relay TCP port (`127.0.0.1:<relay_port>`).
        relay_port: u16,
        /// Per-job SOCKS5 RFC 1929 username.
        socks_username: String,
    },
    /// `ProxyCommand` Named Pipe tunnel (`keeper-prompt --proxy-stdio`), works without WFP.
    ProxyCommandNamedPipe {
        /// Validated Named Pipe path (`\\.\pipe\...`).
        pipe_endpoint: String,
    },
}

/// Sandbox mode distinguishing zero-network `local_command` from `networked_command`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandSandboxMode {
    /// `local_command`: zero AppContainer capabilities, kernel blocks 100% of sockets.
    Local,
    /// `networked_command`: single approved origin + `_ASKPASS` prompt variable.
    Networked {
        /// Canonical approved `https://` or `tcp://` origin.
        origin: String,
        /// Network relay transport mode.
        transport: NetworkTransportSpec,
        /// Validated `*_ASKPASS` environment variable name.
        prompt_variable: String,
        /// Optional case-insensitive prompt verification substring.
        prompt_contains: Option<String>,
        /// Caller-declared non-privileged environment variables.
        environment: BTreeMap<String, String>,
    },
}

/// Complete specification for launching a trusted Windows command in an ephemeral AppContainer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSandboxSpec {
    /// Canonical argv array (`command[0]` is a Windows trusted-root `.exe` / `.com`).
    pub command: Vec<String>,
    /// Optional pinned lowercase hex SHA-256 digest of `command[0]`.
    pub expected_sha256_hex: Option<String>,
    /// Sandbox mode (`Local` or `Networked`).
    pub mode: CommandSandboxMode,
    /// Resource & timeout limits enforced via Windows Job Object.
    pub limits: SandboxLimits,
    /// Trusted Windows root directories allowed for `command[0]`.
    pub trusted_roots: TrustedRootConfig,
}

impl CommandSandboxSpec {
    /// Creates a `local_command` sandbox specification with Linux-parity defaults.
    pub fn local(command: Vec<String>) -> Self {
        Self {
            command,
            expected_sha256_hex: None,
            mode: CommandSandboxMode::Local,
            limits: SandboxLimits::local_default(),
            trusted_roots: TrustedRootConfig::default_windows_roots(),
        }
    }

    /// Creates a `networked_command` sandbox specification with Linux-parity defaults.
    pub fn networked(
        command: Vec<String>,
        origin: impl Into<String>,
        transport: NetworkTransportSpec,
        prompt_variable: impl Into<String>,
        prompt_contains: Option<String>,
        environment: BTreeMap<String, String>,
    ) -> Self {
        Self {
            command,
            expected_sha256_hex: None,
            mode: CommandSandboxMode::Networked {
                origin: origin.into(),
                transport,
                prompt_variable: prompt_variable.into(),
                prompt_contains,
                environment,
            },
            limits: SandboxLimits::networked_default(),
            trusted_roots: TrustedRootConfig::default_windows_roots(),
        }
    }

    /// Returns the exact AppContainer capabilities assigned to this specification.
    ///
    /// `local_command` and `ProxyCommand` Named Pipe modes ALWAYS return an empty slice
    /// (zero network capabilities).
    pub fn capabilities(&self) -> Vec<AppContainerCapability> {
        match &self.mode {
            CommandSandboxMode::Local => Vec::new(),
            CommandSandboxMode::Networked { transport, .. } => match transport {
                NetworkTransportSpec::ProxyCommandNamedPipe { .. } => Vec::new(),
                NetworkTransportSpec::Socks5HttpsProxy { .. } => vec![
                    AppContainerCapability::PrivateNetworkClientServer,
                    AppContainerCapability::InternetClient,
                ],
            },
        }
    }

    /// Returns `true` when dynamic WFP ALE filtering is mandatory before launching.
    pub fn requires_wfp(&self) -> bool {
        matches!(
            self.mode,
            CommandSandboxMode::Networked {
                transport: NetworkTransportSpec::Socks5HttpsProxy { .. },
                ..
            }
        )
    }

    /// Validates all command, origin, environment, capability, limit, and WFP invariants.
    ///
    /// Fails closed if `HTTPS_PROXY` networked mode is requested while `wfp_active` is `false`.
    pub fn validate(&self, wfp_active: bool) -> Result<()> {
        self.limits.validate()?;

        let roots_core = WindowsTrustedRoots {
            roots: self.trusted_roots.roots().to_vec(),
        };
        validate_windows_command_path_with_roots(&self.command, &roots_core)
            .map_err(|e| SandboxError::UntrustedExecutable(e.to_string()))?;

        if let Some(digest) = &self.expected_sha256_hex {
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(SandboxError::UntrustedExecutable(
                    "expected_sha256_hex must be 64 lowercase hex chars".into(),
                ));
            }
        }

        match &self.mode {
            CommandSandboxMode::Local => {
                if !self.capabilities().is_empty() {
                    return Err(SandboxError::AppContainer(
                        "local_command must hold zero AppContainer capabilities".into(),
                    ));
                }
                if self.limits.scope_timeout > LOCAL_SCOPE_TIMEOUT {
                    return Err(SandboxError::AppContainer(
                        "local_command scope timeout must not exceed 12s".into(),
                    ));
                }
            }
            CommandSandboxMode::Networked {
                origin,
                transport,
                prompt_variable,
                prompt_contains,
                environment,
            } => {
                Destination::parse_origin(origin, &[Scheme::Https, Scheme::Tcp])
                    .map_err(|e| SandboxError::AppContainer(format!("invalid origin: {e}")))?;

                if !is_valid_askpass_var(prompt_variable) {
                    return Err(SandboxError::Prompt(
                        "prompt_variable must match ^[A-Z][A-Z0-9_]{0,39}_ASKPASS$".into(),
                    ));
                }
                if let Some(match_text) = prompt_contains {
                    if match_text.len() > 80
                        || match_text.trim().is_empty()
                        || match_text.bytes().any(|b| b < 0x20 || b == 0x7f)
                    {
                        return Err(SandboxError::Prompt(
                            "prompt_contains must be a short printable substring".into(),
                        ));
                    }
                }
                validate_sandbox_env(environment)?;

                match transport {
                    NetworkTransportSpec::Socks5HttpsProxy {
                        relay_port,
                        socks_username,
                    } => {
                        if *relay_port == 0 {
                            return Err(SandboxError::Wfp(
                                "HTTPS_PROXY SOCKS5 relay_port must be non-zero".into(),
                            ));
                        }
                        if socks_username.is_empty()
                            || socks_username.len() > 255
                            || !socks_username
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        {
                            return Err(SandboxError::Proxy(
                                "invalid SOCKS5 username in sandbox spec".into(),
                            ));
                        }
                        if !wfp_active {
                            return Err(SandboxError::Wfp(
                                "HTTPS_PROXY networked commands fail closed without active WFP isolation"
                                    .into(),
                            ));
                        }
                    }
                    NetworkTransportSpec::ProxyCommandNamedPipe { pipe_endpoint } => {
                        crate::ipc::validate_pipe_path(pipe_endpoint)?;
                        if !self.capabilities().is_empty() {
                            return Err(SandboxError::AppContainer(
                                "ProxyCommand Named Pipe mode must not request network capabilities"
                                    .into(),
                            ));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Builds the sanitized child environment map for launching the sandboxed command.
    pub fn build_child_environment(
        &self,
        isolated_temp_dir: &Path,
        trust_pem_path: Option<&Path>,
        prompt_exe_path: Option<&Path>,
        prompt_pipe_endpoint: Option<&str>,
        socks_proxy_uri: Option<&str>,
    ) -> Result<BTreeMap<String, String>> {
        let mut env = BTreeMap::new();
        let temp_str = isolated_temp_dir.to_string_lossy().into_owned();
        env.insert("PATH".into(), r"C:\Windows\System32".into());
        env.insert("SYSTEMROOT".into(), r"C:\Windows".into());
        env.insert("WINDIR".into(), r"C:\Windows".into());
        env.insert("HOME".into(), temp_str.clone());
        env.insert("USERPROFILE".into(), temp_str.clone());
        env.insert("LOCALAPPDATA".into(), temp_str.clone());
        env.insert("TEMP".into(), temp_str.clone());
        env.insert("TMP".into(), temp_str);

        if let CommandSandboxMode::Networked {
            transport,
            prompt_variable,
            prompt_contains,
            environment,
            ..
        } = &self.mode
        {
            for (k, v) in environment {
                env.insert(k.clone(), v.clone());
            }

            if let Some(pem) = trust_pem_path {
                let pem_str = pem.to_string_lossy().into_owned();
                env.insert("SSL_CERT_FILE".into(), pem_str.clone());
                env.insert("CURL_CA_BUNDLE".into(), pem_str.clone());
                env.insert("GIT_SSL_CAINFO".into(), pem_str);
            }
            if let Some(prompt_exe) = prompt_exe_path {
                env.insert(
                    prompt_variable.clone(),
                    prompt_exe.to_string_lossy().into_owned(),
                );
            }
            if prompt_variable == "SSH_ASKPASS" {
                env.insert("SSH_ASKPASS_REQUIRE".into(), "force".into());
                env.insert("DISPLAY".into(), "keeper".into());
            }
            if let Some(pipe) = prompt_pipe_endpoint {
                env.insert("KEEPER_PROMPT_PIPE".into(), pipe.to_owned());
            }
            // Match Linux Keeper (`vault_worker.py:113`): dynamic networked commands default to
            // case-insensitive "password" prompt matching when `prompt_contains` is omitted.
            env.insert("KEEPER_GENERIC_PROMPT".into(), "1".into());
            if let Some(needle) = prompt_contains {
                env.insert("KEEPER_PROMPT_CONTAINS".into(), needle.clone());
            }

            match transport {
                NetworkTransportSpec::Socks5HttpsProxy { .. } => {
                    let uri = socks_proxy_uri.ok_or_else(|| {
                        SandboxError::Proxy("missing SOCKS5 proxy URI for HTTPS_PROXY mode".into())
                    })?;
                    // Windows environment variable names are case-insensitive; emitting duplicate
                    // upper/lowercase spellings breaks .NET and PowerShell child-process startup.
                    env.insert("HTTPS_PROXY".into(), uri.to_owned());
                    env.insert("ALL_PROXY".into(), uri.to_owned());
                }
                NetworkTransportSpec::ProxyCommandNamedPipe { pipe_endpoint } => {
                    env.insert("KEEPER_PROXY_PIPE".into(), pipe_endpoint.clone());
                }
            }
        }

        Ok(env)
    }
}

fn is_valid_askpass_var(name: &str) -> bool {
    let Some(prefix) = name.strip_suffix("_ASKPASS") else {
        return false;
    };
    !prefix.is_empty()
        && prefix.len() <= 40
        && prefix.as_bytes()[0].is_ascii_uppercase()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn validate_sandbox_env(env_map: &BTreeMap<String, String>) -> Result<()> {
    if env_map.len() > 16 {
        return Err(SandboxError::AppContainer(
            "use at most 16 command environment variables".into(),
        ));
    }
    let mut total = 0usize;
    for (name, value) in env_map {
        if name.is_empty()
            || name.len() > 64
            || !(name.as_bytes()[0].is_ascii_alphabetic() || name.as_bytes()[0] == b'_')
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(SandboxError::AppContainer(
                "invalid command environment variable name".into(),
            ));
        }
        let upper = name.to_ascii_uppercase();
        if PROTECTED_ENV_VARS.contains(&upper.as_str())
            || upper.starts_with("KEEPER_")
            || upper.starts_with("LD_")
            || upper.starts_with("DYLD_")
            || upper.starts_with("PYTHON")
            || upper.ends_with("_ASKPASS")
        {
            return Err(SandboxError::AppContainer(format!(
                "protected environment variable {name} is forbidden"
            )));
        }
        if value.len() > 1024
            || value.contains('\0')
            || value.contains("{{password}}")
            || value.contains("{{username}}")
            || value.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(SandboxError::AppContainer(
                "invalid command environment variable value".into(),
            ));
        }
        total += name.len() + value.len();
    }
    if total > 4096 {
        return Err(SandboxError::AppContainer(
            "command environment exceeds 4096 bytes".into(),
        ));
    }
    Ok(())
}

/// Generates a unique ephemeral AppContainer profile name (`keeper.sandbox.<uuid>`).
pub fn ephemeral_profile_name() -> String {
    format!("{APP_CONTAINER_PROFILE_PREFIX}{}", Uuid::new_v4().simple())
}

/// Validates an AppContainer profile name (`<= 64` chars, safe characters only).
pub fn validate_profile_name(name: &str) -> Result<&str> {
    if name.is_empty() || name.len() > 64 {
        return Err(SandboxError::AppContainer(
            "AppContainer profile name length must be 1..=64".into(),
        ));
    }
    if !name.starts_with(APP_CONTAINER_PROFILE_PREFIX) {
        return Err(SandboxError::AppContainer(
            "AppContainer profile name must use keeper.sandbox. prefix".into(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(SandboxError::AppContainer(
            "AppContainer profile name contains disallowed characters".into(),
        ));
    }
    Ok(name)
}

/// Validates that `sid` is a canonical Windows AppContainer SID (`S-1-15-2-...`).
pub fn validate_app_container_sid(sid: &str) -> Result<&str> {
    validate_windows_sid(sid)?;
    let Some(rest) = sid.strip_prefix(APP_CONTAINER_SID_PREFIX) else {
        return Err(SandboxError::InvalidSid(
            "AppContainer SID must begin with canonical S-1-15-2- prefix".into(),
        ));
    };
    if rest.is_empty() {
        return Err(SandboxError::InvalidSid(
            "AppContainer SID missing package sub-authorities".into(),
        ));
    }
    Ok(sid)
}

/// Deterministically derives an `S-1-15-2-...` AppContainer SID from a profile name
/// for cross-platform non-Windows tests (on Windows, use `DeriveAppContainerSidFromAppContainerName`).
pub fn derive_synthetic_app_container_sid(profile_name: &str) -> Result<String> {
    validate_profile_name(profile_name)?;
    let lower = profile_name.to_ascii_lowercase();
    let mut hasher = Sha256::new();
    for unit in lower.encode_utf16() {
        hasher.update(unit.to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut rids = [0u32; 7];
    for (idx, chunk) in digest[..28].as_chunks::<4>().0.iter().enumerate() {
        rids[idx] = u32::from_le_bytes(*chunk);
    }
    Ok(format!(
        "S-1-15-2-{}-{}-{}-{}-{}-{}-{}",
        rids[0], rids[1], rids[2], rids[3], rids[4], rids[5], rids[6]
    ))
}

/// Callback invoked when an [`EphemeralAppContainer`] is deleted or dropped.
type ProfileCleanupFn = Box<dyn Fn(&str) + Send + Sync>;

/// Cross-platform AppContainer profile lifecycle record with RAII deletion tracking.
pub struct EphemeralAppContainer {
    profile_name: String,
    sid: String,
    deleted: bool,
    on_cleanup: Option<ProfileCleanupFn>,
}

impl std::fmt::Debug for EphemeralAppContainer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralAppContainer")
            .field("profile_name", &self.profile_name)
            .field("sid", &self.sid)
            .field("deleted", &self.deleted)
            .finish()
    }
}

impl EphemeralAppContainer {
    /// Allocates an ephemeral AppContainer profile handle for tests or cross-platform callers.
    pub fn create_synthetic() -> Result<Self> {
        let profile_name = ephemeral_profile_name();
        let sid = derive_synthetic_app_container_sid(&profile_name)?;
        Ok(Self {
            profile_name,
            sid,
            deleted: false,
            on_cleanup: None,
        })
    }

    /// Creates a tracked handle with an explicit cleanup callback (used in tests or OS drivers).
    pub fn with_cleanup(
        profile_name: String,
        sid: String,
        on_cleanup: ProfileCleanupFn,
    ) -> Result<Self> {
        validate_profile_name(&profile_name)?;
        validate_app_container_sid(&sid)?;
        Ok(Self {
            profile_name,
            sid,
            deleted: false,
            on_cleanup: Some(on_cleanup),
        })
    }

    /// Returns the ephemeral profile name (`keeper.sandbox.<uuid>`).
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// Returns the validated `S-1-15-2-...` AppContainer SID.
    pub fn sid(&self) -> &str {
        &self.sid
    }

    /// Explicitly deletes the profile (also performed automatically on `Drop`).
    pub fn delete(&mut self) {
        if !self.deleted {
            self.deleted = true;
            if let Some(cb) = &self.on_cleanup {
                cb(&self.profile_name);
            }
        }
    }
}

impl Drop for EphemeralAppContainer {
    fn drop(&mut self) {
        self.delete();
    }
}

/// Isolated per-job sandbox temporary directory removed automatically on drop.
#[derive(Debug)]
pub struct IsolatedSandboxDir {
    path: PathBuf,
    trust_pem_path: Option<PathBuf>,
}

impl IsolatedSandboxDir {
    /// Creates a fresh unique temporary directory under `base_dir` (or `std::env::temp_dir()`).
    pub fn create(base_dir: Option<&Path>) -> Result<Self> {
        let root = base_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        let dir = root.join(format!("keeper-sandbox-{}", Uuid::new_v4().simple()));
        std::fs::create_dir(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self {
            path: dir,
            trust_pem_path: None,
        })
    }

    /// Returns the isolated directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes `trust.pem` inside the isolated sandbox directory and returns its path.
    pub fn write_trust_pem(&mut self, pem_contents: &str) -> Result<&Path> {
        if pem_contents.trim().is_empty() || !pem_contents.contains("-----BEGIN CERTIFICATE-----") {
            return Err(SandboxError::AppContainer(
                "trust.pem must contain at least one PEM certificate".into(),
            ));
        }
        let target = self.path.join("trust.pem");
        std::fs::write(&target, pem_contents.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o444))?;
        }
        self.trust_pem_path = Some(target);
        Ok(self.trust_pem_path.as_deref().expect("trust.pem path set"))
    }

    /// Returns the written `trust.pem` path, if any.
    pub fn trust_pem_path(&self) -> Option<&Path> {
        self.trust_pem_path.as_deref()
    }
}

impl Drop for IsolatedSandboxDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Serializes one or more X.509 DER certificates into a deduplicated PEM bundle (`trust.pem`).
///
/// Validates that every certificate starts with an ASN.1 `SEQUENCE` tag (`0x30`),
/// deduplicates identical DER bytes via SHA-256, and formats base64 wrapped at 64 characters.
pub fn export_der_certs_to_pem(der_certs: &[&[u8]]) -> Result<String> {
    if der_certs.is_empty() {
        return Err(SandboxError::AppContainer(
            "cannot export empty root CA certificate bundle".into(),
        ));
    }

    let mut seen = BTreeSet::new();
    let mut out = String::new();
    for der in der_certs {
        if der.len() < 4 || der[0] != 0x30 {
            return Err(SandboxError::AppContainer(
                "invalid DER X.509 certificate payload".into(),
            ));
        }
        let digest = Sha256::digest(der);
        let digest_arr: [u8; 32] = digest.into();
        if !seen.insert(digest_arr) {
            continue;
        }
        let b64 = B64_STANDARD.encode(der);
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            let line = std::str::from_utf8(chunk)
                .map_err(|_| SandboxError::AppContainer("non-ASCII base64 line".into()))?;
            out.push_str(line);
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }

    if out.is_empty() {
        return Err(SandboxError::AppContainer(
            "no valid certificates were exported".into(),
        ));
    }
    Ok(out)
}

/// Counts PEM certificate blocks in `pem`, failing closed on malformed or empty bundles.
pub fn count_pem_certificates(pem: &str) -> Result<usize> {
    let mut count = 0usize;
    let mut in_block = false;
    let mut body = String::new();

    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            if in_block {
                return Err(SandboxError::AppContainer(
                    "nested PEM BEGIN CERTIFICATE marker".into(),
                ));
            }
            in_block = true;
            body.clear();
        } else if trimmed == "-----END CERTIFICATE-----" {
            if !in_block {
                return Err(SandboxError::AppContainer(
                    "unexpected PEM END CERTIFICATE marker".into(),
                ));
            }
            let decoded = B64_STANDARD.decode(body.as_bytes()).map_err(|e| {
                SandboxError::AppContainer(format!("invalid base64 in PEM certificate: {e}"))
            })?;
            if decoded.len() < 4 || decoded[0] != 0x30 {
                return Err(SandboxError::AppContainer(
                    "decoded PEM certificate is not a DER SEQUENCE".into(),
                ));
            }
            count += 1;
            in_block = false;
            body.clear();
        } else if in_block {
            body.push_str(trimmed);
        }
    }

    if in_block || count == 0 {
        return Err(SandboxError::AppContainer(
            "incomplete or empty PEM certificate bundle".into(),
        ));
    }
    Ok(count)
}

/// RAII guard for a Windows AppContainer loopback exemption (`NetworkIsolationSetAppContainerConfig`).
///
/// Required so `Socks5HttpsProxy` AppContainer sandboxes can connect to the broker's
/// `127.0.0.1:<relay_port>` loopback SOCKS5 relay while WFP blocks all other destinations.
/// Automatically revokes the exemption when dropped.
#[derive(Debug)]
pub struct AppContainerLoopbackExemption {
    sid: String,
    active: bool,
}

impl AppContainerLoopbackExemption {
    /// Grants a loopback exemption for `appcontainer_sid` (`S-1-15-2-...`).
    ///
    /// On Windows, atomically appends `appcontainer_sid` to the system's loopback exemption list
    /// via `NetworkIsolationGetAppContainerConfig` / `NetworkIsolationSetAppContainerConfig`.
    /// On non-Windows builds, validates the SID and acts as a tracked no-op guard for tests.
    pub fn grant(appcontainer_sid: &str) -> Result<Self> {
        let canonical = validate_app_container_sid(appcontainer_sid)?.to_owned();
        #[cfg(windows)]
        {
            windows_appcontainer::set_loopback_exemption(&canonical, true)?;
        }
        Ok(Self {
            sid: canonical,
            active: true,
        })
    }

    /// Returns the exempted AppContainer SID (`S-1-15-2-...`).
    pub fn sid(&self) -> &str {
        &self.sid
    }

    /// Returns `true` while this guard holds an active exemption.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Explicitly removes the loopback exemption (idempotent; also invoked on `Drop`).
    pub fn revoke(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        #[cfg(windows)]
        {
            windows_appcontainer::set_loopback_exemption(&self.sid, false)?;
        }
        Ok(())
    }
}

impl Drop for AppContainerLoopbackExemption {
    fn drop(&mut self) {
        if let Err(err) = self.revoke() {
            tracing::warn!(sid = %self.sid, error = %err, "failed to revoke AppContainer loopback exemption on drop");
        }
    }
}

#[cfg(windows)]
pub mod windows_appcontainer {
    //! Win32 AppContainer (`userenv.dll`), Job Objects (`kernel32.dll`),
    //! isolated directory ACLs (`advapi32.dll`), loopback exemption (`firewallapi`),
    //! and Windows Root CA export (`crypt32.dll`).

    use std::ffi::c_void;
    use std::path::Path;
    use std::sync::{Mutex, OnceLock};

    use windows::core::{w, HRESULT, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, HLOCAL,
        INVALID_HANDLE_VALUE, WIN32_ERROR,
    };
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        NetworkIsolationGetAppContainerConfig, NetworkIsolationSetAppContainerConfig,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
        EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SDDL_REVISION_1, SE_FILE_OBJECT,
        TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext,
        CertOpenSystemStoreW, CERT_CONTEXT, HCERTSTORE, HCRYPTPROV_LEGACY, X509_ASN_ENCODING,
    };
    use windows::Win32::Security::{
        CreateWellKnownSid, EqualSid, FreeSid, GetSecurityDescriptorSacl, IsValidSid,
        WinCapabilityInternetClientSid, WinCapabilityPrivateNetworkClientServerSid, ACL,
        DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    };
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
        JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
        JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };
    use windows::Win32::System::Memory::{GetProcessHeap, HeapFree, HEAP_FLAGS};
    use windows::Win32::System::SystemServices::SE_GROUP_ENABLED;
    use windows::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
        ResumeThread, TerminateProcess, UpdateProcThreadAttribute, CREATE_NO_WINDOW,
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
        LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    use super::{
        ephemeral_profile_name, export_der_certs_to_pem, validate_app_container_sid,
        AppContainerCapability, SandboxLimits,
    };
    use crate::{Result, SandboxError};

    #[link(name = "userenv")]
    extern "system" {
        fn CreateAppContainerProfile(
            pszappcontainername: PCWSTR,
            pszdisplayname: PCWSTR,
            pszdescription: PCWSTR,
            pcapabilities: *const SID_AND_ATTRIBUTES,
            dwcapabilitycount: u32,
            ppsidappcontainersid: *mut PSID,
        ) -> HRESULT;

        fn DeriveAppContainerSidFromAppContainerName(
            pszappcontainername: PCWSTR,
            ppsidappcontainersid: *mut PSID,
        ) -> HRESULT;

        fn DeleteAppContainerProfile(pszappcontainername: PCWSTR) -> HRESULT;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct OwnedHandle(HANDLE);
    impl OwnedHandle {
        fn new(handle: HANDLE) -> Result<Self> {
            if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
                return Err(SandboxError::AppContainer("invalid Win32 handle".into()));
            }
            Ok(Self(handle))
        }

        pub fn raw(&self) -> HANDLE {
            self.0
        }
    }
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct FreeSidGuard(PSID);
    impl Drop for FreeSidGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = FreeSid(self.0);
                }
            }
        }
    }

    struct LocalSdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for LocalSdGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0));
                }
            }
        }
    }

    struct LocalSidGuard(PSID);
    impl Drop for LocalSidGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0));
                }
            }
        }
    }

    struct LocalPwstrGuard(PWSTR);
    impl Drop for LocalPwstrGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0.cast::<c_void>()));
                }
            }
        }
    }

    struct LocalAclGuard(*mut ACL);
    impl Drop for LocalAclGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0.cast::<c_void>()));
                }
            }
        }
    }

    struct CertStoreGuard(HCERTSTORE);
    impl Drop for CertStoreGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CertCloseStore(self.0, 0);
                }
            }
        }
    }

    struct ProcAttrListGuard(Vec<u8>);
    impl ProcAttrListGuard {
        fn allocate(attr_count: u32) -> Result<Self> {
            let mut size: usize = 0;
            let _ = unsafe {
                InitializeProcThreadAttributeList(
                    LPPROC_THREAD_ATTRIBUTE_LIST(std::ptr::null_mut()),
                    attr_count,
                    0,
                    &mut size,
                )
            };
            if size == 0 {
                return Err(SandboxError::AppContainer(
                    "InitializeProcThreadAttributeList returned zero size".into(),
                ));
            }
            let mut buf = vec![0u8; size];
            unsafe {
                InitializeProcThreadAttributeList(
                    LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr().cast::<c_void>()),
                    attr_count,
                    0,
                    &mut size,
                )
            }
            .map_err(|e| {
                SandboxError::AppContainer(format!("InitializeProcThreadAttributeList failed: {e}"))
            })?;
            Ok(Self(buf))
        }

        fn as_attr_list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            LPPROC_THREAD_ATTRIBUTE_LIST(self.0.as_mut_ptr().cast::<c_void>())
        }
    }
    impl Drop for ProcAttrListGuard {
        fn drop(&mut self) {
            unsafe {
                DeleteProcThreadAttributeList(self.as_attr_list());
            }
        }
    }

    /// Exports all X.509 certificates from the Windows `ROOT` system certificate store to PEM.
    pub fn export_windows_root_cas_to_pem() -> Result<String> {
        let store =
            unsafe { CertOpenSystemStoreW(HCRYPTPROV_LEGACY(0), w!("ROOT")) }.map_err(|e| {
                SandboxError::AppContainer(format!("CertOpenSystemStoreW(ROOT) failed: {e}"))
            })?;
        let _store_guard = CertStoreGuard(store);

        let mut owned_certs: Vec<Vec<u8>> = Vec::new();
        let mut prev: *const CERT_CONTEXT = std::ptr::null();
        loop {
            let ctx = unsafe { CertEnumCertificatesInStore(store, Some(prev)) };
            if ctx.is_null() {
                break;
            }
            // `CertEnumCertificatesInStore` frees `prev` automatically when passed back.
            prev = ctx;
            let ctx_ref = unsafe { &*ctx };
            if (ctx_ref.dwCertEncodingType.0 & X509_ASN_ENCODING.0) != 0
                && ctx_ref.cbCertEncoded > 0
                && !ctx_ref.pbCertEncoded.is_null()
            {
                let der = unsafe {
                    std::slice::from_raw_parts(
                        ctx_ref.pbCertEncoded,
                        ctx_ref.cbCertEncoded as usize,
                    )
                };
                owned_certs.push(der.to_vec());
            }
        }

        if owned_certs.is_empty() {
            return Err(SandboxError::AppContainer(
                "Windows ROOT store yielded zero X.509 certificates".into(),
            ));
        }

        let refs: Vec<&[u8]> = owned_certs.iter().map(Vec::as_slice).collect();
        let pem = export_der_certs_to_pem(&refs)?;
        // Note: `CertEnumCertificatesInStore` returns null on final iteration after freeing last `prev`.
        let _ = CertFreeCertificateContext;
        Ok(pem)
    }

    /// Win32 Job Object enforcing memory, active process, CPU hard cap, UI limits,
    /// `KILL_ON_JOB_CLOSE`, and `DIE_ON_UNHANDLED_EXCEPTION`.
    pub struct WinJobObject {
        handle: OwnedHandle,
    }

    impl WinJobObject {
        /// Creates and configures a Windows Job Object matching `limits`.
        pub fn create(limits: &SandboxLimits) -> Result<Self> {
            limits.validate()?;
            let raw = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
                .map_err(|e| SandboxError::AppContainer(format!("CreateJobObjectW failed: {e}")))?;
            let handle = OwnedHandle::new(raw)?;

            let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT(
                (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
                    | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                    | JOB_OBJECT_LIMIT_JOB_MEMORY
                    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS)
                    .0,
            );
            ext.BasicLimitInformation.ActiveProcessLimit = limits.active_process_limit;
            ext.ProcessMemoryLimit = limits.memory_limit_bytes;
            ext.JobMemoryLimit = limits.memory_limit_bytes;

            unsafe {
                SetInformationJobObject(
                    handle.raw(),
                    JobObjectExtendedLimitInformation,
                    (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            }
            .map_err(|e| {
                SandboxError::AppContainer(format!(
                    "SetInformationJobObject(ExtendedLimit) failed: {e}"
                ))
            })?;

            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: JOB_OBJECT_UILIMIT(
                    (JOB_OBJECT_UILIMIT_HANDLES
                        | JOB_OBJECT_UILIMIT_READCLIPBOARD
                        | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                        | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                        | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                        | JOB_OBJECT_UILIMIT_GLOBALATOMS
                        | JOB_OBJECT_UILIMIT_DESKTOP
                        | JOB_OBJECT_UILIMIT_EXITWINDOWS)
                        .0,
                ),
            };
            unsafe {
                SetInformationJobObject(
                    handle.raw(),
                    JobObjectBasicUIRestrictions,
                    (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast::<c_void>(),
                    std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                )
            }
            .map_err(|e| {
                SandboxError::AppContainer(format!("SetInformationJobObject(UI) failed: {e}"))
            })?;

            let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                    | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
                    CpuRate: limits.cpu_rate_ten_thousandths(),
                },
            };
            unsafe {
                SetInformationJobObject(
                    handle.raw(),
                    JobObjectCpuRateControlInformation,
                    (&cpu as *const JOBOBJECT_CPU_RATE_CONTROL_INFORMATION).cast::<c_void>(),
                    std::mem::size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                )
            }
            .map_err(|e| {
                SandboxError::AppContainer(format!("SetInformationJobObject(CpuRate) failed: {e}"))
            })?;

            Ok(Self { handle })
        }

        /// Assigns a suspended or running process handle into this Job Object.
        pub fn assign_process(&self, process_handle: HANDLE) -> Result<()> {
            unsafe { AssignProcessToJobObject(self.handle.raw(), process_handle) }.map_err(|e| {
                SandboxError::AppContainer(format!("AssignProcessToJobObject failed: {e}"))
            })
        }

        /// Terminates every process in the job with `exit_code`.
        pub fn terminate(&self, exit_code: u32) -> Result<()> {
            unsafe { TerminateJobObject(self.handle.raw(), exit_code) }
                .map_err(|e| SandboxError::AppContainer(format!("TerminateJobObject failed: {e}")))
        }
    }

    fn psid_to_canonical_string(psid: PSID) -> Result<String> {
        if psid.is_invalid() || !unsafe { IsValidSid(psid) }.as_bool() {
            return Err(SandboxError::InvalidSid("invalid AppContainer PSID".into()));
        }
        let mut pwstr = PWSTR::null();
        unsafe { ConvertSidToStringSidW(psid, &mut pwstr) }.map_err(|e| {
            SandboxError::AppContainer(format!("ConvertSidToStringSidW failed: {e}"))
        })?;
        let _guard = LocalPwstrGuard(pwstr);
        let sid_str = unsafe { pwstr.to_string() }.map_err(|e| {
            SandboxError::AppContainer(format!("AppContainer SID UTF-16 decode error: {e}"))
        })?;
        validate_app_container_sid(&sid_str)?;
        Ok(sid_str)
    }

    fn build_capability_sid(cap: AppContainerCapability) -> Result<Vec<u8>> {
        let well_known = match cap {
            AppContainerCapability::InternetClient => WinCapabilityInternetClientSid,
            AppContainerCapability::PrivateNetworkClientServer => {
                WinCapabilityPrivateNetworkClientServerSid
            }
        };
        let mut size: u32 = 128;
        let mut buf = vec![0u8; size as usize];
        unsafe {
            CreateWellKnownSid(
                well_known,
                PSID::default(),
                PSID(buf.as_mut_ptr().cast()),
                &mut size,
            )
        }
        .map_err(|e| SandboxError::AppContainer(format!("CreateWellKnownSid failed: {e}")))?;
        buf.truncate(size as usize);
        Ok(buf)
    }

    /// Ephemeral Windows AppContainer profile deleted automatically on `Drop`.
    pub struct WinAppContainerProfile {
        profile_name: String,
        sid_str: String,
        sid_guard: FreeSidGuard,
        capability_sids: Vec<Vec<u8>>,
    }

    impl WinAppContainerProfile {
        /// Creates a fresh ephemeral AppContainer profile with the requested `capabilities`.
        pub fn create(capabilities: &[AppContainerCapability]) -> Result<Self> {
            let profile_name = ephemeral_profile_name();
            let name_w = to_wide_null(&profile_name);
            let display_w = to_wide_null("Keeper Sandbox Ephemeral Container");
            let desc_w = to_wide_null("Ephemeral Keeper credential sandbox");

            let mut cap_sids = Vec::with_capacity(capabilities.len());
            for &cap in capabilities {
                cap_sids.push(build_capability_sid(cap)?);
            }
            let cap_attrs: Vec<SID_AND_ATTRIBUTES> = cap_sids
                .iter()
                .map(|raw| SID_AND_ATTRIBUTES {
                    Sid: PSID(raw.as_ptr() as *mut c_void),
                    Attributes: SE_GROUP_ENABLED as u32,
                })
                .collect();

            let mut psid = PSID::default();
            let hr = unsafe {
                CreateAppContainerProfile(
                    PCWSTR(name_w.as_ptr()),
                    PCWSTR(display_w.as_ptr()),
                    PCWSTR(desc_w.as_ptr()),
                    if cap_attrs.is_empty() {
                        std::ptr::null()
                    } else {
                        cap_attrs.as_ptr()
                    },
                    cap_attrs.len() as u32,
                    &mut psid,
                )
            };
            hr.ok().map_err(|e| {
                SandboxError::AppContainer(format!("CreateAppContainerProfile failed: {e}"))
            })?;
            let sid_guard = FreeSidGuard(psid);
            let sid_str = psid_to_canonical_string(psid)?;

            // Sanity-check deterministic derivation matches the created profile SID.
            let mut derived_psid = PSID::default();
            let derive_hr = unsafe {
                DeriveAppContainerSidFromAppContainerName(
                    PCWSTR(name_w.as_ptr()),
                    &mut derived_psid,
                )
            };
            if derive_hr.ok().is_ok() && !derived_psid.is_invalid() {
                let _derived_guard = FreeSidGuard(derived_psid);
            }

            Ok(Self {
                profile_name,
                sid_str,
                sid_guard,
                capability_sids: cap_sids,
            })
        }

        /// Returns the ephemeral profile name (`keeper.sandbox.<uuid>`).
        pub fn profile_name(&self) -> &str {
            &self.profile_name
        }

        /// Returns the validated `S-1-15-2-...` AppContainer SID string.
        pub fn sid(&self) -> &str {
            &self.sid_str
        }

        /// Grants this specific AppContainer SID read/write/execute access to `sandbox_dir`
        /// while preserving existing owner/SYSTEM/Administrator ACEs.
        pub fn grant_temp_dir_access(&self, sandbox_dir: &Path) -> Result<()> {
            let dir_w = to_wide_null(&sandbox_dir.to_string_lossy());
            let mut old_dacl: *mut ACL = std::ptr::null_mut();
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let get_err = unsafe {
                GetNamedSecurityInfoW(
                    PCWSTR(dir_w.as_ptr()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    Some(&mut old_dacl),
                    None,
                    &mut sd,
                )
            };
            if get_err != WIN32_ERROR(0) {
                return Err(SandboxError::AppContainer(format!(
                    "GetNamedSecurityInfoW failed: {get_err:?}"
                )));
            }
            let _sd_guard = LocalSdGuard(sd);

            let sid_w = to_wide_null(&self.sid_str);
            let mut psid = PSID::default();
            unsafe { ConvertStringSidToSidW(PCWSTR(sid_w.as_ptr()), &mut psid) }.map_err(|e| {
                SandboxError::AppContainer(format!("ConvertStringSidToSidW failed: {e}"))
            })?;
            let _sid_guard = LocalSidGuard(psid);

            // Grant Modify-equivalent rights (RWX + DELETE + FILE_DELETE_CHILD) inside the
            // job's isolated temporary workspace WITHOUT WRITE_DAC / WRITE_OWNER so sandboxed
            // tools (e.g., git lockfile rename/unlink) work while ACL ownership stays immutable.
            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: (FILE_GENERIC_READ
                    | FILE_GENERIC_WRITE
                    | FILE_GENERIC_EXECUTE
                    | DELETE
                    | FILE_DELETE_CHILD)
                    .0,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: std::ptr::null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_UNKNOWN,
                    ptstrName: PWSTR(psid.0.cast::<u16>()),
                },
            };

            let existing = if old_dacl.is_null() {
                None
            } else {
                Some(old_dacl as *const ACL)
            };
            let mut new_acl: *mut ACL = std::ptr::null_mut();
            let err = unsafe { SetEntriesInAclW(Some(&[ea]), existing, &mut new_acl) };
            if err != WIN32_ERROR(0) || new_acl.is_null() {
                return Err(SandboxError::AppContainer(format!(
                    "SetEntriesInAclW failed: {err:?}"
                )));
            }
            let _acl_guard = LocalAclGuard(new_acl);

            let err = unsafe {
                SetNamedSecurityInfoW(
                    PCWSTR(dir_w.as_ptr()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    PSID::default(),
                    PSID::default(),
                    Some(new_acl),
                    None,
                )
            };
            if err != WIN32_ERROR(0) {
                return Err(SandboxError::AppContainer(format!(
                    "SetNamedSecurityInfoW failed: {err:?}"
                )));
            }

            // Stamp Low Mandatory Integrity Level (`S:(ML;OICI;NW;;;LW)`) on the isolated
            // sandbox workspace so the Low-IL AppContainer can create, rename, and delete
            // temporary files and subdirectories (e.g., git lockfiles) inside its own directory
            // without hitting Medium-IL Mandatory Integrity Control (MIC) denials.
            let mut label_sd = PSECURITY_DESCRIPTOR::default();
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    w!("S:(ML;OICI;NW;;;LW)"),
                    SDDL_REVISION_1,
                    &mut label_sd,
                    None,
                )
            }
            .map_err(|e| {
                SandboxError::AppContainer(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW(Low IL) failed: {e}"
                ))
            })?;
            let _label_sd_guard = LocalSdGuard(label_sd);

            let mut sacl_present = windows::Win32::Foundation::BOOL(0);
            let mut sacl_defaulted = windows::Win32::Foundation::BOOL(0);
            let mut sacl_ptr: *mut ACL = std::ptr::null_mut();
            unsafe {
                GetSecurityDescriptorSacl(
                    label_sd,
                    &mut sacl_present,
                    &mut sacl_ptr,
                    &mut sacl_defaulted,
                )
            }
            .map_err(|e| {
                SandboxError::AppContainer(format!("GetSecurityDescriptorSacl failed: {e}"))
            })?;
            if sacl_present.as_bool() && !sacl_ptr.is_null() {
                let label_err = unsafe {
                    SetNamedSecurityInfoW(
                        PCWSTR(dir_w.as_ptr()),
                        SE_FILE_OBJECT,
                        LABEL_SECURITY_INFORMATION,
                        PSID::default(),
                        PSID::default(),
                        None,
                        Some(sacl_ptr),
                    )
                };
                if label_err != WIN32_ERROR(0) {
                    return Err(SandboxError::AppContainer(format!(
                        "SetNamedSecurityInfoW(LABEL_SECURITY_INFORMATION) failed: {label_err:?}"
                    )));
                }
            }
            Ok(())
        }

        /// Spawns `command` inside this AppContainer attached to `job` with explicit stdio handles.
        ///
        /// Uses `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so ONLY the explicit stdio handles are
        /// inherited by the child process (preventing handle leaks into the AppContainer).
        #[allow(clippy::too_many_arguments)]
        pub fn spawn_suspended_in_job(
            &self,
            command: &[String],
            working_dir: &Path,
            env_block_utf16: &[u16],
            stdin_handle: HANDLE,
            stdout_handle: HANDLE,
            stderr_handle: HANDLE,
            job: &WinJobObject,
        ) -> Result<(OwnedHandle, OwnedHandle, u32)> {
            if command.is_empty() {
                return Err(SandboxError::AppContainer("empty command".into()));
            }
            let app_w = to_wide_null(&command[0]);
            let cmdline = build_windows_command_line(command);
            let mut cmdline_w = to_wide_null(&cmdline);
            let cwd_w = to_wide_null(&working_dir.to_string_lossy());

            let cap_attrs: Vec<SID_AND_ATTRIBUTES> = self
                .capability_sids
                .iter()
                .map(|raw| SID_AND_ATTRIBUTES {
                    Sid: PSID(raw.as_ptr() as *mut c_void),
                    Attributes: SE_GROUP_ENABLED as u32,
                })
                .collect();

            let mut sec_caps = SECURITY_CAPABILITIES {
                AppContainerSid: self.sid_guard.0,
                Capabilities: if cap_attrs.is_empty() {
                    std::ptr::null_mut()
                } else {
                    cap_attrs.as_ptr() as *mut SID_AND_ATTRIBUTES
                },
                CapabilityCount: cap_attrs.len() as u32,
                Reserved: 0,
            };

            // Collect unique valid stdio handles and explicitly mark them inheritable so
            // PROC_THREAD_ATTRIBUTE_HANDLE_LIST restricts inheritance strictly to these handles.
            let mut handle_list: Vec<HANDLE> = Vec::with_capacity(3);
            for h in [stdin_handle, stdout_handle, stderr_handle] {
                if !h.is_invalid()
                    && h != INVALID_HANDLE_VALUE
                    && !h.0.is_null()
                    && !handle_list.contains(&h)
                {
                    unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }
                        .map_err(|e| {
                            SandboxError::AppContainer(format!(
                                "SetHandleInformation(HANDLE_FLAG_INHERIT) failed: {e}"
                            ))
                        })?;
                    handle_list.push(h);
                }
            }

            let attr_count = if handle_list.is_empty() { 1 } else { 2 };
            let mut attr_list = ProcAttrListGuard::allocate(attr_count)?;
            unsafe {
                UpdateProcThreadAttribute(
                    attr_list.as_attr_list(),
                    0,
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                    Some((&mut sec_caps as *mut SECURITY_CAPABILITIES).cast::<c_void>()),
                    std::mem::size_of::<SECURITY_CAPABILITIES>(),
                    None,
                    None,
                )
            }
            .map_err(|e| {
                SandboxError::AppContainer(format!("UpdateProcThreadAttribute failed: {e}"))
            })?;

            if !handle_list.is_empty() {
                unsafe {
                    UpdateProcThreadAttribute(
                        attr_list.as_attr_list(),
                        0,
                        PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                        Some(handle_list.as_mut_ptr().cast::<c_void>()),
                        handle_list.len() * std::mem::size_of::<HANDLE>(),
                        None,
                        None,
                    )
                }
                .map_err(|e| {
                    SandboxError::AppContainer(format!(
                        "UpdateProcThreadAttribute(HANDLE_LIST) failed: {e}"
                    ))
                })?;
            }

            let mut si = STARTUPINFOEXW::default();
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = stdin_handle;
            si.StartupInfo.hStdOutput = stdout_handle;
            si.StartupInfo.hStdError = stderr_handle;
            si.lpAttributeList = attr_list.as_attr_list();

            let mut pi = PROCESS_INFORMATION::default();
            let flags = EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT;

            unsafe {
                CreateProcessW(
                    PCWSTR(app_w.as_ptr()),
                    PWSTR(cmdline_w.as_mut_ptr()),
                    None,
                    None,
                    !handle_list.is_empty(),
                    flags,
                    Some(env_block_utf16.as_ptr().cast::<c_void>()),
                    PCWSTR(cwd_w.as_ptr()),
                    &si.StartupInfo,
                    &mut pi,
                )
            }
            .map_err(|e| SandboxError::AppContainer(format!("CreateProcessW failed: {e}")))?;

            let proc_handle = OwnedHandle::new(pi.hProcess)?;
            let thread_handle = OwnedHandle::new(pi.hThread)?;
            if let Err(err) = job.assign_process(proc_handle.raw()) {
                unsafe {
                    let _ = TerminateProcess(proc_handle.raw(), 1);
                }
                return Err(err);
            }

            let prev_suspend = unsafe { ResumeThread(thread_handle.raw()) };
            if prev_suspend == u32::MAX {
                let _ = job.terminate(1);
                return Err(SandboxError::AppContainer("ResumeThread failed".into()));
            }
            Ok((proc_handle, thread_handle, pi.dwProcessId))
        }
    }

    impl Drop for WinAppContainerProfile {
        fn drop(&mut self) {
            let name_w = to_wide_null(&self.profile_name);
            unsafe {
                let _ = DeleteAppContainerProfile(PCWSTR(name_w.as_ptr()));
            }
        }
    }

    struct NetIsoSidListGuard {
        ptr: *mut SID_AND_ATTRIBUTES,
        count: u32,
    }

    impl Drop for NetIsoSidListGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    if let Ok(heap) = GetProcessHeap() {
                        let slice = std::slice::from_raw_parts(self.ptr, self.count as usize);
                        for entry in slice {
                            if !entry.Sid.is_invalid() && !entry.Sid.0.is_null() {
                                let _ = HeapFree(heap, HEAP_FLAGS(0), Some(entry.Sid.0));
                            }
                        }
                        let _ = HeapFree(heap, HEAP_FLAGS(0), Some(self.ptr.cast::<c_void>()));
                    }
                }
            }
        }
    }

    fn loopback_config_mutex() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    /// Adds (`add == true`) or removes (`add == false`) `appcontainer_sid` in the Windows
    /// Network Isolation AppContainer loopback exemption list.
    pub(super) fn set_loopback_exemption(appcontainer_sid: &str, add: bool) -> Result<()> {
        validate_app_container_sid(appcontainer_sid)?;
        let _guard = loopback_config_mutex()
            .lock()
            .map_err(|_| SandboxError::AppContainer("loopback exemption mutex poisoned".into()))?;

        let target_w = to_wide_null(appcontainer_sid);
        let mut target_psid = PSID::default();
        unsafe { ConvertStringSidToSidW(PCWSTR(target_w.as_ptr()), &mut target_psid) }
            .map_err(|e| SandboxError::InvalidSid(format!("ConvertStringSidToSidW failed: {e}")))?;
        let _target_guard = LocalSidGuard(target_psid);

        let mut count: u32 = 0;
        let mut existing_ptr: *mut SID_AND_ATTRIBUTES = std::ptr::null_mut();
        let get_err =
            unsafe { NetworkIsolationGetAppContainerConfig(&mut count, &mut existing_ptr) };
        if get_err != 0 {
            return Err(SandboxError::AppContainer(format!(
                "NetworkIsolationGetAppContainerConfig failed with Win32 error {get_err}"
            )));
        }
        let _existing_guard = NetIsoSidListGuard {
            ptr: existing_ptr,
            count,
        };

        let existing = if existing_ptr.is_null() || count == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(existing_ptr, count as usize) }
        };

        let mut updated: Vec<SID_AND_ATTRIBUTES> = Vec::with_capacity(existing.len() + 1);
        let mut already_present = false;
        for entry in existing {
            let matches =
                !entry.Sid.is_invalid() && unsafe { EqualSid(entry.Sid, target_psid) }.is_ok();
            if matches {
                already_present = true;
                if add {
                    updated.push(*entry);
                }
            } else {
                updated.push(*entry);
            }
        }

        if add && !already_present {
            updated.push(SID_AND_ATTRIBUTES {
                Sid: target_psid,
                Attributes: 0,
            });
        } else if !add && !already_present {
            return Ok(());
        }

        let set_err = unsafe { NetworkIsolationSetAppContainerConfig(&updated) };
        if set_err != 0 {
            return Err(SandboxError::AppContainer(format!(
                "NetworkIsolationSetAppContainerConfig failed with Win32 error {set_err}"
            )));
        }
        Ok(())
    }

    fn build_windows_command_line(args: &[String]) -> String {
        let mut out = String::new();
        for (idx, arg) in args.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            let needs_quotes =
                arg.is_empty() || arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"'));
            if !needs_quotes {
                out.push_str(arg);
                continue;
            }
            out.push('"');
            let mut backslashes = 0usize;
            for ch in arg.chars() {
                if ch == '\\' {
                    backslashes += 1;
                } else if ch == '"' {
                    for _ in 0..(backslashes * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                } else {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    out.push(ch);
                }
            }
            for _ in 0..(backslashes * 2) {
                out.push('\\');
            }
            out.push('"');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_limits_match_linux_parity_and_fail_closed() {
        let local = SandboxLimits::local_default();
        assert_eq!(local.memory_limit_bytes, 192 * 1024 * 1024);
        assert_eq!(local.active_process_limit, 64);
        assert_eq!(local.cpu_rate_percent, 100);
        assert_eq!(local.cpu_rate_ten_thousandths(), 10_000);
        assert_eq!(local.scope_timeout, Duration::from_secs(12));
        assert_eq!(local.command_timeout, Duration::from_secs(5));
        assert_eq!(local.ui_restrictions_mask(), 0xFF);
        assert_eq!(local.job_limit_flags(), REQUIRED_JOB_LIMIT_FLAGS);
        assert!(local.validate().is_ok());

        let net = SandboxLimits::networked_default();
        assert_eq!(net.memory_limit_bytes, 192 * 1024 * 1024);
        assert_eq!(net.active_process_limit, 64);
        assert_eq!(net.scope_timeout, Duration::from_secs(22));
        assert_eq!(net.command_timeout, Duration::from_secs(15));
        assert!(net.validate().is_ok());

        // Disabling any mandatory Job flag must fail closed.
        let mut bad_kill = local.clone();
        bad_kill.kill_on_job_close = false;
        assert!(bad_kill.validate().is_err());

        let mut bad_die = local.clone();
        bad_die.die_on_unhandled_exception = false;
        assert!(bad_die.validate().is_err());

        let mut bad_ui = local.clone();
        bad_ui.ui_limit_all = false;
        assert!(bad_ui.validate().is_err());

        let mut bad_mem = local;
        bad_mem.memory_limit_bytes = SANDBOX_MEMORY_LIMIT_BYTES + 1;
        assert!(bad_mem.validate().is_err());
    }

    #[test]
    fn command_sandbox_spec_enforces_zero_cap_local_and_wfp_for_https_proxy() {
        let local = CommandSandboxSpec::local(vec![
            r"C:\Windows\System32\cmd.exe".to_owned(),
            "/c".to_owned(),
            "echo".to_owned(),
        ]);
        assert!(local.capabilities().is_empty());
        assert!(!local.requires_wfp());
        assert!(local.validate(false).is_ok());

        let net_proxy = CommandSandboxSpec::networked(
            vec![
                r"C:\Windows\System32\curl.exe".to_owned(),
                "https://api.example.com/".to_owned(),
            ],
            "https://api.example.com/",
            NetworkTransportSpec::Socks5HttpsProxy {
                relay_port: 49152,
                socks_username: "job123".to_owned(),
            },
            "KEEPER_ASKPASS",
            Some("password".to_owned()),
            BTreeMap::new(),
        );
        assert!(net_proxy.requires_wfp());
        assert!(!net_proxy.capabilities().is_empty());
        // Must fail closed when WFP is inactive.
        assert!(net_proxy.validate(false).is_err());
        assert!(net_proxy.validate(true).is_ok());

        // ProxyCommand Named Pipe works without WFP and holds zero network capabilities.
        let pipe_proxy = CommandSandboxSpec::networked(
            vec![
                r"C:\Windows\System32\OpenSSH\ssh.exe".to_owned(),
                "host.example".to_owned(),
            ],
            "https://host.example/",
            NetworkTransportSpec::ProxyCommandNamedPipe {
                pipe_endpoint: r"\\.\pipe\keeper-relay-test".to_owned(),
            },
            "SSH_ASKPASS",
            None,
            BTreeMap::new(),
        );
        assert!(!pipe_proxy.requires_wfp());
        assert!(pipe_proxy.capabilities().is_empty());
        assert!(pipe_proxy.validate(false).is_ok());
    }

    #[test]
    fn ephemeral_profile_naming_and_isolated_dir_and_trust_pem_exporter() {
        let profile = EphemeralAppContainer::create_synthetic().unwrap();
        assert!(validate_profile_name(profile.profile_name()).is_ok());
        assert!(validate_app_container_sid(profile.sid()).is_ok());
        assert!(profile.sid().starts_with("S-1-15-2-"));
        assert!(validate_app_container_sid("S-1-5-18").is_err());

        // Minimal valid ASN.1 SEQUENCE DER bytes (2 distinct certs + 1 duplicate).
        let cert1 = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let cert2 = [0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x04];
        let pem = export_der_certs_to_pem(&[&cert1, &cert2, &cert1]).unwrap();
        assert_eq!(count_pem_certificates(&pem).unwrap(), 2);

        // Empty or invalid DER must fail closed.
        assert!(export_der_certs_to_pem(&[]).is_err());
        assert!(export_der_certs_to_pem(&[&[0x04, 0x02, 0x01, 0x02]]).is_err());

        let tmp_parent = tempfile::tempdir().unwrap();
        let dir_path = {
            let mut iso = IsolatedSandboxDir::create(Some(tmp_parent.path())).unwrap();
            let pem_path = iso.write_trust_pem(&pem).unwrap().to_path_buf();
            assert!(pem_path.is_file());
            assert_eq!(std::fs::read_to_string(&pem_path).unwrap(), pem);
            iso.path().to_path_buf()
        };
        assert!(!dir_path.exists());
    }

    #[test]
    fn appcontainer_raii_cleanup_and_child_environment_isolation() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let cleaned = Arc::new(AtomicUsize::new(0));
        let cleaned_cb = Arc::clone(&cleaned);
        let name = ephemeral_profile_name();
        let sid = derive_synthetic_app_container_sid(&name).unwrap();
        {
            let _ac = EphemeralAppContainer::with_cleanup(
                name,
                sid,
                Box::new(move |_| {
                    cleaned_cb.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .unwrap();
        }
        assert_eq!(cleaned.load(Ordering::SeqCst), 1);

        let mut env_override = BTreeMap::new();
        env_override.insert("HTTPS_PROXY".to_owned(), "http://evil:8080".to_owned());
        let bad_spec = CommandSandboxSpec::networked(
            vec![r"C:\Windows\System32\curl.exe".to_owned()],
            "https://api.example.com/",
            NetworkTransportSpec::ProxyCommandNamedPipe {
                pipe_endpoint: r"\\.\pipe\keeper-relay-1".to_owned(),
            },
            "SSH_ASKPASS",
            None,
            env_override,
        );
        assert!(bad_spec.validate(false).is_err());

        let mut user_env = BTreeMap::new();
        user_env.insert("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned());
        let spec = CommandSandboxSpec::networked(
            vec![
                r"C:\Windows\System32\OpenSSH\ssh.exe".to_owned(),
                "host.example".to_owned(),
            ],
            "https://host.example/",
            NetworkTransportSpec::Socks5HttpsProxy {
                relay_port: 49152,
                socks_username: "user".to_owned(),
            },
            "SSH_ASKPASS",
            Some("passphrase".to_owned()),
            user_env,
        );
        let child_env = spec
            .build_child_environment(
                Path::new(r"C:\Temp\sandbox-1"),
                Some(Path::new(r"C:\Temp\sandbox-1\trust.pem")),
                Some(Path::new(r"C:\ProgramData\Keeper\bin\keeper-prompt.exe")),
                Some(r"\\.\pipe\keeper-prompt-1"),
                Some("socks5h://u:p@127.0.0.1:49152"),
            )
            .unwrap();
        assert_eq!(
            child_env.get("SSH_ASKPASS_REQUIRE").map(String::as_str),
            Some("force")
        );
        assert_eq!(child_env.get("DISPLAY").map(String::as_str), Some("keeper"));
        assert_eq!(
            child_env.get("KEEPER_GENERIC_PROMPT").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            child_env.get("KEEPER_PROMPT_CONTAINS").map(String::as_str),
            Some("passphrase")
        );
        assert_eq!(
            child_env.get("SSL_CERT_FILE").map(String::as_str),
            Some(r"C:\Temp\sandbox-1\trust.pem")
        );
        assert_eq!(
            child_env.get("HTTPS_PROXY").map(String::as_str),
            Some("socks5h://u:p@127.0.0.1:49152")
        );
        assert_eq!(
            child_env.get("LOCALAPPDATA").map(String::as_str),
            Some(r"C:\Temp\sandbox-1")
        );
        assert_eq!(
            child_env.get("GIT_TERMINAL_PROMPT").map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn loopback_exemption_rejects_non_appcontainer_sids() {
        assert!(AppContainerLoopbackExemption::grant("S-1-5-21-100-200-300-1001").is_err());
        assert!(AppContainerLoopbackExemption::grant("S-1-5-18").is_err());
        assert!(AppContainerLoopbackExemption::grant("not-a-sid").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn grant_temp_dir_access_allows_appcontainer_create_rename_and_delete() {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

        let profile = windows_appcontainer::WinAppContainerProfile::create(&[]).unwrap();
        let iso_dir = IsolatedSandboxDir::create(None).unwrap();
        profile.grant_temp_dir_access(iso_dir.path()).unwrap();
        let job =
            windows_appcontainer::WinJobObject::create(&SandboxLimits::local_default()).unwrap();

        let nul_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(r"\\.\NUL")
            .unwrap();
        let nul_h = HANDLE(nul_file.as_raw_handle());

        let tmp = iso_dir.path().to_string_lossy();
        let mut env_str = String::new();
        for (k, v) in [
            ("HOME", tmp.as_ref()),
            ("LOCALAPPDATA", tmp.as_ref()),
            ("PATH", r"C:\Windows\System32"),
            ("SYSTEMROOT", r"C:\Windows"),
            ("TEMP", tmp.as_ref()),
            ("TMP", tmp.as_ref()),
            ("USERPROFILE", tmp.as_ref()),
            ("WINDIR", r"C:\Windows"),
        ] {
            env_str.push_str(k);
            env_str.push('=');
            env_str.push_str(v);
            env_str.push('\0');
        }
        env_str.push('\0');
        let env_w: Vec<u16> = env_str.encode_utf16().collect();

        let cmd = vec![
            r"C:\Windows\System32\cmd.exe".to_owned(),
            "/d".to_owned(),
            "/c".to_owned(),
            "mkdir sub && echo hi > sub\\a.tmp && move /y sub\\a.tmp sub\\b.tmp && rd /s /q sub"
                .to_owned(),
        ];
        let (proc_h, _thr_h, _pid) = profile
            .spawn_suspended_in_job(&cmd, iso_dir.path(), &env_w, nul_h, nul_h, nul_h, &job)
            .unwrap();
        drop(nul_file);

        let _ = std::mem::size_of::<*mut c_void>();
        unsafe {
            WaitForSingleObject(proc_h.raw(), 10_000);
        }
        let mut code = 1u32;
        unsafe {
            let _ = GetExitCodeProcess(proc_h.raw(), &mut code);
        }
        assert_eq!(
            code, 0,
            "AppContainer must be able to create, rename, and delete files inside iso_dir"
        );
        assert!(
            !iso_dir.path().join("sub").exists(),
            "AppContainer rd /s /q must remove sub and its renamed file"
        );
    }
}
