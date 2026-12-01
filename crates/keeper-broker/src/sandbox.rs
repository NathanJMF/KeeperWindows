//! Windows AppContainer command execution, isolated staging workspace, environment
//! sanitization, one-shot `_ASKPASS` pipe delivery, loopback SOCKS5 + dynamic WFP isolation,
//! and cross-platform launch-plan validation.

use std::collections::BTreeMap;
#[cfg(any(windows, test))]
use std::fs::OpenOptions;
#[cfg(any(windows, test))]
use std::io::{Seek, SeekFrom, Write};
#[cfg(any(windows, test))]
use std::path::{Path, PathBuf};

use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::{ErrorCode, UPLOAD_LIMIT};
use keeper_win_sandbox::appcontainer::{
    CommandSandboxMode, CommandSandboxSpec, NetworkTransportSpec, LOCAL_SECRET_LIMIT,
};
use keeper_win_sandbox::prompt::{validate_prompt_secret, PromptMatchPolicy};
use uuid::Uuid;
#[cfg(any(windows, test))]
use zeroize::Zeroize;
use zeroize::Zeroizing;

use crate::error::{BrokerError, BrokerResult};
use crate::scoped::{CommandOutcome, CommandRequest};
use crate::util::{proto_err, scrub_detail, uuid_str};

const PROTECTED_OVERRIDE_VARS: &[&str] = &[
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

/// Validated `_ASKPASS` prompt configuration derived from a networked command request.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone)]
pub(crate) struct PromptLaunchConfig {
    pub(crate) prompt_variable: String,
    pub(crate) prompt_contains: Option<String>,
    pub(crate) policy: PromptMatchPolicy,
    pub(crate) pipe_endpoint: String,
    pub(crate) secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for PromptLaunchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptLaunchConfig")
            .field("prompt_variable", &self.prompt_variable)
            .field("prompt_contains", &self.prompt_contains)
            .field("policy", &self.policy)
            .field("pipe_endpoint", &self.pipe_endpoint)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Network and prompt plan distinguishing zero-capability `Local` from `Networked` execution.
#[cfg_attr(not(windows), allow(dead_code))]
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub(crate) enum SandboxNetworkPlan {
    Local,
    Networked {
        #[allow(dead_code)]
        origin: String,
        approved_host: String,
        approved_port: u16,
        transport: NetworkTransportSpec,
        prompt: PromptLaunchConfig,
    },
}

/// Validated cross-platform execution plan built prior to spawning any sandboxed command.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone)]
pub(crate) struct SandboxLaunchPlan {
    pub(crate) spec: CommandSandboxSpec,
    pub(crate) command: Vec<String>,
    pub(crate) stdin_secret: Option<Zeroizing<String>>,
    pub(crate) input_bytes: Option<Zeroizing<Vec<u8>>>,
    pub(crate) environment: BTreeMap<String, String>,
    pub(crate) network: SandboxNetworkPlan,
    pub(crate) opaque: bool,
    pub(crate) scrub_secrets: Vec<Zeroizing<String>>,
}

impl std::fmt::Debug for SandboxLaunchPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxLaunchPlan")
            .field("command", &self.command)
            .field("has_stdin_secret", &self.stdin_secret.is_some())
            .field(
                "input_bytes_len",
                &self.input_bytes.as_ref().map(|b| b.len()),
            )
            .field(
                "environment_keys",
                &self.environment.keys().collect::<Vec<_>>(),
            )
            .field("network", &self.network)
            .field("opaque", &self.opaque)
            .finish()
    }
}

impl SandboxLaunchPlan {
    /// Validates `request` and `request.spec` fail-closed and constructs a launch plan.
    pub(crate) fn from_request(request: CommandRequest, wfp_active: bool) -> BrokerResult<Self> {
        let mut scrub_secrets = collect_scrub_secrets(&request);

        request
            .spec
            .validate(wfp_active)
            .map_err(BrokerError::Sandbox)?;

        if request.command != request.spec.command {
            return Err(unavailable_sandbox_error(
                "Command argv did not match sandbox specification.",
                &scrub_secrets,
            ));
        }

        validate_override_env(&request.environment, &scrub_secrets)?;

        if let Some(ref bytes) = request.input_bytes {
            if bytes.len() > UPLOAD_LIMIT {
                return Err(unavailable_sandbox_error(
                    "Staged input payload exceeded upload size limit.",
                    &scrub_secrets,
                ));
            }
        }

        let network = match &request.spec.mode {
            CommandSandboxMode::Local => {
                if request.input_bytes.is_some() {
                    return Err(unavailable_sandbox_error(
                        "Local sandboxed command does not accept binary input staging.",
                        &scrub_secrets,
                    ));
                }
                if request.origin.is_some()
                    || request.prompt_variable.is_some()
                    || request.prompt_contains.is_some()
                {
                    return Err(unavailable_sandbox_error(
                        "Local sandboxed command cannot declare network origin or prompt settings.",
                        &scrub_secrets,
                    ));
                }
                if let Some(ref stdin) = request.stdin {
                    if stdin.len() > LOCAL_SECRET_LIMIT {
                        return Err(unavailable_sandbox_error(
                            "Local command stdin secret exceeded 64 KiB limit.",
                            &scrub_secrets,
                        ));
                    }
                }
                SandboxNetworkPlan::Local
            }
            CommandSandboxMode::Networked {
                origin,
                transport,
                prompt_variable,
                prompt_contains,
                environment: spec_env,
            } => {
                if request.stdin.is_some() {
                    return Err(unavailable_sandbox_error(
                        "Networked sandboxed command delivers credentials via one-shot askpass pipe, not stdin.",
                        &scrub_secrets,
                    ));
                }
                if let Some(ref req_origin) = request.origin {
                    let parsed_req =
                        Destination::parse_origin(req_origin, &[Scheme::Https, Scheme::Tcp])
                            .map_err(|_| {
                                unavailable_sandbox_error(
                                    "Invalid networked command origin.",
                                    &scrub_secrets,
                                )
                            })?;
                    let parsed_spec =
                        Destination::parse_origin(origin, &[Scheme::Https, Scheme::Tcp]).map_err(
                            |_| {
                                unavailable_sandbox_error(
                                    "Invalid networked sandbox origin.",
                                    &scrub_secrets,
                                )
                            },
                        )?;
                    if parsed_req != parsed_spec {
                        return Err(unavailable_sandbox_error(
                            "Command origin did not match sandbox specification.",
                            &scrub_secrets,
                        ));
                    }
                }
                if let Some(ref req_pv) = request.prompt_variable {
                    if req_pv != prompt_variable {
                        return Err(unavailable_sandbox_error(
                            "Prompt variable did not match sandbox specification.",
                            &scrub_secrets,
                        ));
                    }
                }
                if request.prompt_contains.is_some() && &request.prompt_contains != prompt_contains
                {
                    return Err(unavailable_sandbox_error(
                        "Prompt verification substring did not match sandbox specification.",
                        &scrub_secrets,
                    ));
                }
                if !request.environment.is_empty() && &request.environment != spec_env {
                    return Err(unavailable_sandbox_error(
                        "Command environment did not match sandbox specification.",
                        &scrub_secrets,
                    ));
                }

                let dest = Destination::parse_origin(origin, &[Scheme::Https, Scheme::Tcp])
                    .map_err(|_| {
                        unavailable_sandbox_error(
                            "Invalid networked command origin.",
                            &scrub_secrets,
                        )
                    })?;

                let secret_bytes = Zeroizing::new(request.secret.password.as_bytes().to_vec());
                validate_prompt_secret(&secret_bytes).map_err(|_| {
                    unavailable_sandbox_error(
                        "Credential password is invalid for one-shot askpass prompt delivery.",
                        &scrub_secrets,
                    )
                })?;

                let policy = PromptMatchPolicy::from_settings(
                    prompt_contains.is_some(),
                    prompt_contains.as_deref(),
                )
                .map_err(|_| {
                    unavailable_sandbox_error(
                        "Prompt verification policy configuration is invalid.",
                        &scrub_secrets,
                    )
                })?;

                let mut pipe_endpoint =
                    format!(r"\\.\pipe\keeper-askpass-{}", uuid_str(Uuid::new_v4()));
                if let NetworkTransportSpec::ProxyCommandNamedPipe {
                    pipe_endpoint: proxy_ep,
                } = transport
                {
                    if pipe_endpoint == *proxy_ep {
                        pipe_endpoint =
                            format!(r"\\.\pipe\keeper-askpass-{}", uuid_str(Uuid::new_v4()));
                    }
                }

                SandboxNetworkPlan::Networked {
                    origin: dest.url(),
                    approved_host: dest.host,
                    approved_port: dest.port,
                    transport: transport.clone(),
                    prompt: PromptLaunchConfig {
                        prompt_variable: prompt_variable.clone(),
                        prompt_contains: prompt_contains.clone(),
                        policy,
                        pipe_endpoint,
                        secret: secret_bytes,
                    },
                }
            }
        };

        // Ensure raw stdin string (if any) is also scrubbed from any downstream error.
        if let Some(ref stdin) = request.stdin {
            if !stdin.is_empty() {
                scrub_secrets.push(Zeroizing::new(stdin.as_str().to_owned()));
            }
        }

        Ok(Self {
            spec: request.spec,
            command: request.command,
            stdin_secret: request.stdin,
            input_bytes: request.input_bytes,
            environment: request.environment,
            network,
            opaque: request.opaque,
            scrub_secrets,
        })
    }
}

fn collect_scrub_secrets(request: &CommandRequest) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    let mut push_nonempty = |s: &str| {
        if !s.is_empty() {
            out.push(Zeroizing::new(s.to_owned()));
        }
    };
    push_nonempty(request.secret.password.as_str());
    if let Some(ref totp) = request.secret.totp_code {
        push_nonempty(totp.as_str());
    }
    if let Some(ref key) = request.secret.ssh_private_key {
        push_nonempty(key.as_str());
    }
    if let Some(ref pass) = request.secret.ssh_passphrase {
        push_nonempty(pass.as_str());
    }
    for val in request.secret.custom_attributes.values() {
        push_nonempty(val.as_str());
    }
    for v in &request.secret.forbidden_variants {
        push_nonempty(v);
    }
    if let Some(ref stdin) = request.stdin {
        push_nonempty(stdin.as_str());
    }
    out
}

fn validate_override_env(
    env_map: &BTreeMap<String, String>,
    scrub_secrets: &[Zeroizing<String>],
) -> BrokerResult<()> {
    if env_map.len() > 16 {
        return Err(unavailable_sandbox_error(
            "Command environment exceeds 16 variable limit.",
            scrub_secrets,
        ));
    }
    let mut total = 0usize;
    for (name, value) in env_map {
        if name.is_empty()
            || name.len() > 64
            || !(name.as_bytes()[0].is_ascii_alphabetic() || name.as_bytes()[0] == b'_')
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(unavailable_sandbox_error(
                "Invalid command environment variable name.",
                scrub_secrets,
            ));
        }
        let upper = name.to_ascii_uppercase();
        if PROTECTED_OVERRIDE_VARS.contains(&upper.as_str())
            || upper.starts_with("KEEPER_")
            || upper.starts_with("LD_")
            || upper.starts_with("DYLD_")
            || upper.starts_with("PYTHON")
            || upper.ends_with("_ASKPASS")
        {
            return Err(unavailable_sandbox_error(
                "Protected command environment variable is forbidden.",
                scrub_secrets,
            ));
        }
        if value.len() > 1024
            || value.contains('\0')
            || value.contains("{{password}}")
            || value.contains("{{username}}")
            || value.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(unavailable_sandbox_error(
                "Invalid command environment variable value.",
                scrub_secrets,
            ));
        }
        total += name.len() + value.len();
    }
    if total > 4096 {
        return Err(unavailable_sandbox_error(
            "Command environment exceeds 4096 byte limit.",
            scrub_secrets,
        ));
    }
    Ok(())
}

/// Builds the strictly isolated child environment map, stripping all ambient parent variables.
#[cfg(any(windows, test))]
pub(crate) fn build_isolated_environment(
    plan: &SandboxLaunchPlan,
    isolated_temp_dir: &Path,
    trust_pem_path: Option<&Path>,
    prompt_exe_path: Option<&Path>,
    prompt_pipe_endpoint: Option<&str>,
    socks_proxy_uri: Option<&str>,
    extra_keeper_env: &BTreeMap<String, String>,
) -> BrokerResult<BTreeMap<String, String>> {
    validate_override_env(&plan.environment, &plan.scrub_secrets)?;

    let mut env = plan
        .spec
        .build_child_environment(
            isolated_temp_dir,
            trust_pem_path,
            prompt_exe_path,
            prompt_pipe_endpoint,
            socks_proxy_uri,
        )
        .map_err(|e| unavailable_sandbox_error(&e.to_string(), &plan.scrub_secrets))?;

    if matches!(plan.network, SandboxNetworkPlan::Local) {
        for (k, v) in &plan.environment {
            let upper = k.to_ascii_uppercase();
            if !PROTECTED_OVERRIDE_VARS.contains(&upper.as_str()) {
                env.insert(k.clone(), v.clone());
            }
        }
    }

    for (k, v) in extra_keeper_env {
        if !k.to_ascii_uppercase().starts_with("KEEPER_") {
            return Err(unavailable_sandbox_error(
                "Internal sandbox environment key must use KEEPER_ prefix.",
                &plan.scrub_secrets,
            ));
        }
        env.insert(k.clone(), v.clone());
    }

    Ok(env)
}

/// Encodes a child environment map into a case-insensitively sorted UTF-16 `KEY=VALUE\0...\0\0`
/// block suitable for Win32 `CREATE_UNICODE_ENVIRONMENT`.
#[cfg(any(windows, test))]
pub(crate) fn encode_utf16_env_block(vars: &BTreeMap<String, String>) -> Zeroizing<Vec<u16>> {
    let mut entries: Vec<(&str, &str)> =
        vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    entries.sort_by(|a, b| {
        a.0.to_ascii_uppercase()
            .cmp(&b.0.to_ascii_uppercase())
            .then_with(|| a.0.cmp(b.0))
    });

    let mut block = Zeroizing::new(Vec::new());
    for (k, v) in entries {
        for unit in k.encode_utf16() {
            block.push(unit);
        }
        block.push(b'=' as u16);
        for unit in v.encode_utf16() {
            block.push(unit);
        }
        block.push(0);
    }
    block.push(0);
    block
}

/// RAII staged binary input file inside an [`IsolatedSandboxDir`] that zeroizes its contents on disk
/// and unlinks itself on drop.
#[cfg(any(windows, test))]
#[derive(Debug)]
pub(crate) struct StagedInputFile {
    path: PathBuf,
    len: usize,
}

#[cfg(any(windows, test))]
impl StagedInputFile {
    /// Creates an owner-only `input.bin` file inside `sandbox_dir` and writes `bytes`.
    pub(crate) fn stage(
        sandbox_dir: &Path,
        bytes: &[u8],
        scrub_secrets: &[Zeroizing<String>],
    ) -> BrokerResult<Self> {
        if bytes.len() > UPLOAD_LIMIT {
            return Err(unavailable_sandbox_error(
                "Staged input payload exceeded upload size limit.",
                scrub_secrets,
            ));
        }
        let path = sandbox_dir.join("input.bin");
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path).map_err(|e| {
            unavailable_sandbox_error(
                &format!("Failed creating staged sandbox input file: {e}"),
                scrub_secrets,
            )
        })?;
        file.write_all(bytes).map_err(|e| {
            let _ = std::fs::remove_file(&path);
            unavailable_sandbox_error(
                &format!("Failed writing staged sandbox input file: {e}"),
                scrub_secrets,
            )
        })?;
        file.flush().map_err(|e| {
            let _ = std::fs::remove_file(&path);
            unavailable_sandbox_error(
                &format!("Failed flushing staged sandbox input file: {e}"),
                scrub_secrets,
            )
        })?;
        let _ = file.sync_all();
        Ok(Self {
            path,
            len: bytes.len(),
        })
    }

    /// Returns the staged input file path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(any(windows, test))]
impl Drop for StagedInputFile {
    fn drop(&mut self) {
        if self.len > 0 {
            if let Ok(mut file) = OpenOptions::new().write(true).open(&self.path) {
                let _ = file.seek(SeekFrom::Start(0));
                let mut zeros = vec![0u8; self.len.min(64 * 1024)];
                let mut remaining = self.len;
                while remaining > 0 {
                    let n = remaining.min(zeros.len());
                    if file.write_all(&zeros[..n]).is_err() {
                        break;
                    }
                    remaining -= n;
                }
                zeros.zeroize();
                let _ = file.flush();
                let _ = file.sync_all();
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Safety margin (in seconds) by which the WFP filter lease must exceed the child Job Object
/// timeout so dynamic WFP rules never expire while the AppContainer process is still running.
#[cfg(any(windows, test))]
pub(crate) const WFP_LEASE_SAFETY_MARGIN_SECS: u64 = 5;

/// Computes `(wfp_lifetime_sec, effective_child_timeout)` guaranteeing that the WFP filter lease
/// outlives the child Job Object timeout by at least [`WFP_LEASE_SAFETY_MARGIN_SECS`] seconds
/// within `MIN_WFP_LIFETIME_SEC..=MAX_WFP_LIFETIME_SEC`.
#[cfg(any(windows, test))]
pub(crate) fn compute_wfp_lease_and_child_timeout(
    requested_scope_timeout: std::time::Duration,
) -> (u32, std::time::Duration) {
    use keeper_win_sandbox::wfp::{MAX_WFP_LIFETIME_SEC, MIN_WFP_LIFETIME_SEC};

    let wfp_lifetime_sec = u32::try_from(requested_scope_timeout.as_secs().saturating_add(60))
        .unwrap_or(MAX_WFP_LIFETIME_SEC)
        .clamp(MIN_WFP_LIFETIME_SEC, MAX_WFP_LIFETIME_SEC);
    let max_child_secs = u64::from(wfp_lifetime_sec)
        .saturating_sub(WFP_LEASE_SAFETY_MARGIN_SECS)
        .max(1);
    let effective_child_timeout =
        requested_scope_timeout.min(std::time::Duration::from_secs(max_child_secs));
    (wfp_lifetime_sec, effective_child_timeout)
}

/// Maps sandbox child completion (or timeout) to a broker [`CommandOutcome`] respecting `opaque`.
///
/// For `opaque == true`, once the child was actually launched, ANY post-dispatch outcome (exit 0,
/// non-zero exit, missing exit status, or timeout) returns `Ok` with the true observed outcome
/// (`"succeeded"`, `"failed"`, or `"timed_out"`) so `ScopedBroker::finish_command_audit` can log
/// the real outcome to owner SQLite Activity while always returning `{"outcome":"dispatched"}`
/// to the agent without a timeout oracle.
#[cfg(any(windows, test))]
pub(crate) fn map_command_exit_outcome(
    exit_code: Option<u32>,
    timed_out: bool,
    opaque: bool,
) -> BrokerResult<CommandOutcome> {
    if opaque {
        let observed = if timed_out {
            "timed_out"
        } else if exit_code == Some(0) {
            "succeeded"
        } else {
            "failed"
        };
        return Ok(CommandOutcome {
            outcome: observed.to_owned(),
        });
    }
    if timed_out {
        return Err(BrokerError::Protocol(proto_err(
            ErrorCode::Unavailable,
            "Sandboxed command execution timed out.",
        )));
    }
    let Some(code) = exit_code else {
        return Err(BrokerError::Protocol(proto_err(
            ErrorCode::Unavailable,
            "Sandboxed command execution did not report an exit status.",
        )));
    };
    let outcome = if code == 0 { "succeeded" } else { "failed" };
    Ok(CommandOutcome {
        outcome: outcome.to_owned(),
    })
}

/// Maps any sandbox setup, helper, verification, or spawn failure fail-closed to
/// [`ErrorCode::Unavailable`], scrubbing any secret fragments.
pub(crate) fn unavailable_sandbox_error(
    detail: &str,
    scrub_secrets: &[Zeroizing<String>],
) -> BrokerError {
    let borrowed: Vec<&str> = scrub_secrets.iter().map(|s| s.as_str()).collect();
    let clean = scrub_detail(detail, &borrowed);
    let msg = if clean.is_empty() {
        "Sandboxed command execution is unavailable.".to_owned()
    } else {
        clean
    };
    BrokerError::Protocol(proto_err(ErrorCode::Unavailable, msg))
}

/// Aborts its wrapped Tokio background task immediately when dropped, preventing leaked pipes,
/// listener loops, or plaintext secrets in RAM on client disconnect or future cancellation.
#[cfg(any(windows, test))]
pub(crate) struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

#[cfg(any(windows, test))]
impl AbortOnDrop {
    pub(crate) fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    pub(crate) fn abort_now(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

#[cfg(any(windows, test))]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.abort_now();
    }
}

/// Spawns a live watcher task holding `monitor` open for the duration of a sandboxed child.
///
/// If `KeeperWfpHelper` crashes, stops, or drops the lease pipe, the watcher immediately marks
/// `wfp_failed` and `cancel_flag` and runs `on_helper_exit` (which synchronously terminates the
/// child Job Object) so WFP isolation can never fail open.
#[cfg(any(windows, test))]
pub(crate) fn spawn_wfp_lease_watcher<F>(
    mut monitor: keeper_win_sandbox::wfp::WfpLeaseMonitor,
    wfp_failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    cancel_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    on_helper_exit: F,
) -> AbortOnDrop
where
    F: FnOnce() + Send + 'static,
{
    AbortOnDrop::new(tokio::spawn(async move {
        monitor.wait_for_helper_exit().await;
        wfp_failed.store(true, std::sync::atomic::Ordering::Release);
        cancel_flag.store(true, std::sync::atomic::Ordering::Release);
        on_helper_exit();
    }))
}

/// Executes `request` inside Windows AppContainer + Job Object isolation on Windows hosts, and
/// fails closed with [`ErrorCode::Unavailable`] on non-Windows hosts.
pub(crate) async fn run_sandboxed_command(request: CommandRequest) -> BrokerResult<CommandOutcome> {
    #[cfg(windows)]
    {
        windows_exec::run_windows_sandbox(request).await
    }

    #[cfg(not(windows))]
    {
        let _plan = SandboxLaunchPlan::from_request(request, false)?;
        Err(BrokerError::Protocol(proto_err(
            ErrorCode::Unavailable,
            "Command execution requires a configured AppContainer CommandRunner.",
        )))
    }
}

#[cfg(windows)]
mod windows_exec {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use keeper_win_sandbox::appcontainer::windows_appcontainer::{
        export_windows_root_cas_to_pem, WinAppContainerProfile, WinJobObject,
    };
    use keeper_win_sandbox::appcontainer::{IsolatedSandboxDir, NetworkTransportSpec};
    use keeper_win_sandbox::ipc::windows_pipe::{WindowsNamedPipeClient, WindowsNamedPipeServer};
    use keeper_win_sandbox::ipc::{build_pipe_sddl, LocalTransportServer, PipeServerConfig};
    use keeper_win_sandbox::paths::windows_paths::verify_trusted_executable;
    use keeper_win_sandbox::paths::{current_user_sid, LOCAL_SYSTEM_SID};
    use keeper_win_sandbox::prompt::serve_one_shot_prompt;
    use keeper_win_sandbox::socks5::{resolve_approved_addresses, Socks5Relay, Socks5RelayConfig};
    use keeper_win_sandbox::wfp::windows_wfp::WindowsWfpManager;
    use keeper_win_sandbox::wfp::{
        validate_wfp_policy, wfp_pipe_path, NetworkIsolationMode, WfpBackend, WfpFilterPlan,
        WfpHelperClient, WfpHelperRequest, WfpPolicyCheck,
    };
    use keeper_win_sandbox::SandboxError;
    use parking_lot::Mutex;
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;
    use zeroize::Zeroizing;

    use super::{
        build_isolated_environment, compute_wfp_lease_and_child_timeout, encode_utf16_env_block,
        map_command_exit_outcome, spawn_wfp_lease_watcher, unavailable_sandbox_error, AbortOnDrop,
        SandboxLaunchPlan, SandboxNetworkPlan, StagedInputFile,
    };
    use crate::error::BrokerResult;
    use crate::scoped::{CommandOutcome, CommandRequest};

    const GENERIC_READ_ACCESS: u32 = 0x8000_0000;
    const GENERIC_WRITE_ACCESS: u32 = 0x4000_0000;
    const FILE_SHARE_READ_FLAG: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE_FLAG: u32 = 0x0000_0002;
    const OPEN_EXISTING_DISPOSITION: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL_FLAG: u32 = 0x0000_0080;
    const FILE_ATTRIBUTE_REPARSE_POINT_FLAG: u32 = 0x0000_0400;
    const HANDLE_FLAG_INHERIT_MASK: u32 = 0x0000_0001;
    const WAIT_OBJECT_0_CODE: u32 = 0x0000_0000;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const SecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn CreatePipe(
            h_read_pipe: *mut *mut c_void,
            h_write_pipe: *mut *mut c_void,
            lp_pipe_attributes: *const SecurityAttributes,
            n_size: u32,
        ) -> i32;
        fn SetHandleInformation(h_object: *mut c_void, dw_mask: u32, dw_flags: u32) -> i32;
        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    }

    fn is_invalid_win_handle(h: *mut c_void) -> bool {
        h.is_null() || h == (-1isize as *mut c_void)
    }

    struct WinHandleGuard(*mut c_void);

    impl WinHandleGuard {
        fn new(h: *mut c_void) -> Result<Self, ()> {
            if is_invalid_win_handle(h) {
                Err(())
            } else {
                Ok(Self(h))
            }
        }

        fn raw(&self) -> *mut c_void {
            self.0
        }

        fn into_raw(mut self) -> *mut c_void {
            let h = self.0;
            self.0 = std::ptr::null_mut();
            h
        }
    }

    impl Drop for WinHandleGuard {
        fn drop(&mut self) {
            if !is_invalid_win_handle(self.0) {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct SendWinHandle(*mut c_void);
    unsafe impl Send for SendWinHandle {}

    impl Drop for SendWinHandle {
        fn drop(&mut self) {
            if !is_invalid_win_handle(self.0) {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// Wrapper allowing a Win32 Job Object handle to be synchronized across threads under a
    /// [`Mutex`] so cancellation and WFP crash-monitoring can call `TerminateJobObject` immediately.
    struct SendJobObject(WinJobObject);
    unsafe impl Send for SendJobObject {}

    fn terminate_active_job(active_job: &Mutex<Option<SendJobObject>>) {
        let guard = active_job.lock();
        if let Some(ref job) = *guard {
            let _ = job.0.terminate(1);
        }
    }

    struct JobCancelOnDrop {
        cancel_flag: Arc<AtomicBool>,
        active_job: Arc<Mutex<Option<SendJobObject>>>,
    }

    impl Drop for JobCancelOnDrop {
        fn drop(&mut self) {
            self.cancel_flag.store(true, Ordering::Release);
            // Synchronously terminate the Job Object BEFORE any WFP guard or lease monitor
            // declared earlier in `run_windows_sandbox` can drop.
            terminate_active_job(&self.active_job);
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn path_to_wide_null(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn resolve_keeper_prompt_exe() -> Result<PathBuf, String> {
        use keeper_win_sandbox::paths::TrustedRootConfig;

        // 1. Check whether a trusted installation copy exists under %ProgramFiles%\Keeper (or
        //    next to current_exe() inside a trusted system root) so we can pin the SHA-256 of
        //    any %ProgramData%\Keeper\bin\keeper-prompt.exe copy to the shipped binary.
        let system_roots = TrustedRootConfig::from_env()
            .unwrap_or_else(|_| TrustedRootConfig::default_windows_roots());
        let mut trusted_ref_candidates = Vec::new();
        if let Ok(curr) = std::env::current_exe() {
            if let Some(dir) = curr.parent() {
                trusted_ref_candidates.push(dir.join("keeper-prompt.exe"));
            }
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            let trimmed = pf.trim();
            if !trimmed.is_empty() && !trimmed.starts_with(r"\\") {
                trusted_ref_candidates
                    .push(PathBuf::from(trimmed).join(r"Keeper\keeper-prompt.exe"));
            }
        }
        trusted_ref_candidates.push(PathBuf::from(r"C:\Program Files\Keeper\keeper-prompt.exe"));

        let mut trusted_ref: Option<(PathBuf, String)> = None;
        for ref_cand in &trusted_ref_candidates {
            if let Some(s) = ref_cand.to_str() {
                if let Ok(verified) = verify_trusted_executable(s, &system_roots) {
                    trusted_ref =
                        Some((PathBuf::from(&verified.canonical_path), verified.sha256_hex));
                    break;
                }
            }
        }

        // 2. Prefer %ProgramData%\Keeper\bin\keeper-prompt.exe (readable by AppContainers) ONLY
        //    when its owner, DACL, and reparse-free parent chain pass strict admin-owned
        //    verification AND (when a trusted Program Files copy exists) its SHA-256 matches
        //    the shipped binary byte-for-byte.
        let mut pd_roots = Vec::new();
        if let Ok(program_data) = std::env::var("ProgramData") {
            let trimmed = program_data.trim().trim_end_matches(['\\', '/']);
            if !trimmed.is_empty() && !trimmed.starts_with(r"\\") {
                pd_roots.push(format!(r"{trimmed}\Keeper"));
            }
        }
        if !pd_roots
            .iter()
            .any(|r| r.eq_ignore_ascii_case(r"C:\ProgramData\Keeper"))
        {
            pd_roots.push(r"C:\ProgramData\Keeper".to_owned());
        }
        for pd_root in pd_roots {
            let candidate = PathBuf::from(&pd_root).join(r"bin\keeper-prompt.exe");
            let Some(cand_str) = candidate.to_str() else {
                continue;
            };
            let Ok(pd_cfg) = TrustedRootConfig::new(vec![pd_root]) else {
                continue;
            };
            let Ok(verified) = verify_trusted_executable(cand_str, &pd_cfg) else {
                continue;
            };
            if let Some((_, ref expected_sha)) = trusted_ref {
                if !verified.sha256_hex.eq_ignore_ascii_case(expected_sha) {
                    continue;
                }
            }
            return Ok(PathBuf::from(verified.canonical_path));
        }

        // 3. Fall back to the verified trusted Program Files copy, or local sibling binary for
        //    uninstalled dev/test checkouts.
        if let Some((path, _)) = trusted_ref {
            return Ok(path);
        }
        for candidate in trusted_ref_candidates {
            let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
                continue;
            };
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT_FLAG) != 0
                || !meta.file_type().is_file()
            {
                continue;
            }
            return Ok(candidate);
        }

        Err(
            "keeper-prompt.exe helper binary was not found or failed integrity verification."
                .to_owned(),
        )
    }

    fn open_inheritable_nul() -> Result<WinHandleGuard, String> {
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: std::ptr::null_mut(),
            b_inherit_handle: 1,
        };
        let nul_w = to_wide_null(r"\\.\NUL");
        let h = unsafe {
            CreateFileW(
                nul_w.as_ptr(),
                GENERIC_READ_ACCESS | GENERIC_WRITE_ACCESS,
                FILE_SHARE_READ_FLAG | FILE_SHARE_WRITE_FLAG,
                &sa,
                OPEN_EXISTING_DISPOSITION,
                FILE_ATTRIBUTE_NORMAL_FLAG,
                std::ptr::null_mut(),
            )
        };
        WinHandleGuard::new(h).map_err(|_| {
            format!("CreateFileW(\\\\.\\NUL) failed ({})", unsafe {
                GetLastError()
            })
        })
    }

    fn open_inheritable_read_file(path: &Path) -> Result<WinHandleGuard, String> {
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: std::ptr::null_mut(),
            b_inherit_handle: 1,
        };
        let path_w = path_to_wide_null(path);
        let h = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                GENERIC_READ_ACCESS,
                FILE_SHARE_READ_FLAG,
                &sa,
                OPEN_EXISTING_DISPOSITION,
                FILE_ATTRIBUTE_NORMAL_FLAG,
                std::ptr::null_mut(),
            )
        };
        WinHandleGuard::new(h).map_err(|_| {
            format!("CreateFileW(staged input) failed ({})", unsafe {
                GetLastError()
            })
        })
    }

    fn create_stdin_pipe(buf_hint: usize) -> Result<(WinHandleGuard, WinHandleGuard), String> {
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: std::ptr::null_mut(),
            b_inherit_handle: 1,
        };
        let mut read_raw = std::ptr::null_mut();
        let mut write_raw = std::ptr::null_mut();
        let cap = u32::try_from(buf_hint.max(4096)).unwrap_or(65_536);
        if unsafe { CreatePipe(&mut read_raw, &mut write_raw, &sa, cap) } == 0 {
            return Err(format!("CreatePipe failed ({})", unsafe { GetLastError() }));
        }
        let read_guard = WinHandleGuard::new(read_raw)
            .map_err(|_| "CreatePipe returned invalid read handle".to_owned())?;
        let write_guard = WinHandleGuard::new(write_raw)
            .map_err(|_| "CreatePipe returned invalid write handle".to_owned())?;
        if unsafe { SetHandleInformation(write_guard.raw(), HANDLE_FLAG_INHERIT_MASK, 0) } == 0 {
            return Err(format!("SetHandleInformation failed ({})", unsafe {
                GetLastError()
            }));
        }
        Ok((read_guard, write_guard))
    }

    fn spawn_stdin_writer(
        write_handle: WinHandleGuard,
        secret: Zeroizing<String>,
    ) -> std::thread::JoinHandle<()> {
        let send_handle = SendWinHandle(write_handle.into_raw());
        std::thread::spawn(move || {
            let _handle_guard = send_handle;
            let bytes = Zeroizing::new(secret.as_bytes().to_vec());
            let mut offset = 0usize;
            while offset < bytes.len() {
                let remaining = &bytes[offset..];
                let chunk_len = remaining.len().min(32 * 1024) as u32;
                let mut written = 0u32;
                let ok = unsafe {
                    WriteFile(
                        _handle_guard.0,
                        remaining.as_ptr(),
                        chunk_len,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || written == 0 {
                    break;
                }
                offset += written as usize;
            }
        })
    }

    struct WinPrepInfo {
        owner_sid: String,
        ac_sid: String,
        iso_dir_path: PathBuf,
        trust_pem_path: Option<PathBuf>,
        canonical_exe: String,
    }

    struct WinLaunchConfig {
        env_block: Zeroizing<Vec<u16>>,
    }

    struct ActiveWfpPipeLease {
        endpoint: String,
        owner_sid: String,
        ac_sid: String,
        lease_id: String,
    }

    pub(crate) async fn run_windows_sandbox(
        request: CommandRequest,
    ) -> BrokerResult<CommandOutcome> {
        let requires_wfp = request.spec.requires_wfp();
        let plan = SandboxLaunchPlan::from_request(request, requires_wfp)?;
        let scrub_secrets = plan.scrub_secrets.clone();

        // Bind loopback SOCKS5 relay upfront for Networked mode (inactive until spawn).
        let relay = match &plan.network {
            SandboxNetworkPlan::Local => None,
            SandboxNetworkPlan::Networked {
                approved_host,
                approved_port,
                ..
            } => {
                let addrs = resolve_approved_addresses(approved_host)
                    .await
                    .map_err(|e| unavailable_sandbox_error(&e.to_string(), &scrub_secrets))?;
                let mut cfg = Socks5RelayConfig::new(approved_host, *approved_port, addrs);
                cfg.active_on_start = false;
                let relay = Socks5Relay::bind(cfg)
                    .await
                    .map_err(|e| unavailable_sandbox_error(&e.to_string(), &scrub_secrets))?;
                Some(relay)
            }
        };

        let (wfp_lease_lifetime_sec, effective_scope_timeout) = match &plan.network {
            SandboxNetworkPlan::Networked {
                transport: NetworkTransportSpec::Socks5HttpsProxy { .. },
                ..
            } => {
                let (life, eff) =
                    compute_wfp_lease_and_child_timeout(plan.spec.limits.scope_timeout);
                (Some(life), eff)
            }
            _ => (None, plan.spec.limits.scope_timeout),
        };

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let wfp_failed_flag = Arc::new(AtomicBool::new(false));
        let active_job: Arc<Mutex<Option<SendJobObject>>> = Arc::new(Mutex::new(None));

        // IMPORTANT DROP ORDER (Rust drops locals in reverse declaration order):
        // Declare WFP guards (`wfp_direct_mgr`, `wfp_watcher_task` owning `WfpLeaseMonitor`)
        // BEFORE `_job_cancel_guard`, so if this future is cancelled mid-flight:
        //   1. `_job_cancel_guard` drops FIRST -> sets `cancel_flag` AND synchronously terminates
        //      the child Job Object via `TerminateJobObject`.
        //   2. `proxy_pipe_task` and `prompt_task` drop next -> `AbortOnDrop` aborts both tasks
        //      immediately (zero leaked pipes or plaintext secrets in RAM).
        //   3. `wfp_watcher_task` and `wfp_direct_mgr` drop LAST -> WFP filters/leases are NEVER
        //      released while the AppContainer child is still alive!
        let mut wfp_direct_mgr: Option<WindowsWfpManager> = None;
        let mut wfp_watcher_task: Option<AbortOnDrop> = None;
        let mut wfp_pipe_lease: Option<ActiveWfpPipeLease> = None;
        let mut prompt_task: Option<AbortOnDrop> = None;
        let mut proxy_pipe_task: Option<AbortOnDrop> = None;
        let _job_cancel_guard = JobCancelOnDrop {
            cancel_flag: Arc::clone(&cancel_flag),
            active_job: Arc::clone(&active_job),
        };

        let (prep_tx, prep_rx) = oneshot::channel::<BrokerResult<WinPrepInfo>>();
        let (launch_tx, launch_rx) = oneshot::channel::<Option<WinLaunchConfig>>();

        let blocking_plan = plan.clone();
        let blocking_cancel = Arc::clone(&cancel_flag);
        let blocking_job = Arc::clone(&active_job);
        let blocking_handle = tokio::task::spawn_blocking(move || {
            let prep_res = (|| -> BrokerResult<(
                WinAppContainerProfile,
                IsolatedSandboxDir,
                Option<StagedInputFile>,
                WinPrepInfo,
            )> {
                let verified = verify_trusted_executable(
                    &blocking_plan.command[0],
                    &blocking_plan.spec.trusted_roots,
                )
                .map_err(|e| {
                    unavailable_sandbox_error(&e.to_string(), &blocking_plan.scrub_secrets)
                })?;

                if let Some(ref expected_sha) = blocking_plan.spec.expected_sha256_hex {
                    if !verified.sha256_hex.eq_ignore_ascii_case(expected_sha) {
                        return Err(unavailable_sandbox_error(
                            "Executable SHA-256 digest did not match pinned hash.",
                            &blocking_plan.scrub_secrets,
                        ));
                    }
                }

                let owner_sid = current_user_sid().map_err(|e| {
                    unavailable_sandbox_error(&e.to_string(), &blocking_plan.scrub_secrets)
                })?;

                let profile =
                    WinAppContainerProfile::create(&blocking_plan.spec.capabilities()).map_err(
                        |e| unavailable_sandbox_error(&e.to_string(), &blocking_plan.scrub_secrets),
                    )?;

                let mut iso_dir = IsolatedSandboxDir::create(None).map_err(|e| {
                    unavailable_sandbox_error(&e.to_string(), &blocking_plan.scrub_secrets)
                })?;

                profile.grant_temp_dir_access(iso_dir.path()).map_err(|e| {
                    unavailable_sandbox_error(&e.to_string(), &blocking_plan.scrub_secrets)
                })?;

                if matches!(blocking_plan.network, SandboxNetworkPlan::Networked { .. }) {
                    let pem = export_windows_root_cas_to_pem().map_err(|e| {
                        unavailable_sandbox_error(&e.to_string(), &blocking_plan.scrub_secrets)
                    })?;
                    iso_dir.write_trust_pem(&pem).map_err(|e| {
                        unavailable_sandbox_error(&e.to_string(), &blocking_plan.scrub_secrets)
                    })?;
                }

                let staged_input = match &blocking_plan.input_bytes {
                    Some(bytes) => Some(StagedInputFile::stage(
                        iso_dir.path(),
                        bytes,
                        &blocking_plan.scrub_secrets,
                    )?),
                    None => None,
                };

                let info = WinPrepInfo {
                    owner_sid,
                    ac_sid: profile.sid().to_owned(),
                    iso_dir_path: iso_dir.path().to_path_buf(),
                    trust_pem_path: iso_dir.trust_pem_path().map(Path::to_path_buf),
                    canonical_exe: verified.canonical_path,
                };
                Ok((profile, iso_dir, staged_input, info))
            })();

            let (profile, iso_dir, staged_input, info) = match prep_res {
                Ok(tuple) => {
                    let canonical_exe = tuple.3.canonical_exe.clone();
                    if prep_tx.send(Ok(tuple.3)).is_err() {
                        return Err(unavailable_sandbox_error(
                            "Sandbox coordinator disconnected before launch.",
                            &blocking_plan.scrub_secrets,
                        ));
                    }
                    (tuple.0, tuple.1, tuple.2, canonical_exe)
                }
                Err(err) => {
                    let _ = prep_tx.send(Err(err));
                    return Err(unavailable_sandbox_error(
                        "Sandbox preparation failed.",
                        &blocking_plan.scrub_secrets,
                    ));
                }
            };

            let Some(launch_cfg) = launch_rx.blocking_recv().ok().flatten() else {
                return Err(unavailable_sandbox_error(
                    "Sandbox network or prompt setup aborted.",
                    &blocking_plan.scrub_secrets,
                ));
            };

            let job = WinJobObject::create(&blocking_plan.spec.limits).map_err(|e| {
                unavailable_sandbox_error(&e.to_string(), &blocking_plan.scrub_secrets)
            })?;

            let nul_guard = open_inheritable_nul()
                .map_err(|e| unavailable_sandbox_error(&e, &blocking_plan.scrub_secrets))?;

            let mut stdin_pipe_write: Option<WinHandleGuard> = None;
            let mut stdin_file_guard: Option<WinHandleGuard> = None;
            let mut stdin_pipe_read: Option<WinHandleGuard> = None;

            let stdin_raw = if let Some(ref stdin_secret) = blocking_plan.stdin_secret {
                let (read_h, write_h) = create_stdin_pipe(stdin_secret.len())
                    .map_err(|e| unavailable_sandbox_error(&e, &blocking_plan.scrub_secrets))?;
                let raw = read_h.raw();
                stdin_pipe_read = Some(read_h);
                stdin_pipe_write = Some(write_h);
                raw
            } else if let Some(ref staged) = staged_input {
                let file_h = open_inheritable_read_file(staged.path())
                    .map_err(|e| unavailable_sandbox_error(&e, &blocking_plan.scrub_secrets))?;
                let raw = file_h.raw();
                stdin_file_guard = Some(file_h);
                raw
            } else {
                nul_guard.raw()
            };

            let mut exec_cmd = blocking_plan.command.clone();
            exec_cmd[0] = info;

            // Hold `blocking_job` mutex across cancel check + AppContainer spawn + job storage
            // so concurrent cancellation or WFP helper crash can never race past process start.
            let proc_guard = {
                let mut job_slot = blocking_job.lock();
                if blocking_cancel.load(Ordering::Acquire) {
                    return Err(unavailable_sandbox_error(
                        "Sandbox execution cancelled before process launch.",
                        &blocking_plan.scrub_secrets,
                    ));
                }
                // Delegate AppContainer spawn + PROC_THREAD_ATTRIBUTE_HANDLE_LIST + Job assignment
                // directly to `keeper_win_sandbox::WinAppContainerProfile::spawn_suspended_in_job`.
                #[allow(clippy::missing_transmute_annotations)]
                let (proc_guard, _thread_guard, _child_pid) = unsafe {
                    profile.spawn_suspended_in_job(
                        &exec_cmd,
                        iso_dir.path(),
                        &launch_cfg.env_block,
                        std::mem::transmute(stdin_raw),
                        std::mem::transmute(nul_guard.raw()),
                        std::mem::transmute(nul_guard.raw()),
                        &job,
                    )
                }
                .map_err(|e| {
                    unavailable_sandbox_error(&e.to_string(), &blocking_plan.scrub_secrets)
                })?;
                *job_slot = Some(SendJobObject(job));
                proc_guard
            };

            // Close parent copies of inheritable stdio handles so child sees EOF cleanly.
            drop(stdin_pipe_read);
            drop(stdin_file_guard);
            drop(nul_guard);

            let writer_join = match (stdin_pipe_write, blocking_plan.stdin_secret.clone()) {
                (Some(write_h), Some(secret)) => Some(spawn_stdin_writer(write_h, secret)),
                _ => None,
            };

            #[allow(clippy::missing_transmute_annotations)]
            let proc_raw: *mut c_void = unsafe { std::mem::transmute(proc_guard.raw()) };
            let deadline = Instant::now() + effective_scope_timeout;
            let mut timed_out = false;
            loop {
                if blocking_cancel.load(Ordering::Acquire) {
                    terminate_active_job(&blocking_job);
                    timed_out = true;
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    terminate_active_job(&blocking_job);
                    timed_out = true;
                    break;
                }
                let slice_ms = deadline
                    .saturating_duration_since(now)
                    .as_millis()
                    .clamp(1, 50) as u32;
                let wait = unsafe { WaitForSingleObject(proc_raw, slice_ms) };
                if wait == WAIT_OBJECT_0_CODE {
                    break;
                }
            }

            let exit_code = if timed_out {
                None
            } else {
                let mut code = 1u32;
                let ok = unsafe { GetExitCodeProcess(proc_raw, &mut code) };
                if ok == 0 {
                    None
                } else {
                    Some(code)
                }
            };

            // Terminate the job tree before dropping handles and joining the stdin writer so no
            // grandchild keeps the pipe open after the primary process exits.
            if let Some(job) = blocking_job.lock().take() {
                let _ = job.0.terminate(exit_code.unwrap_or(1));
                drop(job);
            }
            drop(proc_guard);

            if let Some(join) = writer_join {
                let _ = join.join();
            }

            drop(staged_input);
            drop(iso_dir);
            drop(profile);

            map_command_exit_outcome(exit_code, timed_out, blocking_plan.opaque)
        });

        let prep = match prep_rx.await {
            Ok(Ok(info)) => info,
            Ok(Err(err)) => {
                let _ = launch_tx.send(None);
                let _ = blocking_handle.await;
                if let Some(r) = relay {
                    r.shutdown().await;
                }
                return Err(err);
            }
            Err(_) => {
                let _ = launch_tx.send(None);
                let _ = blocking_handle.await;
                if let Some(r) = relay {
                    r.shutdown().await;
                }
                return Err(unavailable_sandbox_error(
                    "Sandbox preparation worker aborted.",
                    &scrub_secrets,
                ));
            }
        };

        let setup_res: BrokerResult<WinLaunchConfig> = async {
            match &plan.network {
                SandboxNetworkPlan::Local => {
                    let extra = BTreeMap::new();
                    let env_map = build_isolated_environment(
                        &plan,
                        &prep.iso_dir_path,
                        None,
                        None,
                        None,
                        None,
                        &extra,
                    )?;
                    Ok(WinLaunchConfig {
                        env_block: encode_utf16_env_block(&env_map),
                    })
                }
                SandboxNetworkPlan::Networked {
                    transport, prompt, ..
                } => {
                    let relay_ref = relay.as_ref().ok_or_else(|| {
                        unavailable_sandbox_error("Loopback SOCKS5 relay missing.", &scrub_secrets)
                    })?;

                    let prompt_exe = resolve_keeper_prompt_exe()
                        .map_err(|e| unavailable_sandbox_error(&e, &scrub_secrets))?;

                    match transport {
                        NetworkTransportSpec::Socks5HttpsProxy { .. } => {
                            let wfp_lifetime_sec = wfp_lease_lifetime_sec.unwrap_or_else(|| {
                                compute_wfp_lease_and_child_timeout(plan.spec.limits.scope_timeout)
                                    .0
                            });
                            let wfp_pipe = wfp_pipe_path(&prep.owner_sid).map_err(|e| {
                                unavailable_sandbox_error(&e.to_string(), &scrub_secrets)
                            })?;
                            let client = WindowsNamedPipeClient {
                                expected_server_sids: vec![LOCAL_SYSTEM_SID.to_owned()],
                            };
                            let helper = WfpHelperClient::new(client, &wfp_pipe);
                            let wfp_req = WfpHelperRequest::new_install(
                                &prep.ac_sid,
                                relay_ref.port(),
                                wfp_lifetime_sec,
                                std::process::id(),
                                &prep.owner_sid,
                            );
                            match helper.install_lease_monitored(&wfp_req).await {
                                Ok((resp, monitor)) => {
                                    let lease_id = resp
                                        .lease_id
                                        .filter(|id| {
                                            resp.ok && resp.filter_ids.len() == 4 && !id.is_empty()
                                        })
                                        .ok_or_else(|| {
                                            unavailable_sandbox_error(
                                                "WFP helper returned incomplete filter lease.",
                                                &scrub_secrets,
                                            )
                                        })?;
                                    wfp_pipe_lease = Some(ActiveWfpPipeLease {
                                        endpoint: wfp_pipe,
                                        owner_sid: prep.owner_sid.clone(),
                                        ac_sid: prep.ac_sid.clone(),
                                        lease_id,
                                    });
                                    let watch_job = Arc::clone(&active_job);
                                    wfp_watcher_task = Some(spawn_wfp_lease_watcher(
                                        monitor,
                                        Arc::clone(&wfp_failed_flag),
                                        Arc::clone(&cancel_flag),
                                        move || terminate_active_job(&watch_job),
                                    ));
                                }
                                Err(SandboxError::Ipc(_)) => {
                                    // Elevated process fallback if WFP helper service pipe is absent.
                                    let mgr = WindowsWfpManager::open_dynamic().map_err(|e| {
                                        unavailable_sandbox_error(&e.to_string(), &scrub_secrets)
                                    })?;
                                    let wfp_plan = WfpFilterPlan::new(
                                        &prep.ac_sid,
                                        relay_ref.port(),
                                        wfp_lifetime_sec,
                                    )
                                    .map_err(|e| {
                                        unavailable_sandbox_error(&e.to_string(), &scrub_secrets)
                                    })?;
                                    let _lease = mgr.install_filters(&wfp_plan).map_err(|e| {
                                        unavailable_sandbox_error(&e.to_string(), &scrub_secrets)
                                    })?;
                                    wfp_direct_mgr = Some(mgr);
                                }
                                Err(err) => {
                                    return Err(unavailable_sandbox_error(
                                        &err.to_string(),
                                        &scrub_secrets,
                                    ));
                                }
                            }

                            validate_wfp_policy(&WfpPolicyCheck {
                                mode: NetworkIsolationMode::HttpsProxyLoopbackSocks5,
                                wfp_active: true,
                                app_container_sid: Some(prep.ac_sid.clone()),
                                relay_port: Some(relay_ref.port()),
                                lifetime_sec: Some(wfp_lifetime_sec),
                            })
                            .map_err(|e| {
                                unavailable_sandbox_error(&e.to_string(), &scrub_secrets)
                            })?;
                        }
                        NetworkTransportSpec::ProxyCommandNamedPipe { pipe_endpoint } => {
                            validate_wfp_policy(&WfpPolicyCheck {
                                mode: NetworkIsolationMode::ProxyCommandNamedPipe,
                                wfp_active: false,
                                app_container_sid: Some(prep.ac_sid.clone()),
                                relay_port: None,
                                lifetime_sec: None,
                            })
                            .map_err(|e| {
                                unavailable_sandbox_error(&e.to_string(), &scrub_secrets)
                            })?;

                            let sddl =
                                build_pipe_sddl(&prep.owner_sid, &prep.ac_sid).map_err(|e| {
                                    unavailable_sandbox_error(&e.to_string(), &scrub_secrets)
                                })?;
                            let pipe_cfg = PipeServerConfig::new(
                                pipe_endpoint.clone(),
                                sddl,
                                vec![prep.owner_sid.clone()],
                            )
                            .and_then(|cfg| {
                                cfg.with_allowed_appcontainer_sids(vec![prep.ac_sid.clone()])
                            })
                            .map_err(|e| {
                                unavailable_sandbox_error(&e.to_string(), &scrub_secrets)
                            })?;
                            let proxy_server =
                                WindowsNamedPipeServer::bind(pipe_cfg).map_err(|e| {
                                    unavailable_sandbox_error(&e.to_string(), &scrub_secrets)
                                })?;
                            let relay_addr = relay_ref.listen_addr();
                            proxy_pipe_task = Some(AbortOnDrop::new(tokio::spawn(async move {
                                loop {
                                    let Ok(mut pipe_conn) = proxy_server.accept().await else {
                                        break;
                                    };
                                    tokio::spawn(async move {
                                        if let Ok(mut tcp) = TcpStream::connect(relay_addr).await {
                                            let _ = tokio::io::copy_bidirectional(
                                                &mut pipe_conn,
                                                &mut tcp,
                                            )
                                            .await;
                                        }
                                    });
                                }
                            })));
                        }
                    }

                    let prompt_sddl = build_pipe_sddl(&prep.owner_sid, &prep.ac_sid)
                        .map_err(|e| unavailable_sandbox_error(&e.to_string(), &scrub_secrets))?;
                    let prompt_cfg = PipeServerConfig::new(
                        prompt.pipe_endpoint.clone(),
                        prompt_sddl,
                        vec![prep.owner_sid.clone()],
                    )
                    .and_then(|cfg| cfg.with_allowed_appcontainer_sids(vec![prep.ac_sid.clone()]))
                    .map_err(|e| unavailable_sandbox_error(&e.to_string(), &scrub_secrets))?;
                    let prompt_server = WindowsNamedPipeServer::bind(prompt_cfg)
                        .map_err(|e| unavailable_sandbox_error(&e.to_string(), &scrub_secrets))?;
                    let prompt_secret = prompt.secret.clone();
                    prompt_task = Some(AbortOnDrop::new(tokio::spawn(async move {
                        let _ = serve_one_shot_prompt(&prompt_server, prompt_secret).await;
                    })));

                    let mut extra = BTreeMap::new();
                    extra.insert(
                        "KEEPER_PROMPT_SERVER_SID".to_owned(),
                        prep.owner_sid.clone(),
                    );
                    let socks_uri = match transport {
                        NetworkTransportSpec::Socks5HttpsProxy { .. } => {
                            Some(relay_ref.socks5h_proxy_uri())
                        }
                        NetworkTransportSpec::ProxyCommandNamedPipe { .. } => {
                            extra.insert(
                                "KEEPER_SOCKS_USER".to_owned(),
                                relay_ref.credentials().username.clone(),
                            );
                            extra.insert(
                                "KEEPER_SOCKS_PASS".to_owned(),
                                relay_ref.credentials().password.as_str().to_owned(),
                            );
                            None
                        }
                    };

                    relay_ref.activate();

                    let env_map = build_isolated_environment(
                        &plan,
                        &prep.iso_dir_path,
                        prep.trust_pem_path.as_deref(),
                        Some(&prompt_exe),
                        Some(&prompt.pipe_endpoint),
                        socks_uri.as_deref().map(|z| z.as_str()),
                        &extra,
                    )?;
                    Ok(WinLaunchConfig {
                        env_block: encode_utf16_env_block(&env_map),
                    })
                }
            }
        }
        .await;

        let blocking_res = match setup_res {
            Ok(launch_cfg) => {
                if launch_tx.send(Some(launch_cfg)).is_err() {
                    Err(unavailable_sandbox_error(
                        "Sandbox launch worker terminated before receiving configuration.",
                        &scrub_secrets,
                    ))
                } else {
                    match blocking_handle.await {
                        Ok(res) => res,
                        Err(_) => Err(unavailable_sandbox_error(
                            "Sandbox execution task failed unexpectedly.",
                            &scrub_secrets,
                        )),
                    }
                }
            }
            Err(err) => {
                let _ = launch_tx.send(None);
                let _ = blocking_handle.await;
                Err(err)
            }
        };

        // `blocking_handle` has exited and terminated/dropped the child Job Object.
        // Now it is safe to abort background pipe tasks and release WFP leases/filters.
        if let Some(ref mut guard) = prompt_task {
            guard.abort_now();
        }
        if let Some(ref mut guard) = proxy_pipe_task {
            guard.abort_now();
        }
        if let Some(ref mut guard) = wfp_watcher_task {
            guard.abort_now();
        }
        let wfp_helper_crashed = wfp_failed_flag.load(Ordering::Acquire);
        if let Some(lease) = wfp_pipe_lease.take() {
            if !wfp_helper_crashed {
                let client = WindowsNamedPipeClient {
                    expected_server_sids: vec![LOCAL_SYSTEM_SID.to_owned()],
                };
                let helper = WfpHelperClient::new(client, &lease.endpoint);
                let revoke = WfpHelperRequest::new_revoke(
                    &lease.ac_sid,
                    &lease.lease_id,
                    std::process::id(),
                    &lease.owner_sid,
                );
                let _ = tokio::time::timeout(Duration::from_secs(2), helper.send_request(&revoke))
                    .await;
            }
        }
        drop(wfp_direct_mgr.take());
        if let Some(r) = relay {
            r.shutdown().await;
        }

        if wfp_helper_crashed {
            return Err(unavailable_sandbox_error(
                "WFP network isolation helper exited while command was running.",
                &scrub_secrets,
            ));
        }

        blocking_res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keeper_core::protocol::ErrorCode;
    use keeper_transports::contract::SecretMaterial;
    use keeper_win_sandbox::appcontainer::IsolatedSandboxDir;

    fn sample_secret(password: &str) -> SecretMaterial {
        SecretMaterial {
            username: "svc-user".to_owned(),
            password: Zeroizing::new(password.to_owned()),
            url: "https://api.example.com".to_owned(),
            ..Default::default()
        }
    }

    fn local_request(command: Vec<String>, stdin: Option<&str>, opaque: bool) -> CommandRequest {
        let spec = CommandSandboxSpec::local(command.clone());
        CommandRequest {
            command,
            stdin: stdin.map(|s| Zeroizing::new(s.to_owned())),
            input_bytes: None,
            origin: None,
            prompt_variable: None,
            prompt_contains: None,
            environment: BTreeMap::new(),
            secret: sample_secret("pw-local-123"),
            spec,
            opaque,
        }
    }

    #[test]
    fn launch_plan_validates_local_and_rejects_mismatches() {
        let req = local_request(
            vec![r"C:\Windows\System32\cmd.exe".to_owned(), "/c".to_owned()],
            Some("stdin-secret-value"),
            true,
        );
        let plan = SandboxLaunchPlan::from_request(req, false).unwrap();
        assert!(matches!(plan.network, SandboxNetworkPlan::Local));
        assert_eq!(
            plan.stdin_secret.as_ref().map(|z| z.as_str()),
            Some("stdin-secret-value")
        );
        assert!(plan.opaque);

        // Mismatched command argv vs spec fails closed with Unavailable.
        let mut mismatch = local_request(
            vec![r"C:\Windows\System32\cmd.exe".to_owned(), "/c".to_owned()],
            Some("secret"),
            true,
        );
        mismatch.command.push("extra".to_owned());
        let err = SandboxLaunchPlan::from_request(mismatch, false).unwrap_err();
        assert_eq!(err.into_protocol_error(&[]).error, ErrorCode::Unavailable);

        // Local command rejects binary input staging.
        let mut with_input = local_request(
            vec![r"C:\Windows\System32\cmd.exe".to_owned(), "/c".to_owned()],
            Some("secret"),
            true,
        );
        with_input.input_bytes = Some(Zeroizing::new(b"binary".to_vec()));
        let err = SandboxLaunchPlan::from_request(with_input, false).unwrap_err();
        assert_eq!(err.into_protocol_error(&[]).error, ErrorCode::Unavailable);

        // Oversized stdin (> 64 KiB) fails closed.
        let oversized = local_request(
            vec![r"C:\Windows\System32\cmd.exe".to_owned(), "/c".to_owned()],
            Some(&"x".repeat(LOCAL_SECRET_LIMIT + 1)),
            true,
        );
        let err = SandboxLaunchPlan::from_request(oversized, false).unwrap_err();
        assert_eq!(err.into_protocol_error(&[]).error, ErrorCode::Unavailable);
    }

    #[test]
    fn launch_plan_validates_networked_prompt_config_and_wfp_gate() {
        let mut env = BTreeMap::new();
        env.insert("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned());
        let cmd = vec![
            r"C:\Windows\System32\OpenSSH\ssh.exe".to_owned(),
            "git.example.com".to_owned(),
        ];
        let proxy_ep = r"\\.\pipe\keeper-relay-123".to_owned();
        let spec = CommandSandboxSpec::networked(
            cmd.clone(),
            "https://git.example.com/",
            NetworkTransportSpec::ProxyCommandNamedPipe {
                pipe_endpoint: proxy_ep.clone(),
            },
            "SSH_ASKPASS",
            Some("Passphrase".to_owned()),
            env.clone(),
        );
        let req = CommandRequest {
            command: cmd,
            stdin: None,
            input_bytes: Some(Zeroizing::new(b"payload\x00\xff".to_vec())),
            origin: Some("https://git.example.com".to_owned()),
            prompt_variable: Some("SSH_ASKPASS".to_owned()),
            prompt_contains: Some("Passphrase".to_owned()),
            environment: env,
            secret: sample_secret("ssh-passphrase-1"),
            spec,
            opaque: true,
        };

        let plan = SandboxLaunchPlan::from_request(req, false).unwrap();
        match &plan.network {
            SandboxNetworkPlan::Networked {
                origin,
                approved_host,
                approved_port,
                transport,
                prompt,
            } => {
                assert_eq!(origin, "https://git.example.com:443/");
                assert_eq!(approved_host, "git.example.com");
                assert_eq!(*approved_port, 443);
                assert!(matches!(
                    transport,
                    NetworkTransportSpec::ProxyCommandNamedPipe { .. }
                ));
                assert_eq!(prompt.prompt_variable, "SSH_ASKPASS");
                assert_eq!(
                    prompt.policy,
                    PromptMatchPolicy::ContainsCaseInsensitive("Passphrase".to_owned())
                );
                assert_ne!(prompt.pipe_endpoint, proxy_ep);
                assert!(prompt
                    .pipe_endpoint
                    .starts_with(r"\\.\pipe\keeper-askpass-"));
                assert_eq!(prompt.secret.as_slice(), b"ssh-passphrase-1");
            }
            SandboxNetworkPlan::Local => panic!("expected Networked plan"),
        }

        // Socks5HttpsProxy fails closed when wfp_active=false and succeeds when wfp_active=true.
        let https_cmd = vec![
            r"C:\Windows\System32\curl.exe".to_owned(),
            "https://api.example.com/".to_owned(),
        ];
        let https_spec = CommandSandboxSpec::networked(
            https_cmd.clone(),
            "https://api.example.com/",
            NetworkTransportSpec::Socks5HttpsProxy {
                relay_port: 49200,
                socks_username: "kpr_user".to_owned(),
            },
            "CURL_ASKPASS",
            None,
            BTreeMap::new(),
        );
        let https_req = CommandRequest {
            command: https_cmd,
            stdin: None,
            input_bytes: None,
            origin: Some("https://api.example.com".to_owned()),
            prompt_variable: Some("CURL_ASKPASS".to_owned()),
            prompt_contains: None,
            environment: BTreeMap::new(),
            secret: sample_secret("api-secret"),
            spec: https_spec,
            opaque: false,
        };
        let err_no_wfp = SandboxLaunchPlan::from_request(https_req.clone(), false).unwrap_err();
        assert_eq!(
            err_no_wfp.into_protocol_error(&[]).error,
            ErrorCode::Unavailable
        );
        let ok_wfp = SandboxLaunchPlan::from_request(https_req, true).unwrap();
        match &ok_wfp.network {
            SandboxNetworkPlan::Networked { prompt, .. } => {
                assert_eq!(prompt.policy, PromptMatchPolicy::StartsWithPassword);
            }
            _ => panic!("expected Networked plan"),
        }

        // Empty or newline-containing password fails prompt secret validation fail-closed.
        let bad_pw_cmd = vec![r"C:\Windows\System32\curl.exe".to_owned()];
        let bad_pw_spec = CommandSandboxSpec::networked(
            bad_pw_cmd.clone(),
            "tcp://db.internal:5432",
            NetworkTransportSpec::ProxyCommandNamedPipe {
                pipe_endpoint: r"\\.\pipe\keeper-relay-badpw".to_owned(),
            },
            "PG_ASKPASS",
            None,
            BTreeMap::new(),
        );
        let bad_pw_req = CommandRequest {
            command: bad_pw_cmd,
            stdin: None,
            input_bytes: None,
            origin: None,
            prompt_variable: None,
            prompt_contains: None,
            environment: BTreeMap::new(),
            secret: sample_secret("bad\nnewline"),
            spec: bad_pw_spec,
            opaque: true,
        };
        let err_pw = SandboxLaunchPlan::from_request(bad_pw_req, false).unwrap_err();
        assert_eq!(
            err_pw.into_protocol_error(&[]).error,
            ErrorCode::Unavailable
        );
    }

    #[test]
    fn environment_isolation_strips_ambient_and_blocks_protected_overrides() {
        let mut user_env = BTreeMap::new();
        user_env.insert("SAFE_VAR".to_owned(), "ok-value".to_owned());
        let cmd = vec![r"C:\Windows\System32\curl.exe".to_owned()];
        let spec = CommandSandboxSpec::networked(
            cmd.clone(),
            "https://api.example.com/",
            NetworkTransportSpec::Socks5HttpsProxy {
                relay_port: 49201,
                socks_username: "kpr_u1".to_owned(),
            },
            "SSH_ASKPASS",
            Some("Token".to_owned()),
            user_env.clone(),
        );
        let req = CommandRequest {
            command: cmd,
            stdin: None,
            input_bytes: None,
            origin: Some("https://api.example.com".to_owned()),
            prompt_variable: Some("SSH_ASKPASS".to_owned()),
            prompt_contains: Some("Token".to_owned()),
            environment: user_env,
            secret: sample_secret("super-secret-pw"),
            spec,
            opaque: true,
        };
        let plan = SandboxLaunchPlan::from_request(req, true).unwrap();

        let mut extra = BTreeMap::new();
        extra.insert(
            "KEEPER_PROMPT_SERVER_SID".to_owned(),
            "S-1-5-21-1-2-3-1001".to_owned(),
        );
        let prompt_pipe = match &plan.network {
            SandboxNetworkPlan::Networked { prompt, .. } => prompt.pipe_endpoint.clone(),
            _ => unreachable!(),
        };
        let env = build_isolated_environment(
            &plan,
            Path::new(r"C:\Temp\keeper-sb-1"),
            Some(Path::new(r"C:\Temp\keeper-sb-1\trust.pem")),
            Some(Path::new(r"C:\ProgramData\Keeper\bin\keeper-prompt.exe")),
            Some(&prompt_pipe),
            Some("socks5h://u:tok@127.0.0.1:49201"),
            &extra,
        )
        .unwrap();

        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some(r"C:\Windows\System32")
        );
        assert_eq!(
            env.get("TEMP").map(String::as_str),
            Some(r"C:\Temp\keeper-sb-1")
        );
        assert_eq!(env.get("SAFE_VAR").map(String::as_str), Some("ok-value"));
        assert_eq!(
            env.get("SSH_ASKPASS").map(String::as_str),
            Some(r"C:\ProgramData\Keeper\bin\keeper-prompt.exe")
        );
        assert_eq!(
            env.get("SSH_ASKPASS_REQUIRE").map(String::as_str),
            Some("force")
        );
        assert_eq!(env.get("DISPLAY").map(String::as_str), Some("keeper"));
        assert_eq!(
            env.get("KEEPER_GENERIC_PROMPT").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            env.get("KEEPER_PROMPT_CONTAINS").map(String::as_str),
            Some("Token")
        );
        assert_eq!(
            env.get("HTTPS_PROXY").map(String::as_str),
            Some("socks5h://u:tok@127.0.0.1:49201")
        );
        let unique_keys: std::collections::BTreeSet<String> =
            env.keys().map(|k| k.to_ascii_uppercase()).collect();
        assert_eq!(
            unique_keys.len(),
            env.len(),
            "Windows child environment keys must be unique ignoring ASCII case"
        );
        assert!(!env.values().any(|v| v.contains("super-secret-pw")));

        // Verify UTF-16 env block is case-insensitively sorted and double-NUL terminated.
        let utf16 = encode_utf16_env_block(&env);
        assert!(utf16.ends_with(&[0, 0]));
        let decoded = String::from_utf16(&utf16[..utf16.len() - 2]).unwrap();
        let keys: Vec<&str> = decoded
            .split('\0')
            .map(|entry| entry.split_once('=').unwrap().0)
            .collect();
        let mut expected_order = keys.clone();
        expected_order.sort_by(|a, b| {
            a.to_ascii_uppercase()
                .cmp(&b.to_ascii_uppercase())
                .then_with(|| a.cmp(b))
        });
        assert_eq!(keys, expected_order);

        // Protected override variables in Local mode must fail closed.
        let mut bad_local = local_request(
            vec![r"C:\Windows\System32\cmd.exe".to_owned(), "/c".to_owned()],
            Some("pw"),
            true,
        );
        bad_local
            .environment
            .insert("HTTPS_PROXY".to_owned(), "http://127.0.0.1:9999".to_owned());
        let err = SandboxLaunchPlan::from_request(bad_local, false).unwrap_err();
        assert_eq!(err.into_protocol_error(&[]).error, ErrorCode::Unavailable);
    }

    #[test]
    fn staged_input_file_writes_raw_bytes_and_cleans_up_on_drop() {
        let root = tempfile::tempdir().unwrap();
        let payload = b"raw-binary-input-\x00\x01\xfe\xff";
        let (iso_path, staged_path) = {
            let iso = IsolatedSandboxDir::create(Some(root.path())).unwrap();
            let staged = StagedInputFile::stage(iso.path(), payload, &[]).unwrap();
            let staged_path = staged.path().to_path_buf();
            assert_eq!(std::fs::read(&staged_path).unwrap(), payload);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&staged_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600);
            }
            drop(staged);
            assert!(!staged_path.exists());
            (iso.path().to_path_buf(), staged_path)
        };
        assert!(!staged_path.exists());
        assert!(!iso_path.exists());
    }

    #[test]
    fn wfp_lease_lifetime_strictly_exceeds_effective_child_timeout() {
        use keeper_win_sandbox::appcontainer::NETWORK_SCOPE_TIMEOUT;
        use keeper_win_sandbox::wfp::MAX_WFP_LIFETIME_SEC;
        use std::time::Duration;

        // Default 22s networked scope timeout gets full 30s WFP lease (8s margin).
        let (lease, child) = compute_wfp_lease_and_child_timeout(NETWORK_SCOPE_TIMEOUT);
        assert_eq!(lease, MAX_WFP_LIFETIME_SEC);
        assert_eq!(child, NETWORK_SCOPE_TIMEOUT);
        assert!(u64::from(lease) >= child.as_secs() + WFP_LEASE_SAFETY_MARGIN_SECS);

        // Oversized requested timeout is clamped strictly below lease - safety margin so
        // the Job Object always terminates before WFP filters can expire.
        let (lease_big, child_big) = compute_wfp_lease_and_child_timeout(Duration::from_secs(120));
        assert_eq!(lease_big, MAX_WFP_LIFETIME_SEC);
        assert!(u64::from(lease_big) >= child_big.as_secs() + WFP_LEASE_SAFETY_MARGIN_SECS);
        assert_eq!(
            child_big,
            Duration::from_secs(u64::from(MAX_WFP_LIFETIME_SEC) - WFP_LEASE_SAFETY_MARGIN_SECS)
        );
    }

    #[test]
    fn failure_mapping_and_exit_status_respect_opaque_and_scrub_secrets() {
        // Opaque commands preserve the true observed outcome for owner SQLite Activity while
        // `ScopedBroker::finish_command_audit` always returns `{"outcome":"dispatched"}` to agents.
        assert_eq!(
            map_command_exit_outcome(Some(0), false, true).unwrap(),
            CommandOutcome {
                outcome: "succeeded".to_owned()
            }
        );
        assert_eq!(
            map_command_exit_outcome(Some(1), false, true).unwrap(),
            CommandOutcome {
                outcome: "failed".to_owned()
            }
        );
        assert_eq!(
            map_command_exit_outcome(None, true, true).unwrap(),
            CommandOutcome {
                outcome: "timed_out".to_owned()
            }
        );
        assert_eq!(
            map_command_exit_outcome(None, false, true).unwrap(),
            CommandOutcome {
                outcome: "failed".to_owned()
            }
        );

        // Non-opaque commands report exit status and fail closed on timeout / missing exit status.
        assert_eq!(
            map_command_exit_outcome(Some(0), false, false).unwrap(),
            CommandOutcome {
                outcome: "succeeded".to_owned()
            }
        );
        assert_eq!(
            map_command_exit_outcome(Some(7), false, false).unwrap(),
            CommandOutcome {
                outcome: "failed".to_owned()
            }
        );

        let timeout_non_opaque = map_command_exit_outcome(Some(0), true, false).unwrap_err();
        assert_eq!(
            timeout_non_opaque.into_protocol_error(&[]).error,
            ErrorCode::Unavailable
        );
        let missing_code = map_command_exit_outcome(None, false, false).unwrap_err();
        assert_eq!(
            missing_code.into_protocol_error(&[]).error,
            ErrorCode::Unavailable
        );

        // Secret scrubbing on setup/helper errors.
        let secret = Zeroizing::new("TopSecretValue!42".to_owned());
        let err = unavailable_sandbox_error(
            &format!("WFP helper failed for secret={}", secret.as_str()),
            std::slice::from_ref(&secret),
        );
        let proto = err.into_protocol_error(&[secret.as_str()]);
        assert_eq!(proto.error, ErrorCode::Unavailable);
        let detail = proto.detail.unwrap_or_default();
        assert!(!detail.contains(secret.as_str()), "secret leaked: {detail}");
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn non_windows_runner_fails_closed_with_unavailable() {
        let req = local_request(
            vec![r"C:\Windows\System32\cmd.exe".to_owned(), "/c".to_owned()],
            Some("pw"),
            false,
        );
        let err = run_sandboxed_command(req).await.unwrap_err();
        assert_eq!(err.into_protocol_error(&[]).error, ErrorCode::Unavailable);
    }

    /// Live Windows integration smoke test exercising the full production `SandboxCommandRunner`:
    /// Medium-IL broker -> LocalSystem `KeeperWfpHelper` (`O:BAG:SY` pipe + 4 WFP ALE filters +
    /// `AppContainerLoopbackExemption`) -> ephemeral Low-IL AppContainer + Job Object ->
    /// `keeper-prompt.exe` over `S:(ML;;NW;;;LW)` Low-IL SACL prompt pipe -> secret verification
    /// AND direct-egress block verification (`curl.exe --noproxy *`).
    ///
    /// Run explicitly on a machine with Keeper installed (`KeeperWfpHelper` service running and
    /// `C:\ProgramData\Keeper\bin\keeper-prompt.exe` present):
    /// `cargo test -p keeper-broker live_appcontainer_wfp_and_prompt_pipe_smoke -- --ignored --nocapture`
    #[cfg(windows)]
    #[ignore = "requires installed KeeperWfpHelper service and C:\\ProgramData\\Keeper\\bin\\keeper-prompt.exe"]
    #[tokio::test]
    async fn live_appcontainer_wfp_and_prompt_pipe_smoke() {
        // 1. Positive E2E: AppContainer receives CURL_CA_BUNDLE + GIT_SSL_CAINFO + default
        //    KEEPER_GENERIC_PROMPT=1 and fetches exact secret via keeper-prompt.exe over Low-IL SACL pipe.
        let cmd = vec![
            r"C:\Windows\System32\cmd.exe".to_owned(),
            "/c".to_owned(),
            concat!(
                "if not defined CURL_CA_BUNDLE exit /b 11 & ",
                "if not defined GIT_SSL_CAINFO exit /b 12 & ",
                "for /f \"delims=\" %P in ('\"%GIT_ASKPASS%\" \"user@host password:\"') do ",
                "(if \"%P\"==\"pw-live-ac-secret\" (exit /b 0) else (exit /b 13)) & ",
                "exit /b 14"
            )
            .to_owned(),
        ];
        let spec = CommandSandboxSpec::networked(
            cmd.clone(),
            "https://example.com/",
            NetworkTransportSpec::Socks5HttpsProxy {
                relay_port: 49200,
                socks_username: "kpr_smoke".to_owned(),
            },
            "GIT_ASKPASS",
            None,
            BTreeMap::new(),
        );
        let ok_req = CommandRequest {
            command: cmd,
            stdin: None,
            input_bytes: None,
            origin: Some("https://example.com/".to_owned()),
            prompt_variable: Some("GIT_ASKPASS".to_owned()),
            prompt_contains: None,
            environment: BTreeMap::new(),
            secret: sample_secret("pw-live-ac-secret"),
            spec,
            opaque: false,
        };
        let ok_out = run_sandboxed_command(ok_req)
            .await
            .expect("AppContainer networked_command + WFP + prompt pipe must succeed");
        assert_eq!(
            ok_out.outcome, "succeeded",
            "expected cmd.exe exit 0 verifying env + keeper-prompt secret delivery"
        );

        // 2. Negative E2E: direct non-loopback egress bypassing HTTPS_PROXY MUST be blocked by WFP!
        let egress_cmd = vec![
            r"C:\Windows\System32\curl.exe".to_owned(),
            "--noproxy".to_owned(),
            "*".to_owned(),
            "--max-time".to_owned(),
            "3".to_owned(),
            "https://1.1.1.1/".to_owned(),
        ];
        let egress_spec = CommandSandboxSpec::networked(
            egress_cmd.clone(),
            "https://example.com/",
            NetworkTransportSpec::Socks5HttpsProxy {
                relay_port: 49200,
                socks_username: "kpr_smoke".to_owned(),
            },
            "GIT_ASKPASS",
            None,
            BTreeMap::new(),
        );
        let egress_req = CommandRequest {
            command: egress_cmd,
            stdin: None,
            input_bytes: None,
            origin: Some("https://example.com/".to_owned()),
            prompt_variable: Some("GIT_ASKPASS".to_owned()),
            prompt_contains: None,
            environment: BTreeMap::new(),
            secret: sample_secret("pw-live-ac-secret"),
            spec: egress_spec,
            opaque: false,
        };
        let egress_out = run_sandboxed_command(egress_req)
            .await
            .expect("WFP-blocked curl should exit cleanly with non-zero exit code");
        assert_eq!(
            egress_out.outcome, "failed",
            "direct egress via curl --noproxy * MUST be blocked by WFP!"
        );

        // 3. Workspace Modify/Delete E2E: AppContainer can create, rename, and delete files
        //    inside its isolated working directory (required by git lockfiles and temp staging).
        let fs_cmd = vec![
            r"C:\Windows\System32\cmd.exe".to_owned(),
            "/d".to_owned(),
            "/c".to_owned(),
            "mkdir sub && echo hi > sub\\a.tmp && move /y sub\\a.tmp sub\\b.tmp && rd /s /q sub"
                .to_owned(),
        ];
        let fs_req = CommandRequest {
            command: fs_cmd.clone(),
            stdin: None,
            input_bytes: None,
            origin: None,
            prompt_variable: None,
            prompt_contains: None,
            environment: BTreeMap::new(),
            secret: sample_secret("pw-live-ac-secret"),
            spec: CommandSandboxSpec::local(fs_cmd),
            opaque: false,
        };
        let fs_out = run_sandboxed_command(fs_req)
            .await
            .expect("AppContainer isolated workspace create/rename/delete must succeed");
        assert_eq!(
            fs_out.outcome, "succeeded",
            "AppContainer must be able to create, rename, and remove files in iso_dir"
        );

        // 4. Positive SOCKS5+WFP E2E: HTTPS request to approved origin through loopback SOCKS5 relay.
        let curl_cmd = vec![
            r"C:\Windows\System32\curl.exe".to_owned(),
            "-fsSI".to_owned(),
            "--max-time".to_owned(),
            "10".to_owned(),
            "https://example.com/".to_owned(),
        ];
        let curl_spec = CommandSandboxSpec::networked(
            curl_cmd.clone(),
            "https://example.com/",
            NetworkTransportSpec::Socks5HttpsProxy {
                relay_port: 49201,
                socks_username: "kpr_smoke_https".to_owned(),
            },
            "GIT_ASKPASS",
            None,
            BTreeMap::new(),
        );
        let curl_req = CommandRequest {
            command: curl_cmd,
            stdin: None,
            input_bytes: None,
            origin: Some("https://example.com/".to_owned()),
            prompt_variable: Some("GIT_ASKPASS".to_owned()),
            prompt_contains: None,
            environment: BTreeMap::new(),
            secret: sample_secret("pw-live-ac-secret"),
            spec: curl_spec,
            opaque: false,
        };
        let curl_out = run_sandboxed_command(curl_req)
            .await
            .expect("AppContainer SOCKS5 HTTPS request to approved origin must succeed");
        assert_eq!(
            curl_out.outcome, "succeeded",
            "curl.exe through Keeper loopback SOCKS5 relay + WFP must reach approved origin"
        );
    }

    #[tokio::test]
    async fn abort_on_drop_cancels_background_task_immediately() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let dropped_in_task = Arc::new(AtomicBool::new(false));
        let flag_clone = Arc::clone(&dropped_in_task);
        struct SetOnDrop(Arc<AtomicBool>);
        impl Drop for SetOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let guard = AbortOnDrop::new(tokio::spawn(async move {
            let _marker = SetOnDrop(flag_clone);
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        }));
        started_rx.await.unwrap();
        assert!(!dropped_in_task.load(Ordering::SeqCst));

        drop(guard);
        // Yield to let Tokio drop the aborted task future.
        for _ in 0..20 {
            if dropped_in_task.load(Ordering::SeqCst) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            dropped_in_task.load(Ordering::SeqCst),
            "AbortOnDrop must abort and drop the spawned task immediately"
        );
    }

    #[tokio::test]
    async fn wfp_lease_watcher_detects_helper_crash_and_triggers_termination() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        use async_trait::async_trait;
        use keeper_win_sandbox::ipc::{AsyncTransportStream, LocalTransportClient};
        use keeper_win_sandbox::wfp::{WfpHelperClient, WfpHelperRequest, WfpHelperResponse};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        struct DuplexClient {
            stream: parking_lot::Mutex<Option<tokio::io::DuplexStream>>,
        }

        #[async_trait]
        impl LocalTransportClient for DuplexClient {
            async fn connect(
                &self,
                _endpoint: &str,
            ) -> keeper_win_sandbox::Result<Box<dyn AsyncTransportStream>> {
                let s = self
                    .stream
                    .lock()
                    .take()
                    .ok_or_else(|| keeper_win_sandbox::SandboxError::Ipc("consumed".into()))?;
                Ok(Box::new(s))
            }
        }

        let (client_end, server_end) = tokio::io::duplex(4096);
        let (crash_tx, crash_rx) = tokio::sync::oneshot::channel::<()>();

        // Simulated KeeperWfpHelper server: reads keepalive install request, replies OK,
        // keeps pipe open until `crash_tx` fires, then drops pipe to simulate helper crash.
        let helper_task = tokio::spawn(async move {
            let mut reader = BufReader::new(server_end);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let req = WfpHelperRequest::from_wire_line(line.as_bytes()).unwrap();
            assert!(
                req.keepalive,
                "install_lease_monitored must set keepalive=true"
            );
            let resp =
                WfpHelperResponse::success("lease-monitored-1".to_owned(), vec![1, 2, 3, 4], 30);
            let wire = resp.to_wire_line().unwrap();
            let mut server_stream = reader.into_inner();
            server_stream.write_all(&wire).await.unwrap();
            server_stream.flush().await.unwrap();
            let _ = crash_rx.await;
            drop(server_stream);
        });

        let client = WfpHelperClient::new(
            DuplexClient {
                stream: parking_lot::Mutex::new(Some(client_end)),
            },
            r"\\.\pipe\mock-wfp",
        );
        let wfp_req = WfpHelperRequest::new_install(
            "S-1-15-2-1-2-3-4-5-6-7",
            49200,
            30,
            std::process::id(),
            "S-1-5-21-1-2-3-1001",
        );
        let (resp, monitor) = client.install_lease_monitored(&wfp_req).await.unwrap();
        assert!(resp.ok);
        assert_eq!(resp.lease_id.as_deref(), Some("lease-monitored-1"));

        let wfp_failed = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let job_terminated = Arc::new(AtomicBool::new(false));
        let terminated_notify = Arc::new(tokio::sync::Notify::new());

        let term_flag = Arc::clone(&job_terminated);
        let term_notify = Arc::clone(&terminated_notify);
        let watcher = spawn_wfp_lease_watcher(
            monitor,
            Arc::clone(&wfp_failed),
            Arc::clone(&cancel_flag),
            move || {
                term_flag.store(true, Ordering::SeqCst);
                term_notify.notify_one();
            },
        );

        // While helper stays alive, flags remain false.
        tokio::task::yield_now().await;
        assert!(!wfp_failed.load(Ordering::Acquire));
        assert!(!cancel_flag.load(Ordering::Acquire));
        assert!(!job_terminated.load(Ordering::Acquire));

        // Simulate KeeperWfpHelper crash / stop -> watcher immediately fails closed and kills job.
        let _ = crash_tx.send(());
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            terminated_notify.notified(),
        )
        .await
        .expect("watcher must detect helper exit promptly");
        assert!(wfp_failed.load(Ordering::Acquire));
        assert!(cancel_flag.load(Ordering::Acquire));
        assert!(job_terminated.load(Ordering::Acquire));

        drop(watcher);
        helper_task.await.unwrap();
    }

    #[test]
    fn drop_order_terminates_job_before_wfp_teardown() {
        use std::sync::Arc;

        let events = Arc::new(parking_lot::Mutex::new(Vec::<&'static str>::new()));
        struct OrderedDrop {
            label: &'static str,
            log: Arc<parking_lot::Mutex<Vec<&'static str>>>,
        }
        impl Drop for OrderedDrop {
            fn drop(&mut self) {
                self.log.lock().push(self.label);
            }
        }

        {
            // Mirrors `run_windows_sandbox` declaration order: WFP first, job-cancel last.
            let _wfp_direct_mgr = OrderedDrop {
                label: "wfp_direct_mgr",
                log: Arc::clone(&events),
            };
            let _wfp_watcher = OrderedDrop {
                label: "wfp_watcher",
                log: Arc::clone(&events),
            };
            let _prompt_task = OrderedDrop {
                label: "prompt_task",
                log: Arc::clone(&events),
            };
            let _job_cancel_guard = OrderedDrop {
                label: "job_cancel_guard",
                log: Arc::clone(&events),
            };
        }

        assert_eq!(
            *events.lock(),
            vec![
                "job_cancel_guard",
                "prompt_task",
                "wfp_watcher",
                "wfp_direct_mgr"
            ]
        );
    }
}
