//! `keeper-agent` isolated task session launcher (`begin` + `--profile` + `--note`)
//! using fixed owner-only directories and broker endpoint without untrusted env overrides.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand};
use keeper_core::json_guard::{parse_strict_json_bytes, REQUEST_MAX_DEPTH};
use keeper_core::protocol::encode_ndjson_frame;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cli::{
    execute_agent_command, keeper_core_is_printable, AgentCommand, CliContextConfig,
    CliRuntimeConfig,
};
use crate::transport::{CliError, CliTransport, LocalPipeClient};

const MAX_LABEL_CHARS: usize = 160;
const MAX_METADATA_BYTES: u64 = 4096;

/// Top-level `keeper-agent` CLI arguments.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "keeper-agent",
    about = "Use the installed isolated Keeper CLI with a separate profile for each task."
)]
pub struct KeeperAgentArgs {
    /// The task profile returned by `begin`.
    #[arg(long)]
    pub profile: Option<String>,
    /// Short audit note without credentials.
    #[arg(long)]
    pub note: Option<String>,
    /// Subcommand (`begin` or any `keepassxc-agent` command).
    #[command(subcommand)]
    pub command: KeeperAgentCommand,
}

/// Subcommands accepted by `keeper-agent`.
#[derive(Debug, Clone, Subcommand)]
pub enum KeeperAgentCommand {
    /// Initialize a fresh isolated task profile and registration metadata.
    Begin(BeginArgs),
    /// Dispatch any `keepassxc-agent` command using `--profile`.
    #[command(flatten)]
    Agent(AgentCommand),
}

/// Arguments for `keeper-agent begin`.
#[derive(Debug, Clone, Args)]
pub struct BeginArgs {
    /// Human-readable identity describing this agent's role.
    #[arg(long, required = true)]
    pub identity: String,
    /// Human-readable project label for owner review.
    #[arg(long, required = true)]
    pub project: String,
    /// Optional model name reported for owner attribution.
    #[arg(long)]
    pub model: Option<String>,
    /// Optional chat/task label reported for owner attribution.
    #[arg(long)]
    pub chat: Option<String>,
}

/// Registration metadata persisted in `<base_dir>/agent-<uuid4_hex>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMetadata {
    pub identity: String,
    pub project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat: Option<String>,
}

/// JSON output printed by `keeper-agent begin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeginSessionOutput {
    pub profile: String,
    pub identity: String,
    pub project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat: Option<String>,
}

/// Validates readable attribution text (`identity`, `project`, `model`, `chat`, `note`),
/// matching `agent_entrypoint.py:text`.
pub fn validate_label_text(value: &str) -> Result<String, CliError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || value.chars().count() > MAX_LABEL_CHARS
        || !value.chars().all(keeper_core_is_printable)
    {
        return Err(CliError::Usage(
            "Use a readable identity and project, each at most 160 characters.".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates a profile handle of exact form `agent-<32 lowercase hex chars>`.
pub fn is_valid_profile_name(name: &str) -> bool {
    let Some(hex_part) = name.strip_prefix("agent-") else {
        return false;
    };
    hex_part.len() == 32
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Ensures `base_dir` exists with strict owner-only permissions and rejects symlinks/reparse points.
pub fn ensure_session_base_dir(base_dir: &Path) -> Result<(), CliError> {
    let err = || CliError::Usage("Keeper requires an owner-controlled directory.".to_owned());
    match std::fs::symlink_metadata(base_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(err());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            create_private_dir_all(base_dir).map_err(|_| err())?;
        }
        Err(_) => return Err(err()),
    }
    verify_owner_dir(base_dir, true)?;
    Ok(())
}

fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(windows)]
    {
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        create_windows_owner_only_dir(dir, true)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        Ok(())
    }
}

fn create_private_dir_single(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(windows)]
    {
        create_windows_owner_only_dir(dir, false)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        Ok(())
    }
}

fn verify_owner_dir(path: &Path, private: bool) -> Result<(), CliError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| CliError::Usage("Keeper requires an owner-controlled directory.".to_owned()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CliError::Usage(
            "Keeper requires an owner-controlled directory.".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != crate::cli::current_unix_euid() {
            return Err(CliError::Usage(
                "Keeper requires an owner-controlled directory.".to_owned(),
            ));
        }
        let mask = if private { 0o077 } else { 0o067 };
        if (meta.mode() & mask) != 0 {
            return Err(CliError::Usage(
                "Keeper's directory permissions are too broad.".to_owned(),
            ));
        }
    }
    #[cfg(windows)]
    {
        let _ = private;
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CliError::Usage(
                "Keeper requires an owner-controlled directory.".to_owned(),
            ));
        }
        verify_windows_owner_only(path).map_err(|_| {
            CliError::Usage("Keeper's directory permissions are too broad.".to_owned())
        })?;
    }
    Ok(())
}

/// Creates a fresh task session (`agent-<uuid4_hex>.json` and empty `agent-<uuid4_hex>` anchor dir)
/// inside `base_dir` (e.g. `%LOCALAPPDATA%\Keeper\agent-sessions` on Windows).
pub fn create_session(
    base_dir: &Path,
    identity: &str,
    project: &str,
    model: Option<&str>,
    chat: Option<&str>,
) -> Result<BeginSessionOutput, CliError> {
    let metadata = SessionMetadata {
        identity: validate_label_text(identity)?,
        project: validate_label_text(project)?,
        model: match model {
            Some(m) => Some(validate_label_text(m)?),
            None => None,
        },
        chat: match chat {
            Some(c) => Some(validate_label_text(c)?),
            None => None,
        },
    };

    ensure_session_base_dir(base_dir)?;
    let profile = format!("agent-{}", Uuid::new_v4().simple());
    let anchor = base_dir.join(&profile);
    create_private_dir_single(&anchor)
        .map_err(|_| CliError::Usage("Could not create task session directory.".to_owned()))?;

    let meta_path = base_dir.join(format!("{profile}.json"));
    let json_bytes = serde_json::to_vec(&metadata)
        .map_err(|_| CliError::Usage("Could not encode task registration.".to_owned()))?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> io::Result<()> {
        let mut file = opts.open(&meta_path)?;
        file.write_all(&json_bytes)?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        {
            apply_windows_owner_only_acl(&meta_path)
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&meta_path);
        let _ = std::fs::remove_dir(&anchor);
        return Err(CliError::Usage(
            "Could not persist task registration metadata.".to_owned(),
        ));
    }

    Ok(BeginSessionOutput {
        profile,
        identity: metadata.identity,
        project: metadata.project,
        model: metadata.model,
        chat: metadata.chat,
    })
}

/// Validates and loads the profile anchor directory and registration metadata from `base_dir`.
pub fn load_session(base_dir: &Path, profile: &str) -> Result<(PathBuf, SessionMetadata), CliError> {
    if !is_valid_profile_name(profile) {
        return Err(CliError::Usage(
            "Use the profile returned by keeper-agent begin for this task.".to_owned(),
        ));
    }
    ensure_session_base_dir(base_dir)?;

    let meta_path = base_dir.join(format!("{profile}.json"));
    let meta = std::fs::symlink_metadata(&meta_path)
        .map_err(|_| CliError::Usage("The task registration is unavailable or unsafe.".to_owned()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CliError::Usage(
            "The task registration is unavailable or unsafe.".to_owned(),
        ));
    }

    let unsafe_err = || CliError::Usage("The task registration is unavailable or unsafe.".to_owned());
    let file = File::open(&meta_path).map_err(|_| unsafe_err())?;
    let fmeta = file.metadata().map_err(|_| unsafe_err())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !fmeta.is_file()
            || fmeta.dev() != meta.dev()
            || fmeta.ino() != meta.ino()
            || fmeta.uid() != crate::cli::current_unix_euid()
            || (fmeta.mode() & 0o077) != 0
            || fmeta.nlink() != 1
            || fmeta.len() > MAX_METADATA_BYTES
        {
            return Err(unsafe_err());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if !fmeta.is_file()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || fmeta.len() > MAX_METADATA_BYTES
        {
            return Err(unsafe_err());
        }
        verify_windows_owner_only(&meta_path).map_err(|_| unsafe_err())?;
    }

    let mut bytes = Vec::new();
    file.take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unsafe_err())?;
    if bytes.len() as u64 > MAX_METADATA_BYTES {
        return Err(unsafe_err());
    }

    let invalid_err = || CliError::Usage("The task registration is invalid.".to_owned());
    let value = parse_strict_json_bytes(&bytes, REQUEST_MAX_DEPTH).map_err(|_| invalid_err())?;
    let obj = value.as_object().ok_or_else(invalid_err)?;
    if !obj.contains_key("identity") || !obj.contains_key("project") {
        return Err(invalid_err());
    }
    let allowed: BTreeSet<&str> = ["identity", "project", "model", "chat"]
        .into_iter()
        .collect();
    for key in obj.keys() {
        if !allowed.contains(key.as_str()) {
            return Err(invalid_err());
        }
    }

    let get_str = |k: &str| -> Result<String, CliError> {
        let s = obj
            .get(k)
            .and_then(|v| v.as_str())
            .ok_or_else(invalid_err)?;
        validate_label_text(s)
    };
    let get_opt_str = |k: &str| -> Result<Option<String>, CliError> {
        match obj.get(k) {
            None => Ok(None),
            Some(v) => {
                let s = v.as_str().ok_or_else(invalid_err)?;
                Ok(Some(validate_label_text(s)?))
            }
        }
    };

    let metadata = SessionMetadata {
        identity: get_str("identity")?,
        project: get_str("project")?,
        model: get_opt_str("model")?,
        chat: get_opt_str("chat")?,
    };

    let anchor = base_dir.join(profile);
    verify_owner_dir(&anchor, false)?;
    Ok((anchor, metadata))
}

/// Resolves the fixed owner-only session directory without trusting environment overrides.
///
/// - Windows: `<KnownFolder(LocalAppData)>\Keeper\agent-sessions`
/// - Unix: `<passwd home>/.local/state/keeper-agent-sessions`
pub fn default_session_base_dir() -> Result<PathBuf, CliError> {
    #[cfg(windows)]
    {
        let local_app_data = default_windows_local_app_data().map_err(|_| {
            CliError::Usage("Could not resolve local owner session storage.".to_owned())
        })?;
        Ok(local_app_data.join("Keeper").join("agent-sessions"))
    }
    #[cfg(not(windows))]
    {
        let home = unix_passwd_home().ok_or_else(|| {
            CliError::Usage("Could not resolve local owner session storage.".to_owned())
        })?;
        Ok(home.join(".local/state/keeper-agent-sessions"))
    }
}

/// Resolves the fixed owner-installed broker endpoint without trusting environment overrides.
///
/// - Windows: `\\.\pipe\keeper-broker-<OwnerSID>`
/// - Unix: `/run/user/<uid>/keeper-scoped-runner/broker.sock`
pub fn default_broker_endpoint() -> Result<String, CliError> {
    #[cfg(windows)]
    {
        let owner_sid = current_windows_user_sid().map_err(|_| {
            CliError::Usage("Could not resolve owner broker endpoint.".to_owned())
        })?;
        keeper_win_sandbox::ipc::broker_pipe_path(&owner_sid)
            .map_err(|_| CliError::Usage("Could not resolve owner broker endpoint.".to_owned()))
    }
    #[cfg(not(windows))]
    {
        let uid = crate::cli::current_unix_euid();
        Ok(format!("/run/user/{uid}/keeper-scoped-runner/broker.sock"))
    }
}

#[cfg(not(windows))]
fn unix_passwd_home() -> Option<PathBuf> {
    let uid = crate::cli::current_unix_euid().to_string();
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let mut cols = line.split(':');
        let _user = cols.next()?;
        let _pw = cols.next()?;
        let row_uid = cols.next()?;
        let _gid = cols.next()?;
        let _gecos = cols.next()?;
        let home = cols.next()?;
        if row_uid == uid && !home.is_empty() {
            return Some(PathBuf::from(home));
        }
    }
    None
}

/// Runs `keeper-agent` against explicit `session_base_dir`, `broker_endpoint`, `transport`, and stdio.
///
/// Ignores all ambient `KEEPASSXC_AGENT_*`, `LOCALAPPDATA`, `HOME`, and `XDG_*` environment
/// variables so callers cannot spoof task routing or attribution.
pub async fn run_keeper_agent_with<I, S>(
    argv: I,
    session_base_dir: &Path,
    broker_endpoint: &str,
    transport: &dyn CliTransport,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
{
    let parsed = match KeeperAgentArgs::try_parse_from(argv) {
        Ok(p) => p,
        Err(err) => {
            let code = err.exit_code();
            if err.use_stderr() {
                let _ = write!(stderr, "{err}");
            } else {
                let _ = write!(stdout, "{err}");
            }
            return code.clamp(0, 255) as u8;
        }
    };

    match parsed.command {
        KeeperAgentCommand::Begin(args) => {
            match create_session(
                session_base_dir,
                &args.identity,
                &args.project,
                args.model.as_deref(),
                args.chat.as_deref(),
            ) {
                Ok(out) => {
                    if let Ok(frame) = encode_ndjson_frame(&out, usize::MAX) {
                        if stdout.write_all(&frame).is_ok() && stdout.flush().is_ok() {
                            return 0;
                        }
                    }
                    let _ = writeln!(
                        stderr,
                        "Keeper could not connect this task. Open Keeper with agent support installed, or run begin for a fresh task profile."
                    );
                    1
                }
                Err(err) => {
                    let _ = writeln!(stderr, "Keeper: {err}");
                    1
                }
            }
        }
        KeeperAgentCommand::Agent(agent_cmd) => {
            let Some(profile) = parsed.profile.as_deref() else {
                let _ = writeln!(
                    stderr,
                    "Keeper: Start this task with keeper-agent begin and use its returned profile."
                );
                return 1;
            };
            let note = match parsed.note.as_deref() {
                Some(n) => match validate_label_text(n) {
                    Ok(cleaned) => Some(cleaned),
                    Err(err) => {
                        let _ = writeln!(stderr, "Keeper: {err}");
                        return 1;
                    }
                },
                None => None,
            };
            let (anchor, metadata) = match load_session(session_base_dir, profile) {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = writeln!(stderr, "Keeper: {err}");
                    return 1;
                }
            };
            let config = CliRuntimeConfig {
                endpoint: Some(broker_endpoint.to_owned()),
                token_file: Some(anchor.join("token")),
                context: CliContextConfig {
                    identity: Some(metadata.identity),
                    project: Some(metadata.project),
                    model: metadata.model,
                    chat: metadata.chat,
                    chat_id: None,
                    note,
                },
            };
            execute_agent_command(agent_cmd, &config, transport, stdin, stdout, stderr).await
        }
    }
}

/// Production entry point invoked by the `keeper-agent` binary using fixed owner-only paths.
pub async fn run_keeper_agent_binary() -> u8 {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    let Ok(base_dir) = default_session_base_dir() else {
        let _ = writeln!(
            stderr,
            "Keeper could not connect this task. Open Keeper with agent support installed, or run begin for a fresh task profile."
        );
        return 1;
    };
    let Ok(endpoint) = default_broker_endpoint() else {
        let _ = writeln!(
            stderr,
            "Keeper could not connect this task. Open Keeper with agent support installed, or run begin for a fresh task profile."
        );
        return 1;
    };
    let transport = LocalPipeClient::platform_default();
    run_keeper_agent_with(
        std::env::args_os(),
        &base_dir,
        &endpoint,
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await
}

#[cfg(windows)]
mod win_security {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SDDL_REVISION_1: u32 = 1;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const ERROR_ALREADY_EXISTS: i32 = 183;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const FOLDERID_LOCAL_APP_DATA: Guid = Guid {
        data1: 0xF1B32785,
        data2: 0x6FBA,
        data3: 0x4FCF,
        data4: [0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91],
    };

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[repr(C)]
    #[derive(Default)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
        fn CreateDirectoryW(
            lp_path_name: *const u16,
            lp_security_attributes: *mut SecurityAttributes,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorOwner(
            p_security_descriptor: *mut c_void,
            p_owner: *mut *mut c_void,
            lpb_owner_defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            p_object_name: *mut u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetAclInformation(
            p_acl: *mut c_void,
            p_acl_information: *mut c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: u32,
        ) -> i32;
        fn GetAce(p_acl: *mut c_void, dw_ace_index: u32, p_ace: *mut *mut c_void) -> i32;
        fn IsValidSid(p_sid: *mut c_void) -> i32;
        fn GetLengthSid(p_sid: *mut c_void) -> u32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const Guid,
            dw_flags: u32,
            h_token: *mut c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(*mut c_void);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    fn to_wide_null_path(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn to_wide_null_str(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> Result<String, String> {
        if ptr.is_null() {
            return Err("null wide string pointer".to_owned());
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16(slice).map_err(|e| e.to_string())
    }

    fn sid_to_string(sid: *mut c_void) -> Result<String, String> {
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err("invalid Windows SID".to_owned());
        }
        let mut pwstr: *mut u16 = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut pwstr) } == 0 {
            return Err("ConvertSidToStringSidW failed".to_owned());
        }
        let _guard = LocalMemGuard(pwstr.cast());
        let s = unsafe { wide_ptr_to_string(pwstr) }?;
        keeper_win_sandbox::ipc::validate_windows_sid(&s).map_err(|e| e.to_string())?;
        Ok(s)
    }

    pub fn current_windows_user_sid() -> Result<String, String> {
        let mut token: *mut c_void = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err("OpenProcessToken failed".to_owned());
        }
        let _token_guard = HandleGuard(token);

        let mut needed = 0u32;
        let first = unsafe {
            GetTokenInformation(token, TOKEN_USER_CLASS, std::ptr::null_mut(), 0, &mut needed)
        };
        if first == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
                return Err(format!("GetTokenInformation probe failed: {err}"));
            }
        }
        if (needed as usize) < std::mem::size_of::<TokenUser>() {
            return Err("GetTokenInformation returned invalid size".to_owned());
        }
        let mut buf = vec![0u8; needed as usize];
        if unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err("GetTokenInformation failed".to_owned());
        }
        let tu = unsafe { &*(buf.as_ptr() as *const TokenUser) };
        sid_to_string(tu.user.sid)
    }

    pub fn create_windows_owner_only_dir(path: &Path, allow_existing: bool) -> Result<(), String> {
        let owner_sid = current_windows_user_sid()?;
        let sddl = format!("O:{owner_sid}D:P(A;OICI;GA;;;{owner_sid})");
        let sddl_w = to_wide_null_str(&sddl);
        let mut sd: *mut c_void = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_owned());
        }
        let _sd_guard = LocalMemGuard(sd);

        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        let path_w = to_wide_null_path(path);
        if unsafe { CreateDirectoryW(path_w.as_ptr(), &mut sa) } != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if allow_existing && err.raw_os_error() == Some(ERROR_ALREADY_EXISTS) {
            return Ok(());
        }
        Err(format!("CreateDirectoryW failed: {err}"))
    }

    pub fn default_windows_local_app_data() -> Result<PathBuf, String> {
        let mut ptr: *mut u16 = std::ptr::null_mut();
        let hr = unsafe {
            SHGetKnownFolderPath(
                &FOLDERID_LOCAL_APP_DATA,
                0,
                std::ptr::null_mut(),
                &mut ptr,
            )
        };
        if hr != 0 || ptr.is_null() {
            return Err(format!("SHGetKnownFolderPath failed: {hr:#x}"));
        }
        let decoded = unsafe { wide_ptr_to_string(ptr) };
        unsafe {
            CoTaskMemFree(ptr.cast());
        }
        Ok(PathBuf::from(decoded?))
    }

    pub fn apply_windows_owner_only_acl(path: &Path) -> Result<(), String> {
        let owner_sid = current_windows_user_sid()?;
        let is_dir = std::fs::symlink_metadata(path)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        let sddl = if is_dir {
            format!("O:{owner_sid}D:P(A;OICI;GA;;;{owner_sid})")
        } else {
            format!("O:{owner_sid}D:P(A;;GA;;;{owner_sid})")
        };
        let sddl_w = to_wide_null_str(&sddl);
        let mut sd: *mut c_void = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_owned());
        }
        let _sd_guard = LocalMemGuard(sd);

        let mut owner_psid: *mut c_void = std::ptr::null_mut();
        let mut owner_defaulted = 0i32;
        if unsafe { GetSecurityDescriptorOwner(sd, &mut owner_psid, &mut owner_defaulted) } == 0
            || owner_psid.is_null()
        {
            return Err("GetSecurityDescriptorOwner failed".to_owned());
        }

        let mut dacl_present = 0i32;
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let mut dacl_defaulted = 0i32;
        if unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        } == 0
            || dacl_present == 0
            || dacl.is_null()
        {
            return Err("GetSecurityDescriptorDacl failed".to_owned());
        }

        let mut path_w = to_wide_null_path(path);
        let rc = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                owner_psid,
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(format!("SetNamedSecurityInfoW failed with code {rc}"));
        }
        Ok(())
    }

    pub fn verify_windows_owner_only(path: &Path) -> Result<(), String> {
        let owner_sid = current_windows_user_sid()?;
        let path_w = to_wide_null_path(path);
        let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err("path is missing or a reparse point".to_owned());
        }

        let mut file_owner: *mut c_void = std::ptr::null_mut();
        let mut pdacl: *mut c_void = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut file_owner,
                std::ptr::null_mut(),
                &mut pdacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(format!("GetNamedSecurityInfoW failed with code {rc}"));
        }
        let _sd_guard = LocalMemGuard(sd);

        let file_owner_str = sid_to_string(file_owner)?;
        if !file_owner_str.eq_ignore_ascii_case(&owner_sid) {
            return Err("object is not owned by current user".to_owned());
        }
        if pdacl.is_null() {
            return Err("object has a NULL DACL".to_owned());
        }

        let mut acl_info = AclSizeInformation::default();
        if unsafe {
            GetAclInformation(
                pdacl,
                (&mut acl_info as *mut AclSizeInformation).cast(),
                std::mem::size_of::<AclSizeInformation>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            )
        } == 0
        {
            return Err("GetAclInformation failed".to_owned());
        }

        for index in 0..acl_info.ace_count {
            let mut ace_ptr: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(pdacl, index, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Err("GetAce failed".to_owned());
            }
            let header = unsafe { &*(ace_ptr as *const AceHeader) };
            match header.ace_type {
                ACCESS_DENIED_ACE_TYPE => {}
                ACCESS_ALLOWED_ACE_TYPE => {
                    if (header.ace_size as usize) < std::mem::size_of::<AccessAllowedAce>() {
                        return Err("truncated ALLOW ACE".to_owned());
                    }
                    let ace = unsafe { &*(ace_ptr as *const AccessAllowedAce) };
                    let psid = std::ptr::addr_of!(ace.sid_start) as *mut c_void;
                    let sid_offset = std::mem::offset_of!(AccessAllowedAce, sid_start);
                    if unsafe { IsValidSid(psid) } == 0
                        || sid_offset + (unsafe { GetLengthSid(psid) } as usize)
                            > header.ace_size as usize
                    {
                        return Err("invalid ALLOW ACE SID".to_owned());
                    }
                    let sid_str = sid_to_string(psid)?;
                    if !sid_str.eq_ignore_ascii_case(&owner_sid)
                        && !sid_str.eq_ignore_ascii_case(keeper_win_sandbox::paths::LOCAL_SYSTEM_SID)
                    {
                        return Err(format!("untrusted SID {sid_str} has access"));
                    }
                }
                _ => return Err("unsupported ACE type".to_owned()),
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) use win_security::{
    apply_windows_owner_only_acl, create_windows_owner_only_dir, current_windows_user_sid,
    default_windows_local_app_data, verify_windows_owner_only,
};

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use serde_json::{json, Value};
    use tempfile::tempdir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;
    use crate::transport::MockCliTransport;

    #[test]
    fn begin_creates_distinct_profiles_and_supports_unicode_labels() {
        let dir = tempdir().unwrap();
        let base = dir.path().join("agent-sessions");

        let first = create_session(&base, "Build Assistant", "Forgejo Setup", None, None).unwrap();
        let second = create_session(&base, "Build Assistant", "Forgejo Setup", None, None).unwrap();
        assert_ne!(first.profile, second.profile);
        assert!(is_valid_profile_name(&first.profile));
        assert!(is_valid_profile_name(&second.profile));

        for item in [&first, &second] {
            let (anchor, meta) = load_session(&base, &item.profile).unwrap();
            assert_eq!(anchor, base.join(&item.profile));
            assert_eq!(std::fs::read_dir(&anchor).unwrap().count(), 0);
            assert_eq!(meta.identity, "Build Assistant");
            assert_eq!(meta.project, "Forgejo Setup");
            assert_eq!(meta.model, None);
            assert_eq!(meta.chat, None);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(base.join(format!("{}.json", item.profile)))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600);
            }
        }

        // 160 multi-byte Unicode scalar chars round-trip cleanly.
        let owl_160 = "🦉".repeat(160);
        let uni = create_session(
            &base,
            &owl_160,
            &owl_160,
            Some(&owl_160),
            Some(&owl_160),
        )
        .unwrap();
        let (_, uni_meta) = load_session(&base, &uni.profile).unwrap();
        assert_eq!(uni_meta.identity, owl_160);
        assert_eq!(uni_meta.model.as_deref(), Some(owl_160.as_str()));

        // 161 chars rejected.
        let owl_161 = "🦉".repeat(161);
        assert!(create_session(&base, &owl_161, "Proj", None, None).is_err());
        assert!(create_session(&base, "   ", "Proj", None, None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn load_session_rejects_symlinks_shared_permissions_and_bad_profile_names() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let base = dir.path().join("agent-sessions");
        let created = create_session(&base, "Trial", "Tests", None, None).unwrap();
        let meta_path = base.join(format!("{}.json", created.profile));

        // Broad permissions rejected.
        std::fs::set_permissions(&meta_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_session(&base, &created.profile).is_err());

        // Symlink replacement rejected.
        std::fs::remove_file(&meta_path).unwrap();
        std::os::unix::fs::symlink(dir.path().join("unrelated"), &meta_path).unwrap();
        assert!(load_session(&base, &created.profile).is_err());

        assert!(load_session(&base, "default").is_err());
        assert!(load_session(&base, "../other").is_err());
    }

    #[tokio::test]
    async fn keeper_agent_begin_and_profile_dispatch_work_over_mock_transport() {
        let dir = tempdir().unwrap();
        let base = dir.path().join("agent-sessions");
        let (transport, acceptor) = MockCliTransport::channel();
        let fixed_endpoint = r"\\.\pipe\keeper-broker-S-1-5-21-1-2-3-1001";

        let mut stdin = Cursor::new(Vec::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_keeper_agent_with(
            [
                "keeper-agent",
                "begin",
                "--identity",
                "Fresh Agent",
                "--project",
                "Tests",
                "--model",
                "Claude",
                "--chat",
                "Task 42",
            ],
            &base,
            fixed_endpoint,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        let begin_json: Value = serde_json::from_slice(&stdout).unwrap();
        let profile = begin_json["profile"].as_str().unwrap().to_owned();
        assert!(is_valid_profile_name(&profile));

        // Server verifies fixed endpoint and session-derived attribution (ignoring ambient env).
        let server = tokio::spawn(async move {
            let (ep, stream) = acceptor.accept().await.unwrap();
            assert_eq!(ep, fixed_endpoint);
            let (reader, mut writer) = tokio::io::split(stream);
            let mut br = BufReader::new(reader);
            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["operation"], "discover");
            assert_eq!(req["context"]["model"], "Claude");
            assert_eq!(req["context"]["chat"], "Task 42");
            assert_eq!(req["context"]["note"], "List names");
            assert!(req.get("token").is_none());
            writer.write_all(b"{\"vaults\":[]}\n").await.unwrap();
            writer.flush().await.unwrap();
        });

        let mut stdout2 = Vec::new();
        let mut stderr2 = Vec::new();
        let code2 = run_keeper_agent_with(
            [
                "keeper-agent",
                "--profile",
                &profile,
                "--note",
                "List names",
                "discover",
                "--json",
            ],
            &base,
            fixed_endpoint,
            &transport,
            &mut stdin,
            &mut stdout2,
            &mut stderr2,
        )
        .await;
        assert_eq!(code2, 0);
        assert!(stderr2.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&stdout2).unwrap(),
            json!({"vaults": []})
        );
        server.await.unwrap();

        // Unknown --socket option is rejected by clap (exit code 2).
        let mut stdout3 = Vec::new();
        let mut stderr3 = Vec::new();
        let code3 = run_keeper_agent_with(
            ["keeper-agent", "--socket", "/tmp/evil", "discover", "--json"],
            &base,
            fixed_endpoint,
            &transport,
            &mut stdin,
            &mut stdout3,
            &mut stderr3,
        )
        .await;
        assert_ne!(code3, 0);

        // Missing --profile on subcommand is rejected (exit code 1).
        let mut stdout4 = Vec::new();
        let mut stderr4 = Vec::new();
        let code4 = run_keeper_agent_with(
            ["keeper-agent", "discover", "--json"],
            &base,
            fixed_endpoint,
            &transport,
            &mut stdin,
            &mut stdout4,
            &mut stderr4,
        )
        .await;
        assert_eq!(code4, 1);
    }

    #[tokio::test]
    async fn keeper_agent_access_status_and_enrollment_create_token_and_reject_mismatched_identity() {
        let dir = tempdir().unwrap();
        let base = dir.path().join("agent-sessions");
        let (transport, acceptor) = MockCliTransport::channel();
        let fixed_endpoint = r"\\.\pipe\keeper-broker-S-1-5-21-1-2-3-1001";

        let created = create_session(&base, "Forgejo Installer", "Forgejo Setup", None, None).unwrap();
        let profile = created.profile.clone();

        // 1. Uninitialized access status --details --json returns exit 0 with registered identity/project
        let mut stdin = Cursor::new(Vec::new());
        let mut out_status = Vec::new();
        let mut err_status = Vec::new();
        let code_status = run_keeper_agent_with(
            [
                "keeper-agent",
                "--profile",
                &profile,
                "access",
                "status",
                "--details",
                "--json",
            ],
            &base,
            fixed_endpoint,
            &transport,
            &mut stdin,
            &mut out_status,
            &mut err_status,
        )
        .await;
        assert_eq!(code_status, 0);
        let parsed_status: Value = serde_json::from_slice(&out_status).unwrap();
        assert_eq!(parsed_status["status"], "uninitialized");
        assert_eq!(parsed_status["identity"], "Forgejo Installer");
        assert_eq!(parsed_status["project"], "Forgejo Setup");

        // 2. Spoofed identity in access request fails before reaching broker
        let mut bad_req = Cursor::new(
            b"{\"identity\":\"Evil Agent\",\"items\":[{\"label\":\"Secret\",\"metadata\":true}]}\n"
                .to_vec(),
        );
        let mut out_bad = Vec::new();
        let mut err_bad = Vec::new();
        let code_bad = run_keeper_agent_with(
            [
                "keeper-agent",
                "--profile",
                &profile,
                "access",
                "request",
                "--json",
            ],
            &base,
            fixed_endpoint,
            &transport,
            &mut bad_req,
            &mut out_bad,
            &mut err_bad,
        )
        .await;
        assert_eq!(code_bad, 1);
        assert!(out_bad.is_empty());

        // 3. Valid enrollment creates anchor/token and subsequent vaults list reuses that same token
        let server = tokio::spawn(async move {
            let (_ep, s1) = acceptor.accept().await.unwrap();
            let (r1, mut w1) = tokio::io::split(s1);
            let mut br1 = BufReader::new(r1);
            let mut l1 = String::new();
            br1.read_line(&mut l1).await.unwrap();
            let req1: Value = serde_json::from_str(&l1).unwrap();
            assert_eq!(req1["operation"], "request_access");
            assert_eq!(req1["request"]["identity"], "Forgejo Installer");
            assert_eq!(req1["request"]["project"], "Forgejo Setup");
            let cred1 = req1["token"].as_str().unwrap().to_owned();
            assert_eq!(cred1.len(), 64);
            w1.write_all(b"{\"status\":\"pending\"}\n").await.unwrap();
            w1.flush().await.unwrap();

            let (_ep, s2) = acceptor.accept().await.unwrap();
            let (r2, mut w2) = tokio::io::split(s2);
            let mut br2 = BufReader::new(r2);
            let mut l2 = String::new();
            br2.read_line(&mut l2).await.unwrap();
            let req2: Value = serde_json::from_str(&l2).unwrap();
            assert_eq!(req2["operation"], "list_vaults");
            assert_eq!(req2["token"].as_str().unwrap(), cred1);
            w2.write_all(b"{\"vaults\":[]}\n").await.unwrap();
            w2.flush().await.unwrap();
        });

        let mut good_req =
            Cursor::new(b"{\"items\":[{\"label\":\"Item\",\"metadata\":true}]}\n".to_vec());
        let mut out_good = Vec::new();
        let mut err_good = Vec::new();
        let code_good = run_keeper_agent_with(
            [
                "keeper-agent",
                "--profile",
                &profile,
                "--note",
                "Enroll task",
                "access",
                "request",
                "--json",
            ],
            &base,
            fixed_endpoint,
            &transport,
            &mut good_req,
            &mut out_good,
            &mut err_good,
        )
        .await;
        assert_eq!(code_good, 0);
        assert_eq!(
            serde_json::from_slice::<Value>(&out_good).unwrap(),
            json!({"status": "pending"})
        );
        assert!(base.join(&profile).join("token").is_file());

        let mut out_vaults = Vec::new();
        let mut err_vaults = Vec::new();
        let code_vaults = run_keeper_agent_with(
            ["keeper-agent", "--profile", &profile, "vaults", "list", "--json"],
            &base,
            fixed_endpoint,
            &transport,
            &mut stdin,
            &mut out_vaults,
            &mut err_vaults,
        )
        .await;
        assert_eq!(code_vaults, 0);
        assert_eq!(
            serde_json::from_slice::<Value>(&out_vaults).unwrap(),
            json!({"vaults": []})
        );

        server.await.unwrap();
    }

    #[test]
    fn clap_parses_keeper_agent_begin_and_subcommands() {
        assert!(KeeperAgentArgs::try_parse_from([
            "keeper-agent",
            "begin",
            "--identity",
            "Agent",
            "--project",
            "Proj",
        ])
        .is_ok());

        assert!(KeeperAgentArgs::try_parse_from([
            "keeper-agent",
            "--profile",
            "agent-0123456789abcdef0123456789abcdef",
            "--note",
            "Check status",
            "access",
            "status",
            "--details",
            "--json",
        ])
        .is_ok());
    }
}
