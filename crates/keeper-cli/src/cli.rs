//! `keepassxc-agent` CLI parser, strict request/response schema validation,
//! wait polling loops, and token credential storage.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use clap::{Args, Parser, Subcommand, ValueEnum};
use keeper_core::json_guard::{parse_strict_json_bytes, REQUEST_MAX_DEPTH};
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::{
    encode_ndjson_frame, sanitize_error_detail, ErrorCode, ProtocolError, CLIENT_TIMEOUT,
    CONSOLE_OPERATIONS, CONSOLE_SECONDS, GUEST_OPERATIONS, MAX_CONSOLE_REUSE_MINUTES,
    MAX_GUEST_REUSE_MINUTES, MAX_GUEST_TEXT, MAX_SSH_REUSE_MINUTES, MAX_SSH_TIMEOUT,
    MAX_TOKEN_LIFESPAN_DAYS, MAX_WAIT_SECONDS, REQUEST_LIMIT, SSH_OPERATIONS, UPLOAD_LIMIT,
    WORKFLOW_OPERATIONS,
};
use keeper_core::usage::validate_windows_command_path;
use keeper_core::{
    validate_console_inputs, BodyEncoding, ConsoleInputEvent, ConsoleOpenDescriptor,
    GuestWorkflowDescriptor, ProvisionAccountPayload,
};
use serde_json::{json, Map, Number, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::transport::{send_broker_request, CliError, CliTransport, LocalPipeClient};

const USE_TYPES: &[&str] = &[
    "local_command",
    "networked_command",
    "https",
    "https_results",
    "browser",
];
const CREDENTIAL_USE_TYPES: &[&str] = &[
    "local_command",
    "networked_command",
    "https",
    "https_results",
    "browser",
    "https_body",
    "ssh_exec",
    "ssh_sftp",
    "ssh_sudo",
];
const EDIT_STATUSES: &[&str] = &[
    "pending",
    "applying",
    "applied",
    "denied",
    "stale",
    "interrupted",
    "failed",
];
const RESULT_PRIVATE_COLUMNS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "ticket",
    "csrfpreventiontoken",
    "authorization",
    "cookie",
    "setcookie",
    "session",
    "apikey",
    "privatekey",
    "accesstoken",
    "refreshtoken",
    "csrftoken",
    "credential",
    "credentials",
];
const PRIVATE_RESPONSE_HEADERS: &[&str] = &[
    "set-cookie",
    "authorization",
    "authentication-info",
    "x-auth-token",
    "x-csrf-token",
    "proxy-authenticate",
    "www-authenticate",
    "cookie",
];
const ENTRY_EDIT_PERMS: &[&str] = &[
    "update_entry",
    "move_entry",
    "recycle_entry",
    "replace_password",
];
const GROUP_EDIT_PERMS: &[&str] = &[
    "create_entry",
    "create_group",
    "rename_group",
    "move_group",
    "recycle_group",
    "move_into",
];
const ACCESS_STATUSES: &[&str] = &[
    "pending", "active", "disabled", "denied", "removed", "expired",
];
const HTTP_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const HTTP_WRITE_METHODS: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_PNG_BYTES: usize = 700_000;

/// Top-level `keepassxc-agent` CLI arguments.
#[derive(Debug, Clone, Parser)]
#[command(name = "keepassxc-agent", about = "Keeper agent CLI")]
pub struct KeepassxcAgentArgs {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: AgentCommand,
}

/// Complete subcommand tree matching `agent_cli.py`.
#[derive(Debug, Clone, Subcommand)]
pub enum AgentCommand {
    /// List all vault, group and entry names before requesting access.
    Discover(DiscoverArgs),
    /// Request and check a scoped token.
    Access {
        #[command(subcommand)]
        command: AccessCommand,
    },
    /// Request an owner-reviewed vault edit.
    Edits {
        #[command(subcommand)]
        command: EditsCommand,
    },
    /// Check a protected HTTPS write receipt.
    Results {
        #[command(subcommand)]
        command: ResultsCommand,
    },
    /// Review and run a known group of operations together.
    Workflows {
        #[command(subcommand)]
        command: WorkflowsCommand,
    },
    /// Discover vaults in this token's scope.
    Vaults {
        #[command(subcommand)]
        command: VaultsCommand,
    },
    /// Read entry metadata.
    Entries {
        #[command(subcommand)]
        command: EntriesCommand,
    },
    /// Read a credential-use descriptor from stdin, or run a legacy configured action.
    Use(UseArgs),
    /// Privately provision an account from a Keeper entry.
    Accounts {
        #[command(subcommand)]
        command: AccountsCommand,
    },
    /// Open or use an owner-approved guest console.
    Console {
        #[command(subcommand)]
        command: ConsoleCommand,
    },
    /// Run or check commands at an approved guest endpoint.
    Guest {
        #[command(subcommand)]
        command: GuestCommand,
    },
    /// Use a Keeper credential with an approved isolated command.
    Run(RunArgs),
    /// Run commands or transfer files over an approved SSH connection.
    Ssh {
        #[command(subcommand)]
        command: SshCommand,
    },
}

fn parse_required_json_flag(s: &str) -> Result<bool, String> {
    match s {
        "true" => Ok(true),
        _ => Err("must be passed as --json".to_owned()),
    }
}

/// Helper macro/pattern note: in `clap 4`, a `bool` flag with `required = true` and
/// `num_args = 0` + `default_missing_value = "true"` enforces that `--json` is explicitly passed.
fn parse_uuid_arg(raw: &str) -> Result<String, String> {
    normalize_uuid(raw).map_err(|_| "Expected a request UUID.".to_owned())
}

/// Optional metadata fields exposed to `entries list --field`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum EntryField {
    Username,
    Url,
    Notes,
    HasTotp,
    CustomAttributeKeys,
    Attachments,
}

impl EntryField {
    /// Wire field name string.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::Url => "url",
            Self::Notes => "notes",
            Self::HasTotp => "has_totp",
            Self::CustomAttributeKeys => "custom_attribute_keys",
            Self::Attachments => "attachments",
        }
    }
}

/// `discover` arguments.
#[derive(Debug, Clone, Args)]
pub struct DiscoverArgs {
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
    /// Return the catalog for one vault.
    #[arg(long)]
    pub vault: Option<String>,
    /// List vault names and status without group or entry rows.
    #[arg(long)]
    pub summary: bool,
    /// Case-insensitive substring filter on vault names, group paths, and entry titles.
    #[arg(long)]
    pub query: Option<String>,
}

/// `access` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum AccessCommand {
    /// Read a new token or permission-change request from stdin.
    Request(JsonOnlyArgs),
    /// Check this profile's token.
    Status(AccessStatusArgs),
    /// Request to extend this token's life span.
    Extend(AccessExtendArgs),
    /// Give up this token's access to one entry.
    Release(AccessReleaseArgs),
}

/// Shared `--json` required args.
#[derive(Debug, Clone, Args)]
pub struct JsonOnlyArgs {
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `access status` arguments.
#[derive(Debug, Clone, Args)]
pub struct AccessStatusArgs {
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
    /// Show the registered identity, project, attribution, and permission scope.
    #[arg(long)]
    pub details: bool,
}

/// `access extend` arguments.
#[derive(Debug, Clone, Args)]
pub struct AccessExtendArgs {
    /// Optional requested life span in days (1-365; defaults to owner setting).
    #[arg(long, value_name = "DAYS")]
    pub days: Option<i64>,
    /// Optional extension request UUID for idempotent retries.
    #[arg(long, value_parser = parse_uuid_arg)]
    pub id: Option<String>,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `access release` arguments.
#[derive(Debug, Clone, Args)]
pub struct AccessReleaseArgs {
    /// Vault UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub vault: String,
    /// Entry UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub entry: String,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `edits` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum EditsCommand {
    /// Read an edit request as JSON from stdin.
    Request(JsonOnlyArgs),
    /// Check the status of an edit request.
    Status(EditsStatusArgs),
}

/// `edits status` arguments.
#[derive(Debug, Clone, Args)]
pub struct EditsStatusArgs {
    /// Request UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub request: String,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `results` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum ResultsCommand {
    /// Check a write receipt status.
    Status(ResultsStatusArgs),
}

/// `results status` arguments.
#[derive(Debug, Clone, Args)]
pub struct ResultsStatusArgs {
    /// Write receipt UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub receipt: String,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `workflows` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum WorkflowsCommand {
    /// Read the workflow manifest from stdin.
    Request(WorkflowsRequestArgs),
    /// Check the current workflow authorization and step receipts.
    Status(WorkflowsStatusArgs),
    /// Run a named step from the approved manifest.
    Run(WorkflowsRunArgs),
}

/// `workflows request` arguments.
#[derive(Debug, Clone, Args)]
pub struct WorkflowsRequestArgs {
    /// Request a fresh token limited to this workflow.
    #[arg(long)]
    pub register: bool,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `workflows status` arguments.
#[derive(Debug, Clone, Args)]
pub struct WorkflowsStatusArgs {
    /// Workflow UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub workflow: String,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `workflows run` arguments.
#[derive(Debug, Clone, Args)]
pub struct WorkflowsRunArgs {
    /// Workflow UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub workflow: String,
    /// Step name to execute.
    #[arg(long, required = true)]
    pub step: String,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `vaults` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum VaultsCommand {
    /// List vaults available to the active token.
    List(JsonOnlyArgs),
}

/// `entries` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum EntriesCommand {
    /// List approved entry metadata.
    List(EntriesListArgs),
}

/// `entries list` arguments.
#[derive(Debug, Clone, Args)]
pub struct EntriesListArgs {
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
    /// Scoped vault ID.
    #[arg(long)]
    pub vault: Option<String>,
    /// Include an additional approved metadata field.
    #[arg(long = "field", value_enum)]
    pub field: Vec<EntryField>,
    /// Legacy suppressed option.
    #[arg(long, hide = true)]
    pub include_reviewed: bool,
}

/// `use` arguments.
#[derive(Debug, Clone, Args)]
pub struct UseArgs {
    /// Scoped vault ID.
    #[arg(long)]
    pub vault: Option<String>,
    /// Entry UUID.
    #[arg(long, required = true)]
    pub entry: String,
    /// Legacy owner-configured action ID; omit to read a usage descriptor.
    #[arg(long)]
    pub action: Option<String>,
    /// Track a protected HTTPS write under this UUID.
    #[arg(long, value_parser = parse_uuid_arg)]
    pub receipt: Option<String>,
    /// Optional lowercase hex SHA-256 certificate pin for HTTPS usage.
    #[arg(long)]
    pub certificate_sha256: Option<String>,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `accounts` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum AccountsCommand {
    /// Provision an account from a Keeper entry.
    Provision(AccountsProvisionArgs),
}

/// `accounts provision` arguments.
#[derive(Debug, Clone, Args)]
pub struct AccountsProvisionArgs {
    /// Vault UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub vault: String,
    /// Approved administrative entry UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub entry: String,
    /// Separate account entry UUID in the same vault.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub account: String,
    /// Write receipt UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub receipt: String,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `console` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum ConsoleCommand {
    /// Read the console connection descriptor from stdin.
    Open(ConsoleOpenArgs),
    /// View console status or screenshot.
    View(ConsoleViewArgs),
    /// Send keyboard or mouse input events from stdin.
    Input(ConsoleHandleArgs),
    /// Close an open console session.
    Close(ConsoleHandleArgs),
    /// Wait for a console frame change.
    Wait(ConsoleWaitArgs),
}

/// `console open` arguments.
#[derive(Debug, Clone, Args)]
pub struct ConsoleOpenArgs {
    /// Vault UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub vault: String,
    /// Entry UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub entry: String,
    /// Ask to reopen this pinned connection for up to 60 minutes.
    #[arg(long = "reuse-for", value_name = "MINUTES")]
    pub reuse_for: Option<i64>,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// Mutually exclusive output selector for `console view`.
#[derive(Debug, Clone, Args)]
#[group(required = true, multiple = false)]
pub struct ConsoleViewMode {
    /// Output raw PNG binary bytes to stdout.
    #[arg(long)]
    pub png: bool,
    /// Emit JSON with base64 PNG image.
    #[arg(long)]
    pub json: bool,
    /// Report screen changes without returning an image.
    #[arg(long)]
    pub status: bool,
}

/// `console view` arguments.
#[derive(Debug, Clone, Args)]
pub struct ConsoleViewArgs {
    /// Console handle UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub console: String,
    #[command(flatten)]
    pub mode: ConsoleViewMode,
}

/// `console input` / `console close` arguments.
#[derive(Debug, Clone, Args)]
pub struct ConsoleHandleArgs {
    /// Console handle UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub console: String,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `console wait` arguments.
#[derive(Debug, Clone, Args)]
pub struct ConsoleWaitArgs {
    /// Console handle UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub console: String,
    /// Wait timeout in seconds (1-60, default 30).
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    pub timeout: i64,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `guest` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum GuestCommand {
    /// Read a guest workflow and command from stdin as JSON.
    Run(GuestRunArgs),
    /// Read the approved result fields for a guest job.
    Status(GuestReceiptArgs),
    /// Give up this profile's job status handle.
    Release(GuestReceiptArgs),
    /// Wait for a projected status field to equal a JSON scalar.
    Wait(GuestWaitArgs),
}

/// `guest run` arguments.
#[derive(Debug, Clone, Args)]
pub struct GuestRunArgs {
    /// Vault UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub vault: String,
    /// Entry UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub entry: String,
    /// Ask to reuse this endpoint for up to 60 minutes.
    #[arg(long = "reuse-for", value_name = "MINUTES")]
    pub reuse_for: Option<i64>,
    /// Write receipt UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub receipt: String,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `guest status` / `guest release` arguments.
#[derive(Debug, Clone, Args)]
pub struct GuestReceiptArgs {
    /// Write receipt UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub receipt: String,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `guest wait` arguments.
#[derive(Debug, Clone, Args)]
pub struct GuestWaitArgs {
    /// Projected result field name to match.
    #[arg(long, required = true, value_name = "FIELD")]
    pub until: String,
    /// JSON scalar value expected for `--until`.
    #[arg(long = "equals-json", required = true, value_name = "VALUE")]
    pub equals_json: String,
    /// Wait timeout in seconds (1-60, default 30).
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    pub timeout: i64,
    /// Write receipt UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub receipt: String,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `run` arguments.
#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    /// Scoped vault ID.
    #[arg(long)]
    pub vault: Option<String>,
    /// Entry UUID.
    #[arg(long, required = true)]
    pub entry: String,
    /// Legacy approved command action ID.
    #[arg(long)]
    pub action: Option<String>,
    /// Exact approved network destination (`https://` or `tcp://host:port`).
    #[arg(long)]
    pub origin: Option<String>,
    /// Private credential prompt variable ending in `_ASKPASS`.
    #[arg(long)]
    pub prompt_variable: Option<String>,
    /// Literal text identifying the credential prompt; defaults to `password`.
    #[arg(long)]
    pub prompt_contains: Option<String>,
    /// Nonsecret JSON environment for a dynamic networked command.
    #[arg(long)]
    pub environment_json: Option<String>,
    /// Read an approved input file from stdin.
    #[arg(long)]
    pub input: bool,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
    /// Exact approved executable and literal arguments.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

/// `ssh` subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum SshCommand {
    /// Run a command on an approved SSH host.
    Exec(SshExecArgs),
    /// Upload a file over SFTP.
    Upload(SshUploadArgs),
    /// Download a file over SFTP.
    Download(SshDownloadArgs),
}

/// Shared options for `ssh exec`, `ssh upload`, and `ssh download`.
#[derive(Debug, Clone, Args)]
pub struct SshCommonArgs {
    /// Vault UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub vault: String,
    /// Entry UUID.
    #[arg(long, required = true, value_parser = parse_uuid_arg)]
    pub entry: String,
    /// Approved `ssh://` origin.
    #[arg(long, required = true)]
    pub origin: String,
    /// Optional entry attachment filename for an SSH private key.
    #[arg(long)]
    pub attachment: Option<String>,
    /// Optional SSH host key fingerprint.
    #[arg(long)]
    pub host_key_sha256: Option<String>,
    /// Timeout in seconds (1-120).
    #[arg(long, value_name = "SECONDS")]
    pub timeout: Option<i64>,
    /// Reuse window in minutes (1-60).
    #[arg(long = "reuse-for", value_name = "MINUTES")]
    pub reuse_for: Option<i64>,
    /// Emit JSON.
    #[arg(long, required = true, num_args = 0, default_missing_value = "true", value_parser = parse_required_json_flag)]
    pub json: bool,
}

/// `ssh exec` arguments.
#[derive(Debug, Clone, Args)]
pub struct SshExecArgs {
    /// Remote shell command (omit to read `{"command": ...}` JSON from stdin).
    #[arg(long)]
    pub command: Option<String>,
    /// Run command with sudo.
    #[arg(long)]
    pub sudo: bool,
    /// Optional separate vault entry UUID for sudo.
    #[arg(long, value_parser = parse_uuid_arg)]
    pub sudo_entry: Option<String>,
    #[command(flatten)]
    pub common: SshCommonArgs,
}

/// `ssh upload` arguments.
#[derive(Debug, Clone, Args)]
pub struct SshUploadArgs {
    /// Destination path on the remote host.
    #[arg(long, required = true)]
    pub remote_path: String,
    /// POSIX file mode (default `0600`).
    #[arg(long, default_value = "0600")]
    pub mode: String,
    /// Read upload bytes from stdin.
    #[arg(long)]
    pub input: bool,
    /// Base64 upload content (mutually exclusive with `--input`).
    #[arg(long)]
    pub content_base64: Option<String>,
    #[command(flatten)]
    pub common: SshCommonArgs,
}

/// Output encoding for `ssh download`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum SshDownloadEncoding {
    Text,
    Base64,
}

impl SshDownloadEncoding {
    /// Wire encoding string.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Base64 => "base64",
        }
    }
}

/// `ssh download` arguments.
#[derive(Debug, Clone, Args)]
pub struct SshDownloadArgs {
    /// Source path on the remote host.
    #[arg(long, required = true)]
    pub remote_path: String,
    /// Output encoding (`text` or `base64`).
    #[arg(long, value_enum, default_value_t = SshDownloadEncoding::Text)]
    pub encoding: SshDownloadEncoding,
    /// Maximum downloaded bytes.
    #[arg(long)]
    pub max_bytes: Option<i64>,
    #[command(flatten)]
    pub common: SshCommonArgs,
}

/// Attribution metadata attached to broker requests and uninitialized `access status --details`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliContextConfig {
    /// Registered/reported identity (enforced on `access request` & `workflows request --register`).
    pub identity: Option<String>,
    /// Registered/reported project (enforced on `access request` & `workflows request --register`).
    pub project: Option<String>,
    /// Reported model name.
    pub model: Option<String>,
    /// Reported chat/session label.
    pub chat: Option<String>,
    /// Reported chat/thread identifier.
    pub chat_id: Option<String>,
    /// Audit note.
    pub note: Option<String>,
}

/// Explicit runtime configuration separating trusted `keeper-agent` from `keepassxc-agent` env lookup.
#[derive(Debug, Clone, Default)]
pub struct CliRuntimeConfig {
    /// Broker endpoint (`\\.\pipe\keeper-broker-<SID>` or Unix socket path).
    pub endpoint: Option<String>,
    /// Path to the profile token file (lazily created on initial enrollment).
    pub token_file: Option<PathBuf>,
    /// Registered attribution and audit context.
    pub context: CliContextConfig,
}

impl CliRuntimeConfig {
    /// Builds `keepassxc-agent` runtime configuration from environment variables
    /// (`KEEPASSXC_AGENT_PIPE` / `KEEPASSXC_AGENT_SOCKET`, `KEEPASSXC_AGENT_TOKEN_FILE`,
    /// and attribution variables).
    pub fn from_env() -> Self {
        let endpoint = std::env::var("KEEPASSXC_AGENT_PIPE")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("KEEPASSXC_AGENT_SOCKET")
                    .ok()
                    .filter(|s| !s.is_empty())
            });
        let token_file = std::env::var_os("KEEPASSXC_AGENT_TOKEN_FILE")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let env_opt = |k: &str| std::env::var(k).ok();
        Self {
            endpoint,
            token_file,
            context: CliContextConfig {
                identity: env_opt("KEEPASSXC_AGENT_IDENTITY"),
                project: env_opt("KEEPASSXC_AGENT_PROJECT"),
                model: env_opt("KEEPASSXC_AGENT_MODEL"),
                chat: env_opt("KEEPASSXC_AGENT_CHAT"),
                chat_id: env_opt("KEEPASSXC_AGENT_CHAT_ID"),
                note: env_opt("KEEPASSXC_AGENT_NOTE"),
            },
        }
    }
}

fn sanitize_context_value(raw: &str, max_chars: usize) -> Option<String> {
    let filtered: String = raw
        .chars()
        .take(640)
        .filter(|c| keeper_core_is_printable(*c))
        .collect();
    let trimmed = filtered.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(max_chars).collect())
    }
}

/// Matches Python `str.isprintable()` via `keeper_core` rules.
pub(crate) fn keeper_core_is_printable(ch: char) -> bool {
    if ch.is_ascii() {
        return (' '..='~').contains(&ch);
    }
    if ch.is_control() || ch.is_whitespace() {
        return false;
    }
    !matches!(
        ch as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

pub(crate) fn is_lower_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Normalizes a UUID string up to 36 chars into canonical lowercase hyphenated format.
pub fn normalize_uuid(value: &str) -> Result<String, &'static str> {
    if value.len() > 36 {
        return Err("UUID exceeds 36 characters.");
    }
    let parsed = Uuid::parse_str(value).map_err(|_| "Invalid UUID string.")?;
    Ok(parsed.hyphenated().to_string())
}

fn is_canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && Uuid::parse_str(value)
            .ok()
            .is_some_and(|u| u.hyphenated().to_string() == value)
}

fn is_json_integer(value: &Value) -> bool {
    matches!(value, Value::Number(n) if n.is_i64() || n.is_u64())
}

fn as_json_i128(value: &Value) -> Option<i128> {
    match value {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i as i128)
            } else {
                n.as_u64().map(|u| u as i128)
            }
        }
        _ => None,
    }
}

fn scalar_matches_typed(row_value: &Value, expected: &Value) -> bool {
    match (row_value, expected) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Number(a), Value::Number(b)) => {
            if (a.is_i64() || a.is_u64()) && (b.is_i64() || b.is_u64()) {
                as_json_i128(row_value) == as_json_i128(expected)
            } else if !(a.is_i64() || a.is_u64()) && !(b.is_i64() || b.is_u64()) {
                a.as_f64() == b.as_f64()
            } else {
                false
            }
        }
        _ => false,
    }
}

fn is_valid_step_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn is_valid_capture_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_http_token(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_safe_header_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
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

fn is_valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && (name.as_bytes()[0].is_ascii_alphabetic() || name.as_bytes()[0] == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_endpoint_target(
    value: &str,
    allowed_schemes: &[Scheme],
    origin: bool,
) -> Result<String, ()> {
    let dest = if origin {
        Destination::parse_origin(value, allowed_schemes).map_err(|_| ())?
    } else {
        Destination::parse(value, allowed_schemes).map_err(|_| ())?
    };
    Ok(dest.url())
}

fn validate_result_pointer(value: &str) -> Result<(), ()> {
    if value.chars().count() > 256 {
        return Err(());
    }
    if value.is_empty() {
        return Ok(());
    }
    if !value.starts_with('/')
        || value.split('/').count() > 17
        || !value.chars().all(keeper_core_is_printable)
    {
        return Err(());
    }
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '~' && !matches!(chars.peek(), Some('0' | '1')) {
            return Err(());
        }
    }
    Ok(())
}

fn validate_result_capture(value: &str) -> Result<(), ()> {
    if let Some(h) = value.strip_prefix("header:") {
        return if is_safe_header_name(h) {
            Ok(())
        } else {
            Err(())
        };
    }
    if let Some(c) = value.strip_prefix("cookie:") {
        return if is_http_token(c, 64) {
            Ok(())
        } else {
            Err(())
        };
    }
    validate_result_pointer(value)
}

fn is_private_column_segment(segment: &str) -> bool {
    let normalized: String = segment
        .chars()
        .filter(|&c| c != '_' && c != '-')
        .flat_map(|c| c.to_lowercase())
        .collect();
    RESULT_PRIVATE_COLUMNS.contains(&normalized.as_str())
}

fn validate_result_columns(cols: &[String]) -> Result<(), ()> {
    if cols.is_empty() || cols.len() > 32 {
        return Err(());
    }
    let mut seen = BTreeSet::new();
    for col in cols {
        if !seen.insert(col.as_str())
            || col.is_empty()
            || col.len() > 128
            || col.starts_with('.')
            || col.ends_with('.')
            || col.contains("..")
            || !col
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err(());
        }
        for seg in col.split('.') {
            if seg.is_empty() || is_private_column_segment(seg) {
                return Err(());
            }
        }
    }
    Ok(())
}

fn validate_result_path(value: &str) -> Result<(), ()> {
    if value.is_empty()
        || value.len() > 2048
        || !value.starts_with('/')
        || value.starts_with("//")
        || !value.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || value.contains('?')
        || value.contains('#')
        || value.contains('\\')
        || value.contains("{{")
    {
        return Err(());
    }
    Ok(())
}

fn validate_result_map(value: &Value, limit: usize) -> Result<&Map<String, Value>, ()> {
    let map = value.as_object().ok_or(())?;
    if map.len() > limit {
        return Err(());
    }
    for (k, v) in map {
        let vs = v.as_str().ok_or(())?;
        if k.is_empty()
            || k.chars().count() > 256
            || !k.chars().all(keeper_core_is_printable)
            || vs.chars().count() > 2048
            || !vs.chars().all(keeper_core_is_printable)
        {
            return Err(());
        }
    }
    Ok(map)
}

fn find_unexpected_keys(obj: &Map<String, Value>, allowed: &[&str]) -> Vec<String> {
    let mut extra: Vec<String> = obj
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .cloned()
        .collect();
    extra.sort_unstable();
    extra
}

fn find_missing_keys(obj: &Map<String, Value>, required: &[&str]) -> Vec<String> {
    let mut missing: Vec<String> = required
        .iter()
        .filter(|k| !obj.contains_key(**k))
        .map(|k| (*k).to_owned())
        .collect();
    missing.sort_unstable();
    missing
}

fn cli_invalid_detail(msg: &str, fallback: &str) -> CliError {
    let cleaned = sanitize_error_detail(msg).unwrap_or_else(|| fallback.to_owned());
    CliError::protocol(ErrorCode::InvalidRequest, Some(&cleaned))
}

fn validate_cli_guest_command(cmd: &str, body_type: BodyEncoding) -> Result<(), String> {
    if cmd.is_empty() || cmd.len() > MAX_GUEST_TEXT || !cmd.is_ascii() {
        return Err(format!(
            "command must be a non-empty ASCII string of at most {MAX_GUEST_TEXT} bytes."
        ));
    }
    for ch in cmd.chars() {
        if ch == '\0' || (!keeper_core_is_printable(ch) && !matches!(ch, '\n' | '\r' | '\t')) {
            return Err(
                "command must not contain NUL or non-printable control characters (only \\n, \\r, and \\t are allowed)."
                    .to_owned(),
            );
        }
        if body_type == BodyEncoding::Form && matches!(ch, '\n' | '\r' | '\t') {
            return Err(
                "command with body_type 'form' cannot contain line breaks or tabs; use body_type 'json' for multiline commands."
                    .to_owned(),
            );
        }
    }
    Ok(())
}

/// Validates a vault edit request matching `agent_cli.py:edit_request`.
pub fn validate_edit_request(data: &Value) -> Result<Value, String> {
    let obj = data
        .as_object()
        .ok_or_else(|| "Vault edit request must be a JSON object.".to_owned())?;
    let operation = obj
        .get("operation")
        .and_then(Value::as_str)
        .ok_or_else(|| "Vault edit request requires a string 'operation' field.".to_owned())?;

    let (refs, mandatory, extra): (&[&str], &[&str], &[&str]) = match operation {
        "create_entry" => (&["parent"], &["title"], &["username", "url", "notes"]),
        "update_entry" => (&["entry"], &[], &["title", "username", "url", "notes"]),
        "create_group" => (&["parent"], &["name"], &[]),
        "rename_group" => (&["group"], &["name"], &[]),
        "move_entry" => (&["entry", "parent"], &[], &[]),
        "move_group" => (&["group", "parent"], &[], &[]),
        "recycle_entry" => (&["entry"], &[], &[]),
        "recycle_group" => (&["group"], &[], &[]),
        "replace_password" => (&["entry"], &[], &[]),
        _ => {
            return Err(
                "Unsupported vault edit operation (expected create_entry, update_entry, create_group, rename_group, move_entry, move_group, recycle_entry, recycle_group, or replace_password)."
                    .to_owned(),
            );
        }
    };

    let mut required: BTreeSet<&str> = ["id", "operation", "vault"].into_iter().collect();
    required.extend(refs.iter().copied());
    if operation == "replace_password" {
        required.insert("password_source");
    }
    if operation == "replace_password"
        || (operation == "create_entry" && obj.contains_key("password_source"))
    {
        let src = obj
            .get("password_source")
            .and_then(Value::as_str)
            .ok_or_else(|| "password_source must be 'owner' or 'generate'.".to_owned())?;
        if src != "owner" && src != "generate" {
            return Err("password_source must be 'owner' or 'generate'.".to_owned());
        }
    }
    let mut allowed = required.clone();
    allowed.insert("fields");
    if operation == "create_entry" {
        allowed.insert("password_source");
    }
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|req| !obj.contains_key(*req))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "Missing required field(s) for {operation}: {}.",
            missing.join(", ")
        ));
    }
    let mut unexpected: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|key| !allowed.contains(key))
        .collect();
    if !unexpected.is_empty() {
        unexpected.sort_unstable();
        return Err(format!(
            "Unexpected field(s) in vault edit request for {operation}: {}.",
            unexpected.join(", ")
        ));
    }

    let empty_map = Map::new();
    let fields = match obj.get("fields") {
        Some(v) => v
            .as_object()
            .ok_or_else(|| "Vault edit 'fields' must be a JSON object.".to_owned())?,
        None => &empty_map,
    };
    let mut allowed_fields: BTreeSet<&str> = mandatory.iter().copied().collect();
    allowed_fields.extend(extra.iter().copied());
    let missing_fields: Vec<&str> = mandatory
        .iter()
        .copied()
        .filter(|req| !fields.contains_key(*req))
        .collect();
    if !missing_fields.is_empty() {
        return Err(format!(
            "Missing required fields entry for {operation}: {}.",
            missing_fields.join(", ")
        ));
    }
    let mut unexpected_fields: Vec<&str> = fields
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed_fields.contains(k))
        .collect();
    if !unexpected_fields.is_empty() {
        unexpected_fields.sort_unstable();
        return Err(format!(
            "Unexpected key(s) in fields for {operation}: {}.",
            unexpected_fields.join(", ")
        ));
    }
    for (k, v) in fields {
        let s = v
            .as_str()
            .ok_or_else(|| format!("fields.{k} must be a string."))?;
        if (k == "title" || k == "name") && s.trim().is_empty() {
            return Err(format!("fields.{k} must not be empty."));
        }
    }
    if operation == "update_entry" && fields.is_empty() {
        return Err("update_entry requires at least one entry field in 'fields'.".to_owned());
    }

    let mut out = obj.clone();
    for key in ["id", "vault"].into_iter().chain(refs.iter().copied()) {
        let raw = obj
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("Expected a valid UUID string for '{key}'."))?;
        let norm = normalize_uuid(raw)
            .map_err(|_| format!("Expected a valid UUID string for '{key}'."))?;
        out.insert(key.to_owned(), Value::String(norm));
    }
    Ok(Value::Object(out))
}

/// Validates an `https_results` descriptor matching `agent_cli.py:result_usage_request`.
pub fn validate_result_usage_request(data: &Value) -> Result<Value, CliError> {
    let usage_err = |msg: String| CliError::Usage(msg);
    let obj = data
        .as_object()
        .ok_or_else(|| usage_err("https_results descriptor must be a JSON object.".to_owned()))?;
    let required = ["type", "origin", "request", "result"];
    let allowed = [
        "type",
        "origin",
        "request",
        "result",
        "certificate_sha256",
        "login",
        "approve_write_once",
    ];
    let missing = find_missing_keys(obj, &required);
    if !missing.is_empty() {
        return Err(usage_err(format!(
            "Missing required field(s) in https_results descriptor: {}.",
            missing.join(", ")
        )));
    }
    let unexpected = find_unexpected_keys(obj, &allowed);
    if !unexpected.is_empty() {
        return Err(usage_err(format!(
            "Unexpected field(s) in https_results descriptor: {}.",
            unexpected.join(", ")
        )));
    }
    let origin = obj.get("origin").and_then(Value::as_str).ok_or_else(|| {
        usage_err("https_results.origin must be a valid https:// origin string.".to_owned())
    })?;
    validate_endpoint_target(origin, &[Scheme::Https], true).map_err(|_| {
        usage_err("https_results.origin must be a valid https:// origin.".to_owned())
    })?;
    if let Some(pin) = obj.get("certificate_sha256") {
        let p = pin.as_str().ok_or_else(|| {
            usage_err(
                "https_results.certificate_sha256 must be 64 lowercase hex characters.".to_owned(),
            )
        })?;
        if !is_lower_sha256_hex(p) {
            return Err(usage_err(
                "https_results.certificate_sha256 must be 64 lowercase hex characters.".to_owned(),
            ));
        }
    }

    let mut captures = BTreeSet::new();
    if let Some(login_val) = obj.get("login") {
        let login = login_val
            .as_object()
            .ok_or_else(|| usage_err("https_results.login must be a JSON object.".to_owned()))?;
        let missing_login = find_missing_keys(login, &["path", "capture"]);
        if !missing_login.is_empty() {
            return Err(usage_err(format!(
                "Missing required field(s) in https_results.login: {}.",
                missing_login.join(", ")
            )));
        }
        let extra_login = find_unexpected_keys(
            login,
            &["path", "capture", "method", "form", "json", "headers"],
        );
        if !extra_login.is_empty() {
            return Err(usage_err(format!(
                "Unexpected field(s) in https_results.login: {}.",
                extra_login.join(", ")
            )));
        }
        if let Some(method) = login.get("method") {
            if method.as_str() != Some("POST") {
                return Err(usage_err(
                    "https_results.login.method must be 'POST'.".to_owned(),
                ));
            }
        }
        if (login.contains_key("form") && login.contains_key("json"))
            || (!login.contains_key("form")
                && !login.contains_key("json")
                && !login.contains_key("headers"))
        {
            return Err(usage_err(
                "https_results.login must specify headers or one of form or json (not both)."
                    .to_owned(),
            ));
        }
        let path = login.get("path").and_then(Value::as_str).ok_or_else(|| {
            usage_err("https_results.login.path must be a valid resource path.".to_owned())
        })?;
        validate_result_path(path).map_err(|_| {
            usage_err(
                "https_results.login.path must be a valid resource path starting with '/'."
                    .to_owned(),
            )
        })?;
        let capture = login
            .get("capture")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                usage_err("https_results.login.capture must be a JSON object.".to_owned())
            })?;
        if capture.is_empty() || capture.len() > 4 {
            return Err(usage_err(
                "https_results.login.capture must contain 1 to 4 named captures.".to_owned(),
            ));
        }
        for (k, v) in capture {
            if !is_valid_capture_name(k) {
                return Err(usage_err(format!(
                    "Invalid capture name in https_results.login.capture: '{k}'."
                )));
            }
            let ptr = v.as_str().ok_or_else(|| {
                usage_err(format!(
                    "https_results.login.capture.{k} must be a JSON pointer, header:<Name>, or cookie:<Name>."
                ))
            })?;
            validate_result_capture(ptr).map_err(|_| {
                usage_err(format!(
                    "Invalid capture target in https_results.login.capture.{k}."
                ))
            })?;
            captures.insert(k.clone());
        }
        if let Some(hdrs) = login.get("headers") {
            validate_result_map(hdrs, 16).map_err(|_| {
                usage_err(
                    "https_results.login.headers must be a map of at most 16 printable strings."
                        .to_owned(),
                )
            })?;
        }
        if let Some(form) = login.get("form") {
            validate_result_map(form, 64).map_err(|_| {
                usage_err(
                    "https_results.login.form must be a map of at most 64 printable strings."
                        .to_owned(),
                )
            })?;
        } else if let Some(json_body) = login.get("json") {
            if !json_body.is_object() && !json_body.is_string() {
                return Err(usage_err(
                    "https_results.login.json must be a JSON object or string.".to_owned(),
                ));
            }
        }
    }

    let request = obj
        .get("request")
        .and_then(Value::as_object)
        .ok_or_else(|| usage_err("https_results.request must be a JSON object.".to_owned()))?;
    let missing_req = find_missing_keys(request, &["path", "auth"]);
    if !missing_req.is_empty() {
        return Err(usage_err(format!(
            "Missing required field(s) in https_results.request: {}.",
            missing_req.join(", ")
        )));
    }
    let extra_req = find_unexpected_keys(
        request,
        &["path", "auth", "method", "headers", "query", "json", "form"],
    );
    if !extra_req.is_empty() {
        return Err(usage_err(format!(
            "Unexpected field(s) in https_results.request: {}.",
            extra_req.join(", ")
        )));
    }
    let auth = request.get("auth").and_then(Value::as_str).ok_or_else(|| {
        usage_err(
            "https_results.request.auth must be basic, bearer, template, or session.".to_owned(),
        )
    })?;
    if !matches!(auth, "basic" | "bearer" | "template" | "session") {
        return Err(usage_err(
            "https_results.request.auth must be basic, bearer, template, or session.".to_owned(),
        ));
    }
    let method = match request.get("method") {
        Some(m) => m.as_str().ok_or_else(|| {
            usage_err("https_results.request.method must be a valid HTTP method string.".to_owned())
        })?,
        None => "GET",
    };
    if !HTTP_METHODS.contains(&method) {
        return Err(usage_err(
            "https_results.request.method must be one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS."
                .to_owned(),
        ));
    }
    if request.contains_key("form") && request.contains_key("json") {
        return Err(usage_err(
            "https_results.request cannot specify both 'form' and 'json'.".to_owned(),
        ));
    }
    let req_path = request.get("path").and_then(Value::as_str).ok_or_else(|| {
        usage_err("https_results.request.path must be a valid resource path.".to_owned())
    })?;
    validate_result_path(req_path).map_err(|_| {
        usage_err(
            "https_results.request.path must be a valid resource path starting with '/'."
                .to_owned(),
        )
    })?;
    let is_write = HTTP_WRITE_METHODS.contains(&method);
    if let Some(flag) = obj.get("approve_write_once") {
        if flag.as_bool() != Some(true) || !is_write {
            return Err(usage_err(
                "https_results.approve_write_once must be true and requires a write HTTP method (POST, PUT, PATCH, DELETE)."
                    .to_owned(),
            ));
        }
    }
    if auth == "session" && captures.is_empty() {
        return Err(usage_err(
            "https_results.request.auth 'session' requires a login block with captures.".to_owned(),
        ));
    }
    if let Some(hdrs) = request.get("headers") {
        let hdr_map = validate_result_map(hdrs, 16).map_err(|_| {
            usage_err(
                "https_results.request.headers must be a map of at most 16 printable strings."
                    .to_owned(),
            )
        })?;
        if matches!(auth, "basic" | "bearer")
            && hdr_map
                .keys()
                .any(|k| k.eq_ignore_ascii_case("authorization"))
        {
            return Err(CliError::Usage(
                "Do not supply an Authorization header with basic or bearer auth.".to_owned(),
            ));
        }
    }
    if let Some(query) = request.get("query") {
        validate_result_map(query, 32).map_err(|_| {
            usage_err(
                "https_results.request.query must be a map of at most 32 printable strings."
                    .to_owned(),
            )
        })?;
    }
    for key in ["form", "json"] {
        if let Some(body) = request.get(key) {
            if !is_write {
                return Err(usage_err(format!(
                    "https_results.request.{key} requires a write HTTP method (POST, PUT, PATCH, DELETE)."
                )));
            }
            if key == "form" {
                validate_result_map(body, 16).map_err(|_| {
                    usage_err(
                        "https_results.request.form must be a map of at most 16 printable strings."
                            .to_owned(),
                    )
                })?;
            } else if !body.is_object() && !body.is_string() {
                return Err(usage_err(
                    "https_results.request.json must be a JSON object or string.".to_owned(),
                ));
            }
            let encoded = encode_ndjson_frame(body, usize::MAX)
                .map_err(|_| usage_err(format!("Failed to encode https_results.request.{key}.")))?;
            if String::from_utf8_lossy(&encoded).contains("{{") {
                return Err(usage_err(format!(
                    "https_results.request.{key} must not contain template placeholders '{{{{...}}}}'."
                )));
            }
        }
    }

    let result = obj
        .get("result")
        .and_then(Value::as_object)
        .ok_or_else(|| usage_err("https_results.result must be a JSON object.".to_owned()))?;
    let extra_res = find_unexpected_keys(result, &["path", "columns", "scalar", "headers"]);
    if !extra_res.is_empty() {
        return Err(usage_err(format!(
            "Unexpected field(s) in https_results.result: {}.",
            extra_res.join(", ")
        )));
    }
    if result.contains_key("columns") == result.contains_key("scalar") {
        return Err(usage_err(
            "https_results.result must specify exactly one of 'columns' or 'scalar'.".to_owned(),
        ));
    }
    let res_path = match result.get("path") {
        Some(v) => v.as_str().ok_or_else(|| {
            usage_err("https_results.result.path must be a JSON pointer string.".to_owned())
        })?,
        None => "",
    };
    validate_result_pointer(res_path).map_err(|_| {
        usage_err("https_results.result.path must be a valid JSON pointer.".to_owned())
    })?;
    if let Some(scalar) = result.get("scalar") {
        let s = scalar
            .as_str()
            .ok_or_else(|| {
                usage_err("https_results.result.scalar must be a valid column name.".to_owned())
            })?
            .to_owned();
        validate_result_columns(&[s]).map_err(|_| {
            usage_err(
                "https_results.result.scalar must be a non-private column identifier.".to_owned(),
            )
        })?;
    } else if let Some(cols_val) = result.get("columns") {
        let arr = cols_val.as_array().ok_or_else(|| {
            usage_err(
                "https_results.result.columns must be a non-empty array of column names."
                    .to_owned(),
            )
        })?;
        let cols: Vec<String> = arr
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or(()))
            .collect::<Result<_, _>>()
            .map_err(|_| {
                usage_err("https_results.result.columns entries must be strings.".to_owned())
            })?;
        validate_result_columns(&cols).map_err(|_| {
            usage_err("https_results.result.columns must contain 1 to 32 unique non-private column names.".to_owned())
        })?;
    }
    if let Some(resp_headers) = result.get("headers") {
        let arr = resp_headers.as_array().ok_or_else(|| {
            usage_err(
                "https_results.result.headers must be an array of 1 to 8 header names.".to_owned(),
            )
        })?;
        if arr.is_empty() || arr.len() > 8 {
            return Err(usage_err(
                "https_results.result.headers must contain 1 to 8 header names.".to_owned(),
            ));
        }
        let mut seen = BTreeSet::new();
        for h in arr {
            let s = h.as_str().ok_or_else(|| {
                usage_err(
                    "https_results.result.headers entries must be header name strings.".to_owned(),
                )
            })?;
            let lower = s.to_ascii_lowercase();
            if !is_safe_header_name(s)
                || PRIVATE_RESPONSE_HEADERS.contains(&lower.as_str())
                || !seen.insert(lower)
            {
                return Err(usage_err(format!(
                    "Disallowed or duplicate header in https_results.result.headers: '{s}'."
                )));
            }
        }
    }

    let encoded = encode_ndjson_frame(data, usize::MAX)
        .map_err(|_| usage_err("Failed to encode https_results descriptor.".to_owned()))?;
    if encoded.len() >= REQUEST_LIMIT {
        return Err(usage_err(
            "https_results descriptor exceeds the request size limit.".to_owned(),
        ));
    }
    Ok(data.clone())
}

/// Validates a credential usage descriptor matching `agent_cli.py:usage_request` + Windows command path rules.
pub fn validate_usage_request(data: &Value) -> Result<Value, CliError> {
    let usage_err = |msg: String| CliError::Usage(msg);
    let obj = data
        .as_object()
        .ok_or_else(|| usage_err("Usage descriptor must be a JSON object.".to_owned()))?;
    let kind = obj.get("type").and_then(Value::as_str).ok_or_else(|| {
        usage_err(
            "usage.type must be one of: local_command, networked_command, https, https_results, browser."
                .to_owned(),
        )
    })?;
    if !USE_TYPES.contains(&kind) {
        return Err(usage_err(format!(
            "Unsupported usage.type '{kind}'; expected one of: local_command, networked_command, https, https_results, browser."
        )));
    }
    if kind == "https_results" {
        return validate_result_usage_request(data);
    }

    if kind == "local_command" || kind == "networked_command" {
        let required: &[&str] = if kind == "networked_command" {
            &["type", "command", "origin", "prompt_variable"]
        } else {
            &["type", "command"]
        };
        let allowed: &[&str] = if kind == "networked_command" {
            &[
                "type",
                "command",
                "origin",
                "prompt_variable",
                "environment",
                "prompt_contains",
            ]
        } else {
            &["type", "command"]
        };
        let missing = find_missing_keys(obj, required);
        if !missing.is_empty() {
            return Err(usage_err(format!(
                "Missing required field(s) in {kind} descriptor: {}.",
                missing.join(", ")
            )));
        }
        let unexpected = find_unexpected_keys(obj, allowed);
        if !unexpected.is_empty() {
            return Err(usage_err(format!(
                "Unexpected field(s) in {kind} descriptor: {}.",
                unexpected.join(", ")
            )));
        }
        let cmd_arr = obj
            .get("command")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                usage_err(format!(
                    "{kind}.command must be a non-empty array of strings."
                ))
            })?;
        let cmd_strs: Vec<&str> = cmd_arr
            .iter()
            .map(|v| v.as_str().ok_or(()))
            .collect::<Result<_, _>>()
            .map_err(|_| usage_err(format!("{kind}.command entries must be strings.")))?;
        let command =
            validate_windows_command_path(&cmd_strs).map_err(|e| CliError::Usage(e.to_string()))?;

        if kind == "networked_command" {
            let origin = obj.get("origin").and_then(Value::as_str).ok_or_else(|| {
                usage_err(
                    "networked_command.origin must be a valid https:// or tcp:// origin."
                        .to_owned(),
                )
            })?;
            validate_endpoint_target(origin, &[Scheme::Https, Scheme::Tcp], true)
                .map_err(|_| usage_err("networked_command.origin must be a valid https:// or tcp://host:port origin.".to_owned()))?;
            if let Some(prompt_val) = obj.get("prompt_contains") {
                let p = prompt_val.as_str().ok_or_else(|| {
                    usage_err("networked_command.prompt_contains must be a printable string of 1 to 80 characters.".to_owned())
                })?;
                if p.trim().is_empty()
                    || !p.chars().all(keeper_core_is_printable)
                    || p.chars().count() > 80
                {
                    return Err(usage_err(
                        "networked_command.prompt_contains must be a printable string of 1 to 80 characters.".to_owned(),
                    ));
                }
            }
            if let Some(env_val) = obj.get("environment") {
                let env_map = env_val.as_object().ok_or_else(|| {
                    usage_err("networked_command.environment must be a JSON object.".to_owned())
                })?;
                if env_map.len() > 16 {
                    return Err(usage_err(
                        "networked_command.environment may specify at most 16 variables."
                            .to_owned(),
                    ));
                }
                let mut total = 0usize;
                for (name, val) in env_map {
                    let vs = val.as_str().ok_or_else(|| {
                        usage_err(format!(
                            "networked_command.environment.{name} must be a string."
                        ))
                    })?;
                    if !is_valid_env_name(name)
                        || vs.chars().count() > 1024
                        || (!vs.is_empty() && !vs.chars().all(keeper_core_is_printable))
                    {
                        return Err(usage_err(format!(
                            "Invalid environment entry '{name}' in networked_command.environment."
                        )));
                    }
                    total += name.chars().count() + vs.chars().count();
                }
                if total > 4096 {
                    return Err(usage_err(
                        "networked_command.environment exceeds the 4096-character total limit."
                            .to_owned(),
                    ));
                }
            }
            let prompt_var = obj
                .get("prompt_variable")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    usage_err(
                        "networked_command.prompt_variable must end in '_ASKPASS'.".to_owned(),
                    )
                })?;
            if !is_valid_askpass_var(prompt_var) {
                return Err(usage_err(
                    "networked_command.prompt_variable must be an uppercase env var ending in '_ASKPASS'."
                        .to_owned(),
                ));
            }
        }

        let mut out = obj.clone();
        out.insert(
            "command".to_owned(),
            Value::Array(command.into_iter().map(Value::String).collect()),
        );
        let encoded = encode_ndjson_frame(&Value::Object(out.clone()), usize::MAX)
            .map_err(|_| usage_err(format!("Failed to encode {kind} descriptor.")))?;
        if encoded.len() >= REQUEST_LIMIT {
            return Err(usage_err(format!(
                "{kind} descriptor exceeds the request size limit."
            )));
        }
        return Ok(Value::Object(out));
    }

    if kind == "https" {
        let missing = find_missing_keys(obj, &["type", "url", "auth"]);
        if !missing.is_empty() {
            return Err(usage_err(format!(
                "Missing required field(s) in https descriptor: {}.",
                missing.join(", ")
            )));
        }
        let unexpected = find_unexpected_keys(
            obj,
            &[
                "type",
                "url",
                "auth",
                "method",
                "json",
                "headers",
                "query",
                "certificate_sha256",
            ],
        );
        if !unexpected.is_empty() {
            return Err(usage_err(format!(
                "Unexpected field(s) in https descriptor: {}.",
                unexpected.join(", ")
            )));
        }
        let auth = obj.get("auth").and_then(Value::as_str).ok_or_else(|| {
            usage_err("https.auth must be basic, bearer, or template.".to_owned())
        })?;
        if !matches!(auth, "basic" | "bearer" | "template") {
            return Err(usage_err(
                "https.auth must be basic, bearer, or template.".to_owned(),
            ));
        }
        let method = match obj.get("method") {
            Some(v) => v.as_str().ok_or_else(|| {
                usage_err("https.method must be a valid HTTP method string.".to_owned())
            })?,
            None => "GET",
        };
        if !HTTP_METHODS.contains(&method) {
            return Err(usage_err(
                "https.method must be one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS."
                    .to_owned(),
            ));
        }
        let url = obj
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| usage_err("https.url must be a valid https:// URL.".to_owned()))?;
        validate_endpoint_target(url, &[Scheme::Https], false).map_err(|_| {
            usage_err(
                "https.url must be a valid https:// URL without query or fragment.".to_owned(),
            )
        })?;
        if let Some(pin) = obj.get("certificate_sha256") {
            let p = pin.as_str().ok_or_else(|| {
                usage_err(
                    "https.certificate_sha256 must be 64 lowercase hex characters.".to_owned(),
                )
            })?;
            if !is_lower_sha256_hex(p) {
                return Err(usage_err(
                    "https.certificate_sha256 must be 64 lowercase hex characters.".to_owned(),
                ));
            }
        }
        if let Some(json_body) = obj.get("json") {
            if !json_body.is_object() && !json_body.is_string() {
                return Err(usage_err(
                    "https.json must be a JSON object or string.".to_owned(),
                ));
            }
        }
        for (key, limit) in [("headers", 16usize), ("query", 32usize)] {
            if let Some(val) = obj.get(key) {
                let map = val
                    .as_object()
                    .ok_or_else(|| usage_err(format!("https.{key} must be a JSON object.")))?;
                if map.len() > limit {
                    return Err(usage_err(format!(
                        "https.{key} may contain at most {limit} entries."
                    )));
                }
                for (name, v) in map {
                    if name.is_empty() || !v.is_string() {
                        return Err(usage_err(format!(
                            "https.{key} must map non-empty string keys to string values."
                        )));
                    }
                }
            }
        }
    } else {
        // browser
        let required = [
            "type",
            "url",
            "submit_url",
            "form_id",
            "username_field",
            "password_field",
            "success_id",
        ];
        let allowed = [
            "type",
            "url",
            "submit_url",
            "form_id",
            "username_field",
            "password_field",
            "success_id",
            "success_url",
        ];
        let missing = find_missing_keys(obj, &required);
        if !missing.is_empty() {
            return Err(usage_err(format!(
                "Missing required field(s) in browser descriptor: {}.",
                missing.join(", ")
            )));
        }
        let unexpected = find_unexpected_keys(obj, &allowed);
        if !unexpected.is_empty() {
            return Err(usage_err(format!(
                "Unexpected field(s) in browser descriptor: {}.",
                unexpected.join(", ")
            )));
        }
        for (key, val) in obj {
            if !val.is_string() {
                return Err(usage_err(format!("browser.{key} must be a string.")));
            }
        }
        for key in ["url", "submit_url", "success_url"] {
            if let Some(raw) = obj.get(key).and_then(Value::as_str) {
                if !raw.is_empty() {
                    validate_endpoint_target(raw, &[Scheme::Https], false).map_err(|_| {
                        usage_err(format!("browser.{key} must be a valid https:// URL."))
                    })?;
                }
            }
        }
    }

    let encoded = encode_ndjson_frame(data, usize::MAX)
        .map_err(|_| usage_err("Failed to encode usage descriptor.".to_owned()))?;
    if encoded.len() >= REQUEST_LIMIT {
        return Err(usage_err(
            "Usage descriptor exceeds the request size limit.".to_owned(),
        ));
    }
    Ok(data.clone())
}

fn validate_access_details(reply: &Map<String, Value>) -> Result<(), ()> {
    let required = [
        "status",
        "identity",
        "project",
        "model",
        "chat",
        "chat_id",
        "scope",
        "requested_items",
        "pending_change",
    ];
    let optional = [
        "workflow",
        "paused",
        "last_change",
        "expires_at",
        "expires_in",
        "pending_extension",
        "last_extension",
    ];
    for req in required {
        if !reply.contains_key(req) {
            return Err(());
        }
    }
    for key in reply.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return Err(());
        }
    }
    if let Some(wf) = reply.get("workflow") {
        let s = wf.as_str().ok_or(())?;
        if !is_canonical_uuid(s) {
            return Err(());
        }
    }
    if let Some(paused) = reply.get("paused") {
        if !paused.is_boolean() {
            return Err(());
        }
    }
    if let Some(exp) = reply.get("expires_at") {
        if !is_json_integer(exp) {
            return Err(());
        }
    }
    if let Some(exp_in) = reply.get("expires_in") {
        if !is_json_integer(exp_in) || as_json_i128(exp_in).is_none_or(|v| v < 0) {
            return Err(());
        }
    }
    if let Some(ext) = reply.get("pending_extension") {
        if !ext.is_null() {
            let map = ext.as_object().ok_or(())?;
            if map.len() != 2 || !map.contains_key("id") || !map.contains_key("days") {
                return Err(());
            }
            let id = map.get("id").and_then(Value::as_str).ok_or(())?;
            if !is_canonical_uuid(id) {
                return Err(());
            }
            let days = map.get("days").filter(|v| is_json_integer(v)).ok_or(())?;
            let d = as_json_i128(days).ok_or(())?;
            if !(1..=MAX_TOKEN_LIFESPAN_DAYS as i128).contains(&d) {
                return Err(());
            }
        }
    }
    for key in ["last_extension", "last_change"] {
        if let Some(val) = reply.get(key) {
            if !val.is_null() {
                let map = val.as_object().ok_or(())?;
                if map.len() != 2 || !map.contains_key("id") || !map.contains_key("status") {
                    return Err(());
                }
                let id = map.get("id").and_then(Value::as_str).ok_or(())?;
                if !is_canonical_uuid(id)
                    || map.get("status").and_then(Value::as_str) != Some("denied")
                {
                    return Err(());
                }
            }
        }
    }
    for key in ["identity", "project", "model", "chat", "chat_id"] {
        let val = reply.get(key).ok_or(())?;
        if !val.is_null() {
            let s = val.as_str().ok_or(())?;
            if s.is_empty() || s.chars().count() > 160 || !s.chars().all(keeper_core_is_printable) {
                return Err(());
            }
        }
    }
    if reply.get("identity").is_none_or(Value::is_null)
        || reply.get("project").is_none_or(Value::is_null)
    {
        return Err(());
    }

    fn validate_items(values: &Value, requested: bool) -> Result<(), ()> {
        let arr = values.as_array().ok_or(())?;
        if arr.len() > 32 {
            return Err(());
        }
        let mut required: BTreeSet<&str> = [
            "vault", "entry", "group", "metadata", "username", "url", "action", "edits",
        ]
        .into_iter()
        .collect();
        if requested {
            required.insert("label");
        }
        let mut allowed = required.clone();
        allowed.extend(["uses", "origins", "notes"]);
        if !requested {
            allowed.extend([
                "vault_locked",
                "stale",
                "pinned_origins",
                "pinned_ssh_hosts",
            ]);
        }

        for item in arr {
            let map = item.as_object().ok_or(())?;
            for req in &required {
                if !map.contains_key(*req) {
                    return Err(());
                }
            }
            for key in map.keys() {
                if !allowed.contains(key.as_str()) {
                    return Err(());
                }
            }
            if (map.contains_key("uses") || map.contains_key("origins"))
                && (!map.contains_key("uses") || !map.contains_key("origins"))
            {
                return Err(());
            }
            if !requested {
                for flag in ["vault_locked", "stale"] {
                    if let Some(v) = map.get(flag) {
                        if !v.is_boolean() {
                            return Err(());
                        }
                    }
                }
                for (pin_field, scheme) in [
                    ("pinned_origins", Scheme::Https),
                    ("pinned_ssh_hosts", Scheme::Ssh),
                ] {
                    if let Some(pinned_val) = map.get(pin_field) {
                        let pinned = pinned_val.as_array().ok_or(())?;
                        if pinned.is_empty() || pinned.len() > 16 {
                            return Err(());
                        }
                        let mut seen = BTreeSet::new();
                        for p in pinned {
                            let s = p.as_str().ok_or(())?;
                            let norm = validate_endpoint_target(s, &[scheme], true)?;
                            if norm != s || !seen.insert(s) {
                                return Err(());
                            }
                        }
                    }
                }
            }
            let empty = Vec::new();
            let uses = match map.get("uses") {
                Some(v) => v.as_array().ok_or(())?,
                None => &empty,
            };
            let origins = match map.get("origins") {
                Some(v) => v.as_array().ok_or(())?,
                None => &empty,
            };
            let mut use_set = BTreeSet::new();
            for u in uses {
                let s = u.as_str().ok_or(())?;
                if !CREDENTIAL_USE_TYPES.contains(&s) || !use_set.insert(s) {
                    return Err(());
                }
            }
            if use_set.contains("https_body")
                && !use_set.contains("https")
                && !use_set.contains("https_results")
            {
                return Err(());
            }
            if use_set.contains("ssh_sudo") && !use_set.contains("ssh_exec") {
                return Err(());
            }
            if origins.len() > 16 {
                return Err(());
            }
            let mut origin_set = BTreeSet::new();
            for o in origins {
                let s = o.as_str().ok_or(())?;
                let norm =
                    validate_endpoint_target(s, &[Scheme::Https, Scheme::Ssh, Scheme::Tcp], true)?;
                if norm != s || !origin_set.insert(s) {
                    return Err(());
                }
            }
            let has_network_use = use_set.iter().any(|&u| u != "local_command");
            if has_network_use != !origin_set.is_empty() {
                return Err(());
            }
            if !map.get("group").is_none_or(Value::is_null) && !use_set.is_empty() {
                return Err(());
            }
            for key in ["vault", "entry", "group"] {
                let v = map.get(key).ok_or(())?;
                if !v.is_null() {
                    let s = v.as_str().ok_or(())?;
                    if !is_canonical_uuid(s) {
                        return Err(());
                    }
                }
            }
            let meta = map.get("metadata").and_then(Value::as_bool).ok_or(())?;
            let user = map.get("username").and_then(Value::as_bool).ok_or(())?;
            let url = map.get("url").and_then(Value::as_bool).ok_or(())?;
            let notes = match map.get("notes") {
                Some(v) => v.as_bool().ok_or(())?,
                None => false,
            };
            if (user || url || notes) && !meta {
                return Err(());
            }
            let action = map.get("action").ok_or(())?;
            if !action.is_null() {
                let s = action.as_str().ok_or(())?;
                if s.is_empty()
                    || s.chars().count() > 160
                    || !s.chars().all(keeper_core_is_printable)
                {
                    return Err(());
                }
            }
            if requested {
                let label = map.get("label").ok_or(())?;
                if !label.is_null() {
                    let s = label.as_str().ok_or(())?;
                    if s.is_empty()
                        || s.chars().count() > 160
                        || !s.chars().all(keeper_core_is_printable)
                    {
                        return Err(());
                    }
                }
            }
            let edits = map.get("edits").and_then(Value::as_array).ok_or(())?;
            let is_group = !map.get("group").is_none_or(Value::is_null);
            let allowed_edits = if is_group {
                GROUP_EDIT_PERMS
            } else {
                ENTRY_EDIT_PERMS
            };
            let mut edit_set = BTreeSet::new();
            for e in edits {
                let s = e.as_str().ok_or(())?;
                if !allowed_edits.contains(&s) || !edit_set.insert(s) {
                    return Err(());
                }
            }
        }
        Ok(())
    }

    validate_items(reply.get("scope").ok_or(())?, false)?;
    validate_items(reply.get("requested_items").ok_or(())?, true)?;
    let pending = reply.get("pending_change").ok_or(())?;
    if !pending.is_null() {
        let map = pending.as_object().ok_or(())?;
        if map.len() != 2 || !map.contains_key("id") || !map.contains_key("items") {
            return Err(());
        }
        let id = map.get("id").and_then(Value::as_str).ok_or(())?;
        if !is_canonical_uuid(id) {
            return Err(());
        }
        validate_items(map.get("items").ok_or(())?, true)?;
    }
    Ok(())
}

fn scalar_value_ok(value: &Value, text_limit: usize) -> bool {
    match value {
        Value::Null | Value::Bool(_) => true,
        Value::Number(n) => n.as_f64().is_none_or(f64::is_finite),
        Value::String(s) => s.chars().count() <= text_limit,
        _ => false,
    }
}

fn validate_result_rows(
    rows_val: Option<&Value>,
    columns: Option<&[String]>,
    scalar: bool,
    text_limit: usize,
    allow_empty: bool,
) -> Result<(), CliError> {
    let invalid = || CliError::protocol(ErrorCode::InvalidResponse, None);
    let rows = rows_val.and_then(Value::as_array).ok_or_else(invalid)?;
    if rows.len() > 512 || (scalar && rows.len() != 1 && !(allow_empty && rows.is_empty())) {
        return Err(invalid());
    }
    for row_val in rows {
        let row = row_val.as_object().ok_or_else(invalid)?;
        if let Some(cols) = columns {
            let expected_set: BTreeSet<&str> = cols.iter().map(String::as_str).collect();
            let actual_set: BTreeSet<&str> = row.keys().map(String::as_str).collect();
            if expected_set != actual_set {
                return Err(invalid());
            }
        } else if !row.is_empty() {
            let row_cols: Vec<String> = row.keys().cloned().collect();
            validate_result_columns(&row_cols).map_err(|_| invalid())?;
        }
        for val in row.values() {
            if let Some(arr) = val.as_array() {
                if arr.len() > 64 || !arr.iter().all(|item| scalar_value_ok(item, text_limit)) {
                    return Err(invalid());
                }
            } else if !scalar_value_ok(val, text_limit) {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn is_printable_or_newline_tab(ch: char) -> bool {
    keeper_core_is_printable(ch) || matches!(ch, '\n' | '\t' | '\r')
}

fn validate_https_extras(
    reply: &Map<String, Value>,
    allow_error_detail: bool,
    allow_headers: bool,
    requested_headers: Option<&[String]>,
) -> Result<(), CliError> {
    let invalid = || CliError::protocol(ErrorCode::InvalidResponse, None);
    if let Some(detail_val) = reply.get("error_detail") {
        let detail = detail_val.as_str().ok_or_else(invalid)?;
        if !allow_error_detail
            || detail.is_empty()
            || detail.chars().count() > 1024
            || !detail.chars().all(is_printable_or_newline_tab)
        {
            return Err(invalid());
        }
    }
    if let Some(headers_val) = reply.get("headers") {
        if !allow_headers {
            return Err(invalid());
        }
        let headers = headers_val.as_object().ok_or_else(invalid)?;
        if headers.len() > 8 {
            return Err(invalid());
        }
        let allowed_names: Option<BTreeSet<String>> =
            requested_headers.map(|list| list.iter().map(|h| h.to_ascii_lowercase()).collect());
        for (k, v) in headers {
            let vs = v.as_str().ok_or_else(invalid)?;
            let lower = k.to_ascii_lowercase();
            if !is_safe_header_name(k)
                || PRIVATE_RESPONSE_HEADERS.contains(&lower.as_str())
                || allowed_names
                    .as_ref()
                    .is_some_and(|set| !set.contains(&lower))
                || vs.chars().count() > 1024
                || !vs.chars().all(is_printable_or_newline_tab)
            {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn validate_https_outcome(
    reply: &Map<String, Value>,
    allow_data: bool,
    allow_acknowledged: bool,
    projection: Option<&Map<String, Value>>,
) -> Result<(), CliError> {
    let invalid = || CliError::protocol(ErrorCode::InvalidResponse, None);
    let outcome = reply.get("outcome").and_then(Value::as_str);
    let status = reply.get("http_status");
    match outcome {
        Some("succeeded") => {
            let allow_headers = allow_data && projection.is_none_or(|p| p.contains_key("headers"));
            let mut required: BTreeSet<&str> = ["outcome", "http_status"].into_iter().collect();
            if allow_data {
                required.insert("data");
            }
            let mut allowed = required.clone();
            if allow_headers {
                allowed.insert("headers");
            }
            for req in &required {
                if !reply.contains_key(*req) {
                    return Err(invalid());
                }
            }
            for key in reply.keys() {
                if !allowed.contains(key.as_str()) {
                    return Err(invalid());
                }
            }
            let code = status
                .filter(|v| is_json_integer(v))
                .and_then(as_json_i128)
                .ok_or_else(invalid)?;
            if !(200..300).contains(&code) {
                return Err(invalid());
            }
            let req_headers = projection
                .and_then(|p| p.get("headers"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect::<Vec<_>>()
                });
            validate_https_extras(reply, false, allow_headers, req_headers.as_deref())?;
            if allow_data {
                if let Some(proj) = projection {
                    let is_scalar = proj.contains_key("scalar");
                    let cols: Vec<String> = if let Some(s) = proj.get("scalar") {
                        vec![s.as_str().ok_or_else(invalid)?.to_owned()]
                    } else {
                        proj.get("columns")
                            .and_then(Value::as_array)
                            .ok_or_else(invalid)?
                            .iter()
                            .map(|v| v.as_str().map(str::to_owned).ok_or_else(invalid))
                            .collect::<Result<_, _>>()?
                    };
                    validate_result_columns(&cols).map_err(|_| invalid())?;
                    validate_result_rows(reply.get("data"), Some(&cols), is_scalar, 4096, true)?;
                } else {
                    validate_result_rows(reply.get("data"), None, false, 4096, true)?;
                }
            }
            Ok(())
        }
        Some("acknowledged") if allow_acknowledged => {
            if reply.len() != 2
                || !reply.contains_key("outcome")
                || !reply.contains_key("http_status")
            {
                return Err(invalid());
            }
            let code = status
                .filter(|v| is_json_integer(v))
                .and_then(as_json_i128)
                .ok_or_else(invalid)?;
            if !(200..300).contains(&code) {
                return Err(invalid());
            }
            Ok(())
        }
        Some("failed") => {
            for key in reply.keys() {
                if !matches!(key.as_str(), "outcome" | "http_status" | "error_detail") {
                    return Err(invalid());
                }
            }
            if let Some(st) = status {
                let code = Some(st)
                    .filter(|v| is_json_integer(v))
                    .and_then(as_json_i128)
                    .ok_or_else(invalid)?;
                if !(100..=599).contains(&code) {
                    return Err(invalid());
                }
            }
            validate_https_extras(reply, true, false, None)?;
            Ok(())
        }
        Some("uncertain") => {
            for key in reply.keys() {
                if !matches!(key.as_str(), "outcome" | "error_detail") {
                    return Err(invalid());
                }
            }
            validate_https_extras(reply, true, false, None)?;
            Ok(())
        }
        _ => Err(invalid()),
    }
}

/// Validates a broker response against the request `payload`, matching `agent_cli.py:_validate`.
pub fn validate_response(reply_val: &Value, payload_val: &Value) -> Result<Value, CliError> {
    let invalid = || CliError::protocol(ErrorCode::InvalidResponse, None);
    let reply = reply_val.as_object().ok_or_else(invalid)?;
    let payload = payload_val.as_object().ok_or_else(invalid)?;
    let operation = payload
        .get("operation")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;

    let is_error_shape = (reply.len() == 1 && reply.contains_key("error"))
        || (reply.len() == 2 && reply.contains_key("error") && reply.contains_key("detail"));
    if is_error_shape {
        if let Some(err_str) = reply.get("error").and_then(Value::as_str) {
            if let Ok(code) = ErrorCode::from_str(err_str) {
                let detail_ok = match reply.get("detail") {
                    None => true,
                    Some(Value::Null) => true,
                    Some(Value::String(s)) => s.chars().all(keeper_core_is_printable),
                    _ => false,
                };
                if detail_ok {
                    let detail = reply.get("detail").and_then(Value::as_str);
                    return Err(CliError::protocol(code, detail));
                }
            }
        }
    }

    match operation {
        "request_access" | "access_status" => {
            let st = reply
                .get("status")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            if !ACCESS_STATUSES.contains(&st) {
                return Err(invalid());
            }
            if operation == "access_status"
                && payload.get("details").and_then(Value::as_bool) == Some(true)
            {
                validate_access_details(reply).map_err(|_| invalid())?;
            } else if reply.len() != 1 {
                return Err(invalid());
            }
            Ok(reply_val.clone())
        }
        "extend_access" => {
            if reply.len() != 3
                || !reply.contains_key("status")
                || !reply.contains_key("expires_at")
                || !reply.contains_key("expires_in")
            {
                return Err(invalid());
            }
            let st = reply
                .get("status")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            if !matches!(st, "pending" | "active" | "denied") {
                return Err(invalid());
            }
            let exp_at = reply.get("expires_at").ok_or_else(invalid)?;
            let exp_in = reply.get("expires_in").ok_or_else(invalid)?;
            if !is_json_integer(exp_at)
                || !is_json_integer(exp_in)
                || as_json_i128(exp_in).is_none_or(|v| v < 0)
            {
                return Err(invalid());
            }
            Ok(reply_val.clone())
        }
        "release_entry" => {
            if reply.len() != 2
                || reply.get("status").and_then(Value::as_str) != Some("released")
                || !reply.get("cancelled_change").is_some_and(Value::is_boolean)
            {
                return Err(invalid());
            }
            Ok(reply_val.clone())
        }
        "write_status" => {
            if !reply.contains_key("id") || !reply.contains_key("status") {
                return Err(invalid());
            }
            for k in reply.keys() {
                if !matches!(k.as_str(), "id" | "status" | "http_status") {
                    return Err(invalid());
                }
            }
            if reply.get("id") != payload.get("receipt") {
                return Err(invalid());
            }
            let st = reply
                .get("status")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            if !matches!(
                st,
                "pending"
                    | "dispatching"
                    | "not_sent"
                    | "succeeded"
                    | "failed"
                    | "uncertain"
                    | "acknowledged"
            ) {
                return Err(invalid());
            }
            let code = if let Some(c) = reply.get("http_status") {
                let n = Some(c)
                    .filter(|v| is_json_integer(v))
                    .and_then(as_json_i128)
                    .ok_or_else(invalid)?;
                if !(100..=599).contains(&n) {
                    return Err(invalid());
                }
                Some(n)
            } else {
                None
            };
            if matches!(st, "succeeded" | "acknowledged")
                && code.is_none_or(|c| !(200..300).contains(&c))
            {
                return Err(invalid());
            }
            if !matches!(st, "succeeded" | "acknowledged" | "failed") && code.is_some() {
                return Err(invalid());
            }
            Ok(reply_val.clone())
        }
        op if WORKFLOW_OPERATIONS.contains(&op) => {
            if op == "workflow_run" {
                if reply.contains_key("console") {
                    return validate_response(reply_val, &json!({"operation": "console_open"}));
                }
                if reply.contains_key("id") {
                    let wf = payload
                        .get("workflow")
                        .and_then(Value::as_str)
                        .and_then(|s| Uuid::parse_str(s).ok())
                        .ok_or_else(invalid)?;
                    let step = payload
                        .get("step")
                        .and_then(Value::as_str)
                        .ok_or_else(invalid)?;
                    let receipt = Uuid::new_v5(&wf, step.as_bytes()).hyphenated().to_string();
                    return validate_response(
                        reply_val,
                        &json!({"operation": "guest_run", "receipt": receipt}),
                    );
                }
                validate_https_outcome(reply, true, true, None)?;
                return Ok(reply_val.clone());
            }
            let identifier = if op == "workflow_request" {
                payload
                    .get("request")
                    .and_then(|r| r.get("id"))
                    .and_then(Value::as_str)
                    .ok_or_else(invalid)?
            } else {
                payload
                    .get("workflow")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid)?
            };
            let id_uuid = Uuid::parse_str(identifier).map_err(|_| invalid())?;
            if reply.len() != 3
                || reply.get("id").and_then(Value::as_str) != Some(identifier)
                || !reply.contains_key("expires_in")
                || !reply.contains_key("receipts")
            {
                return Err(invalid());
            }
            let exp_in = reply
                .get("expires_in")
                .filter(|v| is_json_integer(v))
                .and_then(as_json_i128)
                .ok_or_else(invalid)?;
            if !(1..=3600).contains(&exp_in) {
                return Err(invalid());
            }
            let steps = reply
                .get("receipts")
                .and_then(Value::as_object)
                .ok_or_else(invalid)?;
            if steps.len() > 8 {
                return Err(invalid());
            }
            for (name, rec_val) in steps {
                let rec = rec_val.as_str().ok_or_else(invalid)?;
                let expected = Uuid::new_v5(&id_uuid, name.as_bytes())
                    .hyphenated()
                    .to_string();
                if !is_valid_step_name(name) || rec != expected {
                    return Err(invalid());
                }
            }
            if op == "workflow_request" {
                let req_steps = payload
                    .get("request")
                    .and_then(|r| r.get("steps"))
                    .and_then(Value::as_array)
                    .ok_or_else(invalid)?;
                let mut expected_names = BTreeSet::new();
                for st in req_steps {
                    if st.get("kind").and_then(Value::as_str) != Some("console") {
                        let name = st.get("name").and_then(Value::as_str).ok_or_else(invalid)?;
                        expected_names.insert(name);
                    }
                }
                let actual_names: BTreeSet<&str> = steps.keys().map(String::as_str).collect();
                if actual_names != expected_names {
                    return Err(invalid());
                }
            }
            Ok(reply_val.clone())
        }
        "guest_release" => {
            let expected_receipt = payload
                .get("receipt")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            if reply.len() != 2
                || reply.get("id").and_then(Value::as_str) != Some(expected_receipt)
                || reply.get("outcome").and_then(Value::as_str) != Some("released")
            {
                return Err(invalid());
            }
            Ok(reply_val.clone())
        }
        op if GUEST_OPERATIONS.contains(&op) => {
            let outcome = reply
                .get("outcome")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            let code = reply.get("http_status");
            let success = matches!(outcome, "succeeded" | "acknowledged");
            let mut expected: BTreeSet<&str> = ["id", "outcome"].into_iter().collect();
            if success || reply.contains_key("http_status") {
                expected.insert("http_status");
            }
            if outcome == "succeeded" && op == "guest_status" {
                expected.insert("data");
                validate_result_rows(reply.get("data"), None, false, MAX_GUEST_TEXT, false)?;
            }
            let has_reuse = payload.get("reuse_minutes").is_some_and(
                |v| matches!(v, Value::Number(_) if as_json_i128(v).is_some_and(|n| n != 0)),
            );
            if has_reuse {
                expected.insert("reuse_expires_in");
                let reuse = reply
                    .get("reuse_expires_in")
                    .filter(|v| is_json_integer(v))
                    .and_then(as_json_i128)
                    .ok_or_else(invalid)?;
                if !(0..=(MAX_GUEST_REUSE_MINUTES as i128 * 60)).contains(&reuse) {
                    return Err(invalid());
                }
            }
            let actual_keys: BTreeSet<&str> = reply.keys().map(String::as_str).collect();
            if actual_keys != expected
                || reply.get("id") != payload.get("receipt")
                || !matches!(
                    outcome,
                    "succeeded" | "acknowledged" | "failed" | "uncertain"
                )
            {
                return Err(invalid());
            }
            if let Some(c) = code {
                let n = Some(c)
                    .filter(|v| is_json_integer(v))
                    .and_then(as_json_i128)
                    .ok_or_else(invalid)?;
                if !(100..=599).contains(&n) || (success && !(200..300).contains(&n)) {
                    return Err(invalid());
                }
            } else if success {
                return Err(invalid());
            }
            if outcome == "uncertain" && code.is_some() {
                return Err(invalid());
            }
            if op == "guest_status" && !matches!(outcome, "succeeded" | "failed") {
                return Err(invalid());
            }
            Ok(reply_val.clone())
        }
        op if SSH_OPERATIONS.contains(&op) => {
            let outcome = reply
                .get("outcome")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            if !matches!(outcome, "succeeded" | "failed") {
                return Err(invalid());
            }
            let has_reuse = payload.get("reuse_minutes").is_some_and(
                |v| matches!(v, Value::Number(_) if as_json_i128(v).is_some_and(|n| n != 0)),
            );
            if has_reuse {
                let reuse = reply
                    .get("reuse_expires_in")
                    .filter(|v| is_json_integer(v))
                    .and_then(as_json_i128)
                    .ok_or_else(invalid)?;
                if !(0..=(MAX_SSH_REUSE_MINUTES as i128 * 60)).contains(&reuse) {
                    return Err(invalid());
                }
            } else if reply.contains_key("reuse_expires_in") {
                return Err(invalid());
            }

            if op == "ssh_exec" {
                let mut required: BTreeSet<&str> = ["outcome", "exit_code", "stdout", "stderr"]
                    .into_iter()
                    .collect();
                if has_reuse {
                    required.insert("reuse_expires_in");
                }
                for req in &required {
                    if !reply.contains_key(*req) {
                        return Err(invalid());
                    }
                }
                for key in reply.keys() {
                    if !required.contains(key.as_str()) && key != "truncated" {
                        return Err(invalid());
                    }
                }
                if !reply.get("exit_code").is_some_and(is_json_integer)
                    || !reply.get("stdout").is_some_and(Value::is_string)
                    || !reply.get("stderr").is_some_and(Value::is_string)
                    || reply.get("truncated").is_some_and(|v| !v.is_boolean())
                {
                    return Err(invalid());
                }
            } else if op == "ssh_upload" {
                let mut expected: BTreeSet<&str> = ["outcome", "remote_path", "bytes_written"]
                    .into_iter()
                    .collect();
                if has_reuse {
                    expected.insert("reuse_expires_in");
                }
                let actual: BTreeSet<&str> = reply.keys().map(String::as_str).collect();
                if actual != expected
                    || !reply.get("remote_path").is_some_and(Value::is_string)
                    || reply
                        .get("bytes_written")
                        .filter(|v| is_json_integer(v))
                        .and_then(as_json_i128)
                        .is_none_or(|n| n < 0)
                {
                    return Err(invalid());
                }
            } else {
                // ssh_download
                let mut required: BTreeSet<&str> =
                    ["outcome", "remote_path", "encoding", "size", "content"]
                        .into_iter()
                        .collect();
                if has_reuse {
                    required.insert("reuse_expires_in");
                }
                for req in &required {
                    if !reply.contains_key(*req) {
                        return Err(invalid());
                    }
                }
                for key in reply.keys() {
                    if !required.contains(key.as_str()) && key != "truncated" {
                        return Err(invalid());
                    }
                }
                if !reply.get("remote_path").is_some_and(Value::is_string)
                    || !matches!(
                        reply.get("encoding").and_then(Value::as_str),
                        Some("text" | "base64")
                    )
                    || reply
                        .get("size")
                        .filter(|v| is_json_integer(v))
                        .and_then(as_json_i128)
                        .is_none_or(|n| n < 0)
                    || !reply.get("content").is_some_and(Value::is_string)
                    || reply.get("truncated").is_some_and(|v| !v.is_boolean())
                {
                    return Err(invalid());
                }
            }
            Ok(reply_val.clone())
        }
        op if CONSOLE_OPERATIONS.contains(&op) => {
            if op == "console_open" {
                let mut expected: BTreeSet<&str> = ["console", "expires_in"].into_iter().collect();
                if payload.contains_key("reuse_minutes") {
                    expected.insert("reuse_expires_in");
                }
                let actual: BTreeSet<&str> = reply.keys().map(String::as_str).collect();
                let console = reply
                    .get("console")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid)?;
                let exp_in = reply
                    .get("expires_in")
                    .filter(|v| is_json_integer(v))
                    .and_then(as_json_i128)
                    .ok_or_else(invalid)?;
                if actual != expected
                    || !is_canonical_uuid(console)
                    || !(1..=CONSOLE_SECONDS as i128).contains(&exp_in)
                {
                    return Err(invalid());
                }
                if let Some(reuse_val) = reply.get("reuse_expires_in") {
                    let reuse = Some(reuse_val)
                        .filter(|v| is_json_integer(v))
                        .and_then(as_json_i128)
                        .ok_or_else(invalid)?;
                    if !(0..=(MAX_CONSOLE_REUSE_MINUTES as i128 * 60)).contains(&reuse) {
                        return Err(invalid());
                    }
                }
            } else if op == "console_view" {
                let status_only = payload.get("status_only") == Some(&Value::Bool(true));
                let expected: BTreeSet<&str> = if status_only {
                    ["width", "height", "changed"].into_iter().collect()
                } else {
                    ["width", "height", "png_base64", "scale"]
                        .into_iter()
                        .collect()
                };
                let actual: BTreeSet<&str> = reply.keys().map(String::as_str).collect();
                let width = reply
                    .get("width")
                    .filter(|v| is_json_integer(v))
                    .and_then(as_json_i128)
                    .ok_or_else(invalid)?;
                let height = reply
                    .get("height")
                    .filter(|v| is_json_integer(v))
                    .and_then(as_json_i128)
                    .ok_or_else(invalid)?;
                if actual != expected
                    || !(1..=2048).contains(&width)
                    || !(1..=1536).contains(&height)
                {
                    return Err(invalid());
                }
                if status_only {
                    if !reply.get("changed").is_some_and(Value::is_boolean) {
                        return Err(invalid());
                    }
                    return Ok(reply_val.clone());
                }
                let scale = reply
                    .get("scale")
                    .filter(|v| is_json_integer(v))
                    .and_then(as_json_i128)
                    .ok_or_else(invalid)?;
                if !matches!(scale, 1 | 2 | 4 | 8) {
                    return Err(invalid());
                }
                let png_b64 = reply
                    .get("png_base64")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid)?;
                let png = B64_STANDARD
                    .decode(png_b64.as_bytes())
                    .map_err(|_| invalid())?;
                if !png.starts_with(PNG_MAGIC) || png.len() > MAX_PNG_BYTES {
                    return Err(invalid());
                }
            } else if reply.len() != 1
                || reply.get("outcome").and_then(Value::as_str) != Some("succeeded")
            {
                return Err(invalid());
            }
            Ok(reply_val.clone())
        }
        "request_edit" | "edit_status" => {
            let edit_obj = if operation == "request_edit" {
                payload.get("request").and_then(Value::as_object)
            } else {
                None
            };
            let expected_id = if let Some(edit) = edit_obj {
                edit.get("id").and_then(Value::as_str).ok_or_else(invalid)?
            } else {
                payload
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid)?
            };
            if !reply.contains_key("id") || !reply.contains_key("status") {
                return Err(invalid());
            }
            for key in reply.keys() {
                if !matches!(key.as_str(), "id" | "status" | "result") {
                    return Err(invalid());
                }
            }
            if reply.get("id").and_then(Value::as_str) != Some(expected_id) {
                return Err(invalid());
            }
            let st = reply
                .get("status")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            if !EDIT_STATUSES.contains(&st) {
                return Err(invalid());
            }
            if let Some(res_val) = reply.get("result") {
                let res_str = res_val.as_str().ok_or_else(invalid)?;
                let op_allows_result = edit_obj.is_none_or(|e| {
                    matches!(
                        e.get("operation").and_then(Value::as_str),
                        Some("create_entry" | "create_group")
                    )
                });
                if st != "applied" || !op_allows_result || !is_canonical_uuid(res_str) {
                    return Err(invalid());
                }
            }
            Ok(reply_val.clone())
        }
        "discover" => {
            if reply.len() != 1 || !reply.contains_key("vaults") {
                return Err(invalid());
            }
            let vaults = reply
                .get("vaults")
                .and_then(Value::as_array)
                .ok_or_else(invalid)?;
            for vault_val in vaults {
                let vault = vault_val.as_object().ok_or_else(invalid)?;
                let expected_keys: BTreeSet<&str> = [
                    "id",
                    "name",
                    "locked",
                    "cached",
                    "available",
                    "groups",
                    "entries",
                ]
                .into_iter()
                .collect();
                let actual: BTreeSet<&str> = vault.keys().map(String::as_str).collect();
                if actual != expected_keys
                    || !vault.get("name").is_some_and(Value::is_string)
                    || !vault.get("locked").is_some_and(Value::is_boolean)
                    || !vault.get("cached").is_some_and(Value::is_boolean)
                    || !vault.get("available").is_some_and(Value::is_boolean)
                {
                    return Err(invalid());
                }
                let vid = vault
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid)?;
                normalize_uuid(vid).map_err(|_| invalid())?;
                let groups = vault
                    .get("groups")
                    .and_then(Value::as_array)
                    .ok_or_else(invalid)?;
                for g_val in groups {
                    let g = g_val.as_object().ok_or_else(invalid)?;
                    if g.len() != 3
                        || !g.contains_key("id")
                        || !g.contains_key("name")
                        || !g.contains_key("parent")
                        || !g.get("name").is_some_and(Value::is_string)
                    {
                        return Err(invalid());
                    }
                    let gid = g.get("id").and_then(Value::as_str).ok_or_else(invalid)?;
                    normalize_uuid(gid).map_err(|_| invalid())?;
                    if let Some(p) = g.get("parent") {
                        if !p.is_null() {
                            let ps = p.as_str().ok_or_else(invalid)?;
                            normalize_uuid(ps).map_err(|_| invalid())?;
                        }
                    }
                }
                let entries = vault
                    .get("entries")
                    .and_then(Value::as_array)
                    .ok_or_else(invalid)?;
                for e_val in entries {
                    let e = e_val.as_object().ok_or_else(invalid)?;
                    if e.len() != 3
                        || !e.contains_key("id")
                        || !e.contains_key("title")
                        || !e.contains_key("group")
                        || !e.get("title").is_some_and(Value::is_string)
                    {
                        return Err(invalid());
                    }
                    let eid = e.get("id").and_then(Value::as_str).ok_or_else(invalid)?;
                    let egid = e.get("group").and_then(Value::as_str).ok_or_else(invalid)?;
                    normalize_uuid(eid).map_err(|_| invalid())?;
                    normalize_uuid(egid).map_err(|_| invalid())?;
                }
            }
            Ok(reply_val.clone())
        }
        "list_vaults" => {
            if reply.len() != 1 || !reply.contains_key("vaults") {
                return Err(invalid());
            }
            let vaults = reply
                .get("vaults")
                .and_then(Value::as_array)
                .ok_or_else(invalid)?;
            for row_val in vaults {
                let row = row_val.as_object().ok_or_else(invalid)?;
                if row.len() != 2
                    || !row.contains_key("id")
                    || !row.contains_key("name")
                    || !row.get("name").is_some_and(Value::is_string)
                {
                    return Err(invalid());
                }
                let id = row.get("id").and_then(Value::as_str).ok_or_else(invalid)?;
                if !is_canonical_uuid(id) {
                    return Err(invalid());
                }
            }
            Ok(reply_val.clone())
        }
        "use_password" => {
            let usage_obj = payload.get("usage").and_then(Value::as_object);
            let usage_type = usage_obj
                .and_then(|u| u.get("type"))
                .and_then(Value::as_str);
            if usage_type == Some("https_results") {
                let write = usage_obj
                    .and_then(|u| u.get("request"))
                    .and_then(|r| r.get("method"))
                    .and_then(Value::as_str)
                    .is_some_and(|m| HTTP_WRITE_METHODS.contains(&m));
                let proj = usage_obj
                    .and_then(|u| u.get("result"))
                    .and_then(Value::as_object);
                validate_https_outcome(reply, true, write, proj)?;
                return Ok(reply_val.clone());
            }
            if matches!(usage_type, Some("local_command" | "networked_command")) {
                if reply.len() != 1
                    || reply.get("outcome").and_then(Value::as_str) != Some("dispatched")
                {
                    return Err(invalid());
                }
                return Ok(reply_val.clone());
            }
            if payload.contains_key("command") {
                if reply.len() != 1
                    || !matches!(
                        reply.get("outcome").and_then(Value::as_str),
                        Some("succeeded" | "failed" | "uncertain")
                    )
                {
                    return Err(invalid());
                }
                return Ok(reply_val.clone());
            }
            validate_https_outcome(reply, false, false, None)?;
            Ok(reply_val.clone())
        }
        "list_entries" => {
            if reply.len() != 1 || !reply.contains_key("entries") {
                return Err(invalid());
            }
            let entries = reply
                .get("entries")
                .and_then(Value::as_array)
                .ok_or_else(invalid)?;
            let required = ["id", "title", "group_path"];
            let empty_fields = Vec::new();
            let fields = payload
                .get("fields")
                .and_then(Value::as_array)
                .unwrap_or(&empty_fields);
            let field_names: Vec<&str> = fields.iter().filter_map(Value::as_str).collect();

            for row_val in entries {
                let row = row_val.as_object().ok_or_else(invalid)?;
                for req in required {
                    if !row.contains_key(req) {
                        return Err(invalid());
                    }
                }
                for key in row.keys() {
                    if !required.contains(&key.as_str()) && !field_names.contains(&key.as_str()) {
                        return Err(invalid());
                    }
                }
                let id = row.get("id").and_then(Value::as_str).ok_or_else(invalid)?;
                if !is_canonical_uuid(id) || !row.get("title").is_some_and(Value::is_string) {
                    return Err(invalid());
                }
                let gp = row
                    .get("group_path")
                    .and_then(Value::as_array)
                    .ok_or_else(invalid)?;
                if !gp.iter().all(Value::is_string) {
                    return Err(invalid());
                }
                for &field in &field_names {
                    let Some(val) = row.get(field) else {
                        continue;
                    };
                    match field {
                        "has_totp" => {
                            if !val.is_boolean() {
                                return Err(invalid());
                            }
                        }
                        "custom_attribute_keys" | "attachments" => {
                            let arr = val.as_array().ok_or_else(invalid)?;
                            if !arr.iter().all(Value::is_string) {
                                return Err(invalid());
                            }
                        }
                        _ => {
                            if !val.is_string() {
                                return Err(invalid());
                            }
                        }
                    }
                }
            }
            Ok(reply_val.clone())
        }
        _ => Err(invalid()),
    }
}

/// Checks directory ownership and owner-only permissions before loading or creating a token file.
pub(crate) fn verify_private_dir(path: &Path) -> Result<(), CliError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| CliError::protocol(ErrorCode::TokenStorage, None))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CliError::protocol(ErrorCode::TokenStorage, None));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != current_unix_euid() || (meta.mode() & 0o077) != 0 {
            return Err(CliError::protocol(ErrorCode::TokenStorage, None));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CliError::protocol(ErrorCode::TokenStorage, None));
        }
        crate::entrypoint::verify_windows_owner_only(path)
            .map_err(|_| CliError::protocol(ErrorCode::TokenStorage, None))?;
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn current_unix_euid() -> u32 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(eff) = rest.split_whitespace().nth(1) {
                    if let Ok(uid) = eff.parse::<u32>() {
                        return uid;
                    }
                }
            }
        }
    }
    0
}

/// Reads or lazily initializes the 64-hex profile token file inside an owner-only directory,
/// matching `runner_token.py:credential`.
pub fn credential_from_token_file(path: &Path, create: bool) -> Result<String, CliError> {
    let err = || CliError::protocol(ErrorCode::TokenStorage, None);
    if !path.is_absolute() {
        return Err(err());
    }
    let name = path.file_name().and_then(|s| s.to_str()).ok_or_else(err)?;
    if name.is_empty() || name == "." || name == ".." {
        return Err(err());
    }
    let parent = path.parent().ok_or_else(err)?;
    verify_private_dir(parent)?;

    let lock_file = open_profile_lock_handle(parent)?;
    if create {
        lock_file.lock().map_err(|_| err())?;
    } else {
        lock_file.lock_shared().map_err(|_| err())?;
    }

    let result = (|| -> Result<String, CliError> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !create {
                    return Err(CliError::UninitializedProfile);
                }
                initialize_token_file(parent, path)?;
                std::fs::symlink_metadata(path).map_err(|_| err())?
            }
            Err(_) => return Err(err()),
        };

        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let file = File::open(path).map_err(|_| err())?;
            let fmeta = file.metadata().map_err(|_| err())?;
            if !fmeta.is_file()
                || fmeta.dev() != meta.dev()
                || fmeta.ino() != meta.ino()
                || fmeta.uid() != current_unix_euid()
                || (fmeta.mode() & 0o077) != 0
                || fmeta.nlink() != 1
                || fmeta.len() != 65
            {
                return Err(err());
            }
            read_validated_token(file)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || meta.len() != 65 {
                return Err(err());
            }
            crate::entrypoint::verify_windows_owner_only(path).map_err(|_| err())?;
            let file = File::open(path).map_err(|_| err())?;
            let fmeta = file.metadata().map_err(|_| err())?;
            if !fmeta.is_file()
                || (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || fmeta.len() != 65
            {
                return Err(err());
            }
            read_validated_token(file)
        }
    })();

    let _ = lock_file.unlock();
    result
}

fn open_profile_lock_handle(parent: &Path) -> Result<File, CliError> {
    let err = || CliError::protocol(ErrorCode::TokenStorage, None);
    #[cfg(unix)]
    {
        File::open(parent).map_err(|_| err())
    }
    #[cfg(windows)]
    {
        let lock_path = parent.join(".token.lock");
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        let file = opts.open(&lock_path).map_err(|_| err())?;
        let _ = keeper_win_sandbox::restrict_path_to_owner(&lock_path);
        Ok(file)
    }
}

fn initialize_token_file(parent: &Path, target: &Path) -> Result<(), CliError> {
    let err = || CliError::protocol(ErrorCode::TokenStorage, None);
    let temp_name = format!(".token-{}", Uuid::new_v4().simple());
    let temp_path = parent.join(temp_name);

    let mut token_bytes = zeroize::Zeroizing::new([0u8; 32]);
    token_bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    token_bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let token_hex = zeroize::Zeroizing::new(hex::encode(*token_bytes));
    let mut payload = zeroize::Zeroizing::new(token_hex.as_bytes().to_vec());
    payload.push(b'\n');

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let create_res = (|| -> io::Result<()> {
        let mut file = opts.open(&temp_path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);
        keeper_win_sandbox::restrict_path_to_owner(&temp_path)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        std::fs::rename(&temp_path, target)?;
        keeper_win_sandbox::restrict_path_to_owner(target)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        Ok(())
    })();

    if create_res.is_err() {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err());
    }
    Ok(())
}

fn read_validated_token(mut file: File) -> Result<String, CliError> {
    let err = || CliError::protocol(ErrorCode::TokenStorage, None);
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(66));
    std::io::Read::by_ref(&mut file)
        .take(66)
        .read_to_end(&mut buf)
        .map_err(|_| err())?;
    if buf.len() != 65 || buf[64] != b'\n' {
        return Err(err());
    }
    let hex_part = std::str::from_utf8(&buf[..64]).map_err(|_| err())?;
    if !is_lower_sha256_hex(hex_part) {
        return Err(err());
    }
    Ok(hex_part.to_owned())
}

/// Polls a status endpoint with exponential backoff (`1s -> 2s -> 4s -> 5s`) up to `seconds`,
/// matching `agent_cli.py:wait_status`.
pub async fn wait_status(
    transport: &dyn CliTransport,
    endpoint: &str,
    payload: &Value,
    seconds: u64,
    field: Option<&str>,
    expected: Option<&Value>,
) -> Result<Value, CliError> {
    wait_status_with_backoff(
        transport,
        endpoint,
        payload,
        Duration::from_secs(seconds),
        Duration::from_secs(1),
        Duration::from_secs(5),
        field,
        expected,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn wait_status_with_backoff(
    transport: &dyn CliTransport,
    endpoint: &str,
    payload: &Value,
    timeout: Duration,
    initial_delay: Duration,
    max_delay: Duration,
    field: Option<&str>,
    expected: Option<&Value>,
    mut recorded_delays: Option<&mut Vec<Duration>>,
) -> Result<Value, CliError> {
    let deadline = Instant::now() + timeout;
    let mut delay = initial_delay;
    let mut last: Option<Value> = None;

    while Instant::now() < deadline {
        match send_broker_request(transport, endpoint, payload, None, Some(deadline))
            .await
            .and_then(|raw_reply| validate_response(&raw_reply, payload))
        {
            Ok(result) => {
                last = Some(result.clone());
                if result.get("outcome").and_then(Value::as_str) == Some("failed") {
                    let mut out = result.as_object().cloned().unwrap_or_default();
                    out.insert("wait".to_owned(), Value::String("failed".to_owned()));
                    return Ok(Value::Object(out));
                }
                if let Some(field_name) = field {
                    let expected_val = expected.unwrap_or(&Value::Null);
                    let matched =
                        result
                            .get("data")
                            .and_then(Value::as_array)
                            .is_some_and(|rows| {
                                rows.iter().any(|row| {
                                    row.as_object()
                                        .and_then(|obj| obj.get(field_name))
                                        .is_some_and(|v| scalar_matches_typed(v, expected_val))
                                })
                            });
                    if matched {
                        let mut out = result.as_object().cloned().unwrap_or_default();
                        out.insert("wait".to_owned(), Value::String("matched".to_owned()));
                        return Ok(Value::Object(out));
                    }
                } else if result.get("changed").and_then(Value::as_bool) == Some(true) {
                    let mut out = result.as_object().cloned().unwrap_or_default();
                    out.insert("wait".to_owned(), Value::String("changed".to_owned()));
                    return Ok(Value::Object(out));
                }
            }
            Err(err) => {
                if err.error_code() == Some(ErrorCode::WaitElapsed) {
                    break;
                }
                if err.error_code() != Some(ErrorCode::Busy) {
                    return Err(err);
                }
            }
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let sleep_dur = delay.min(deadline.saturating_duration_since(now));
        if let Some(log) = recorded_delays.as_deref_mut() {
            log.push(sleep_dur);
        }
        tokio::time::sleep(sleep_dur).await;
        delay = (delay * 2).min(max_delay);
    }

    let Some(last_val) = last else {
        return Err(CliError::protocol(ErrorCode::WaitElapsed, None));
    };
    let mut out = last_val.as_object().cloned().unwrap_or_default();
    out.remove("data");
    out.insert("wait".to_owned(), Value::String("timed_out".to_owned()));
    Ok(Value::Object(out))
}

fn read_bounded_stdin(stdin: &mut dyn Read, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    stdin.take(max_bytes as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

fn read_strict_stdin_json(stdin: &mut dyn Read, default_detail: &str) -> Result<Value, CliError> {
    let raw = read_bounded_stdin(stdin, REQUEST_LIMIT)
        .map_err(|_| CliError::protocol(ErrorCode::InvalidRequest, Some(default_detail)))?;
    if raw.is_empty() || raw.len() >= REQUEST_LIMIT {
        return Err(CliError::protocol(
            ErrorCode::InvalidRequest,
            Some(default_detail),
        ));
    }
    parse_strict_json_bytes(&raw, REQUEST_MAX_DEPTH)
        .map_err(|_| CliError::protocol(ErrorCode::InvalidRequest, Some(default_detail)))
}

fn build_context_object(ctx: &CliContextConfig) -> Map<String, Value> {
    let mut map = Map::new();
    for (key, raw, limit) in [
        ("model", ctx.model.as_deref(), 160usize),
        ("chat", ctx.chat.as_deref(), 160usize),
        ("chat_id", ctx.chat_id.as_deref(), 160usize),
        ("note", ctx.note.as_deref(), 180usize),
    ] {
        if let Some(val) = raw.and_then(|r| sanitize_context_value(r, limit)) {
            map.insert(key.to_owned(), Value::String(val));
        }
    }
    map
}

fn parse_wait_expected_json(raw: &str) -> Result<Value, String> {
    if raw.chars().count() > MAX_GUEST_TEXT {
        return Err("Provide a result field and one JSON scalar.".to_owned());
    }
    let val = parse_strict_json_bytes(raw.as_bytes(), REQUEST_MAX_DEPTH)
        .map_err(|_| "Provide a result field and one JSON scalar.".to_owned())?;
    match &val {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(val),
        Value::Number(n) if n.as_f64().is_none_or(f64::is_finite) => Ok(val),
        _ => Err("Provide a result field and one JSON scalar.".to_owned()),
    }
}

struct PreparedCommand {
    operation: &'static str,
    payload: Map<String, Value>,
    timeout_seconds: Option<u64>,
    until_field: Option<String>,
    expected_scalar: Option<Value>,
    read_stdin_upload: bool,
    read_stdin_usage: bool,
    provision_account: Option<String>,
    certificate_sha256: Option<String>,
    stdin_json_kind: Option<&'static str>,
    register_workflow: bool,
    emit_png: bool,
    details_flag: bool,
}

fn prepare_command(
    cmd: AgentCommand,
    config: &CliRuntimeConfig,
) -> Result<PreparedCommand, (u8, String)> {
    let parser_err = |msg: &str| (2u8, format!("error: {msg}\n"));

    let mut prep = PreparedCommand {
        operation: "",
        payload: Map::new(),
        timeout_seconds: None,
        until_field: None,
        expected_scalar: None,
        read_stdin_upload: false,
        read_stdin_usage: false,
        provision_account: None,
        certificate_sha256: None,
        stdin_json_kind: None,
        register_workflow: false,
        emit_png: false,
        details_flag: false,
    };

    match cmd {
        AgentCommand::Discover(args) => {
            prep.operation = "discover";
            if let Some(v) = args.vault.filter(|s| !s.is_empty()) {
                prep.payload.insert("vault".to_owned(), Value::String(v));
            }
            if args.summary {
                prep.payload.insert("summary".to_owned(), Value::Bool(true));
            }
            if let Some(q) = args.query {
                if q.trim().is_empty()
                    || q.chars().count() > 128
                    || !q.chars().all(keeper_core_is_printable)
                {
                    return Err(parser_err(
                        "--query must be a non-empty printable string of at most 128 characters.",
                    ));
                }
                prep.payload.insert("query".to_owned(), Value::String(q));
            }
        }
        AgentCommand::Access { command } => match command {
            AccessCommand::Request(_) => {
                prep.operation = "request_access";
                prep.stdin_json_kind = Some("request_access");
            }
            AccessCommand::Status(args) => {
                prep.operation = "access_status";
                prep.details_flag = args.details;
                if args.details {
                    prep.payload.insert("details".to_owned(), Value::Bool(true));
                }
            }
            AccessCommand::Extend(args) => {
                prep.operation = "extend_access";
                if let Some(days) = args.days {
                    if !(1..=MAX_TOKEN_LIFESPAN_DAYS as i64).contains(&days) {
                        return Err(parser_err(&format!(
                            "--days needs a duration from 1 to {MAX_TOKEN_LIFESPAN_DAYS} days"
                        )));
                    }
                    prep.payload
                        .insert("days".to_owned(), Value::Number(Number::from(days)));
                }
                if let Some(ext_id) = args.id {
                    prep.payload
                        .insert("extension_id".to_owned(), Value::String(ext_id));
                }
            }
            AccessCommand::Release(args) => {
                prep.operation = "release_entry";
                prep.payload
                    .insert("vault".to_owned(), Value::String(args.vault));
                prep.payload
                    .insert("entry".to_owned(), Value::String(args.entry));
            }
        },
        AgentCommand::Edits { command } => match command {
            EditsCommand::Request(_) => {
                prep.operation = "request_edit";
                prep.stdin_json_kind = Some("request_edit");
            }
            EditsCommand::Status(args) => {
                prep.operation = "edit_status";
                prep.payload
                    .insert("id".to_owned(), Value::String(args.request));
            }
        },
        AgentCommand::Results { command } => match command {
            ResultsCommand::Status(args) => {
                prep.operation = "write_status";
                prep.payload
                    .insert("receipt".to_owned(), Value::String(args.receipt));
            }
        },
        AgentCommand::Workflows { command } => match command {
            WorkflowsCommand::Request(args) => {
                prep.operation = "workflow_request";
                prep.register_workflow = args.register;
                prep.stdin_json_kind = Some("workflow_request");
            }
            WorkflowsCommand::Status(args) => {
                prep.operation = "workflow_status";
                prep.payload
                    .insert("workflow".to_owned(), Value::String(args.workflow));
            }
            WorkflowsCommand::Run(args) => {
                prep.operation = "workflow_run";
                prep.payload
                    .insert("workflow".to_owned(), Value::String(args.workflow));
                prep.payload
                    .insert("step".to_owned(), Value::String(args.step));
            }
        },
        AgentCommand::Vaults { command } => match command {
            VaultsCommand::List(_) => {
                prep.operation = "list_vaults";
            }
        },
        AgentCommand::Entries { command } => match command {
            EntriesCommand::List(args) => {
                prep.operation = "list_entries";
                if let Some(v) = args.vault.filter(|s| !s.is_empty()) {
                    prep.payload.insert("vault".to_owned(), Value::String(v));
                }
                if !args.field.is_empty() {
                    let mut seen = BTreeSet::new();
                    let mut list = Vec::new();
                    for f in args.field {
                        let s = f.as_str();
                        if seen.insert(s) {
                            list.push(Value::String(s.to_owned()));
                        }
                    }
                    prep.payload.insert("fields".to_owned(), Value::Array(list));
                }
                if args.include_reviewed {
                    prep.payload
                        .insert("include_reviewed".to_owned(), Value::Bool(true));
                }
            }
        },
        AgentCommand::Use(args) => {
            prep.operation = "use_password";
            if let Some(v) = args.vault.filter(|s| !s.is_empty()) {
                prep.payload.insert("vault".to_owned(), Value::String(v));
            }
            prep.payload
                .insert("entry".to_owned(), Value::String(args.entry));
            if let Some(pin) = &args.certificate_sha256 {
                if !is_lower_sha256_hex(pin) {
                    return Err(parser_err(
                        "--certificate-sha256 must be 64 lowercase hex characters.",
                    ));
                }
                if args.action.as_ref().is_some_and(|a| !a.is_empty()) {
                    return Err(parser_err(
                        "--certificate-sha256 applies only to usage descriptors.",
                    ));
                }
                prep.certificate_sha256 = Some(pin.clone());
            }
            if let Some(action) = args.action.filter(|s| !s.is_empty()) {
                prep.payload
                    .insert("action".to_owned(), Value::String(action));
            } else {
                prep.read_stdin_usage = true;
            }
            if let Some(receipt) = args.receipt {
                prep.payload
                    .insert("receipt".to_owned(), Value::String(receipt));
            }
        }
        AgentCommand::Accounts { command } => match command {
            AccountsCommand::Provision(args) => {
                prep.operation = "use_password";
                prep.payload
                    .insert("vault".to_owned(), Value::String(args.vault));
                prep.payload
                    .insert("entry".to_owned(), Value::String(args.entry));
                prep.payload
                    .insert("receipt".to_owned(), Value::String(args.receipt));
                prep.provision_account = Some(args.account);
                prep.read_stdin_usage = true;
            }
        },
        AgentCommand::Console { command } => match command {
            ConsoleCommand::Open(args) => {
                prep.operation = "console_open";
                prep.payload
                    .insert("vault".to_owned(), Value::String(args.vault));
                prep.payload
                    .insert("entry".to_owned(), Value::String(args.entry));
                if let Some(m) = args.reuse_for {
                    if !(1..=MAX_CONSOLE_REUSE_MINUTES as i64).contains(&m) {
                        return Err(parser_err(&format!(
                            "--reuse-for needs a duration from 1 to {MAX_CONSOLE_REUSE_MINUTES} minutes"
                        )));
                    }
                    prep.payload
                        .insert("reuse_minutes".to_owned(), Value::Number(Number::from(m)));
                }
                prep.stdin_json_kind = Some("console_open");
            }
            ConsoleCommand::View(args) => {
                prep.operation = "console_view";
                prep.payload
                    .insert("console".to_owned(), Value::String(args.console));
                if args.mode.status {
                    prep.payload
                        .insert("status_only".to_owned(), Value::Bool(true));
                }
                prep.emit_png = args.mode.png;
            }
            ConsoleCommand::Input(args) => {
                prep.operation = "console_input";
                prep.payload
                    .insert("console".to_owned(), Value::String(args.console));
                prep.stdin_json_kind = Some("console_input");
            }
            ConsoleCommand::Close(args) => {
                prep.operation = "console_close";
                prep.payload
                    .insert("console".to_owned(), Value::String(args.console));
            }
            ConsoleCommand::Wait(args) => {
                prep.operation = "console_view";
                if !(1..=MAX_WAIT_SECONDS as i64).contains(&args.timeout) {
                    return Err(parser_err(&format!(
                        "--timeout needs a duration from 1 to {MAX_WAIT_SECONDS} seconds"
                    )));
                }
                prep.timeout_seconds = Some(args.timeout as u64);
                prep.payload
                    .insert("console".to_owned(), Value::String(args.console));
                prep.payload
                    .insert("status_only".to_owned(), Value::Bool(true));
            }
        },
        AgentCommand::Guest { command } => match command {
            GuestCommand::Run(args) => {
                prep.operation = "guest_run";
                prep.payload
                    .insert("vault".to_owned(), Value::String(args.vault));
                prep.payload
                    .insert("entry".to_owned(), Value::String(args.entry));
                prep.payload
                    .insert("receipt".to_owned(), Value::String(args.receipt));
                if let Some(m) = args.reuse_for {
                    if !(1..=MAX_GUEST_REUSE_MINUTES as i64).contains(&m) {
                        return Err(parser_err(&format!(
                            "--reuse-for needs a duration from 1 to {MAX_GUEST_REUSE_MINUTES} minutes"
                        )));
                    }
                    prep.payload
                        .insert("reuse_minutes".to_owned(), Value::Number(Number::from(m)));
                }
                prep.stdin_json_kind = Some("guest_run");
            }
            GuestCommand::Status(args) => {
                prep.operation = "guest_status";
                prep.payload
                    .insert("receipt".to_owned(), Value::String(args.receipt));
            }
            GuestCommand::Release(args) => {
                prep.operation = "guest_release";
                prep.payload
                    .insert("receipt".to_owned(), Value::String(args.receipt));
            }
            GuestCommand::Wait(args) => {
                prep.operation = "guest_status";
                if !(1..=MAX_WAIT_SECONDS as i64).contains(&args.timeout) {
                    return Err(parser_err(&format!(
                        "--timeout needs a duration from 1 to {MAX_WAIT_SECONDS} seconds"
                    )));
                }
                if validate_result_columns(std::slice::from_ref(&args.until)).is_err() {
                    return Err(parser_err("Provide a result field and one JSON scalar."));
                }
                let expected =
                    parse_wait_expected_json(&args.equals_json).map_err(|msg| parser_err(&msg))?;
                prep.timeout_seconds = Some(args.timeout as u64);
                prep.until_field = Some(args.until);
                prep.expected_scalar = Some(expected);
                prep.payload
                    .insert("receipt".to_owned(), Value::String(args.receipt));
            }
        },
        AgentCommand::Run(args) => {
            prep.operation = "use_password";
            if let Some(v) = args.vault.filter(|s| !s.is_empty()) {
                prep.payload.insert("vault".to_owned(), Value::String(v));
            }
            prep.payload
                .insert("entry".to_owned(), Value::String(args.entry));
            let slice = if args.command.first().map(String::as_str) == Some("--") {
                &args.command[1..]
            } else {
                &args.command[..]
            };
            let validated_cmd =
                validate_windows_command_path(slice).map_err(|e| parser_err(&e.to_string()))?;

            if let Some(action) = args.action.filter(|s| !s.is_empty()) {
                if args.origin.is_some()
                    || args.prompt_variable.is_some()
                    || args.environment_json.is_some()
                    || args.prompt_contains.is_some()
                {
                    return Err(parser_err(
                        "Use either a legacy action ID or a supplied network destination.",
                    ));
                }
                prep.payload
                    .insert("action".to_owned(), Value::String(action));
                prep.payload.insert(
                    "command".to_owned(),
                    Value::Array(validated_cmd.into_iter().map(Value::String).collect()),
                );
            } else {
                let has_origin = args.origin.as_ref().is_some_and(|s| !s.is_empty());
                let has_prompt_var = args.prompt_variable.as_ref().is_some_and(|s| !s.is_empty());
                if has_origin != has_prompt_var {
                    return Err(parser_err(
                        "Networked commands need both --origin and --prompt-variable.",
                    ));
                }
                if (args.environment_json.is_some() || args.prompt_contains.is_some())
                    && !has_origin
                {
                    return Err(parser_err(
                        "Declared environment requires a dynamic network destination.",
                    ));
                }
                if args.input && !has_origin {
                    return Err(parser_err(
                        "Only networked commands accept an input artifact.",
                    ));
                }

                let mut usage = Map::new();
                usage.insert(
                    "type".to_owned(),
                    Value::String(
                        if has_origin {
                            "networked_command"
                        } else {
                            "local_command"
                        }
                        .to_owned(),
                    ),
                );
                usage.insert(
                    "command".to_owned(),
                    Value::Array(validated_cmd.into_iter().map(Value::String).collect()),
                );
                if let (Some(orig), Some(pvar)) = (args.origin, args.prompt_variable) {
                    usage.insert("origin".to_owned(), Value::String(orig));
                    usage.insert("prompt_variable".to_owned(), Value::String(pvar));
                }
                if let Some(pc) = args.prompt_contains.filter(|s| !s.is_empty()) {
                    usage.insert("prompt_contains".to_owned(), Value::String(pc));
                }
                if let Some(env_json) = args.environment_json.filter(|s| !s.is_empty()) {
                    let parsed_env =
                        parse_strict_json_bytes(env_json.as_bytes(), REQUEST_MAX_DEPTH).map_err(
                            |_| parser_err("Invalid credential-use command or destination."),
                        )?;
                    usage.insert("environment".to_owned(), parsed_env);
                }
                let validated_usage = validate_usage_request(&Value::Object(usage))
                    .map_err(|e| parser_err(&e.to_string()))?;
                prep.payload.insert("usage".to_owned(), validated_usage);
            }
            prep.read_stdin_upload = args.input;
        }
        AgentCommand::Ssh { command } => {
            let (op, common) = match &command {
                SshCommand::Exec(a) => ("ssh_exec", &a.common),
                SshCommand::Upload(a) => ("ssh_upload", &a.common),
                SshCommand::Download(a) => ("ssh_download", &a.common),
            };
            prep.operation = op;
            prep.payload
                .insert("vault".to_owned(), Value::String(common.vault.clone()));
            prep.payload
                .insert("entry".to_owned(), Value::String(common.entry.clone()));
            let normalized_origin = validate_endpoint_target(&common.origin, &[Scheme::Ssh], true)
                .map_err(|_| parser_err("Provide a valid ssh:// origin."))?;
            prep.payload
                .insert("origin".to_owned(), Value::String(normalized_origin));
            if let Some(att) = &common.attachment {
                prep.payload
                    .insert("attachment".to_owned(), Value::String(att.clone()));
            }
            if let Some(fp) = &common.host_key_sha256 {
                prep.payload
                    .insert("host_key_sha256".to_owned(), Value::String(fp.clone()));
            }
            if let Some(t) = common.timeout {
                if !(1..=MAX_SSH_TIMEOUT as i64).contains(&t) {
                    return Err(parser_err(&format!(
                        "--timeout needs a duration from 1 to {MAX_SSH_TIMEOUT} seconds"
                    )));
                }
                prep.timeout_seconds = Some(t as u64);
                prep.payload
                    .insert("timeout".to_owned(), Value::Number(Number::from(t)));
            }
            if let Some(m) = common.reuse_for {
                if !(1..=MAX_SSH_REUSE_MINUTES as i64).contains(&m) {
                    return Err(parser_err(&format!(
                        "--reuse-for needs a duration from 1 to {MAX_SSH_REUSE_MINUTES} minutes"
                    )));
                }
                prep.payload
                    .insert("reuse_minutes".to_owned(), Value::Number(Number::from(m)));
            }

            match command {
                SshCommand::Exec(a) => {
                    if let Some(cmd_str) = a.command {
                        prep.payload
                            .insert("command".to_owned(), Value::String(cmd_str));
                    } else {
                        prep.stdin_json_kind = Some("ssh_exec");
                    }
                    if a.sudo {
                        prep.payload.insert("sudo".to_owned(), Value::Bool(true));
                    }
                    if let Some(sudo_entry) = a.sudo_entry {
                        if !a.sudo {
                            return Err(parser_err("--sudo-entry requires --sudo"));
                        }
                        prep.payload
                            .insert("sudo_entry".to_owned(), Value::String(sudo_entry));
                    }
                }
                SshCommand::Upload(a) => {
                    prep.payload
                        .insert("remote_path".to_owned(), Value::String(a.remote_path));
                    prep.payload
                        .insert("mode".to_owned(), Value::String(a.mode));
                    if a.input == a.content_base64.is_some() {
                        return Err(parser_err(
                            "Provide either --input or --content-base64 for ssh upload.",
                        ));
                    }
                    if let Some(b64) = a.content_base64 {
                        prep.payload
                            .insert("content_base64".to_owned(), Value::String(b64));
                    }
                    prep.read_stdin_upload = a.input;
                }
                SshCommand::Download(a) => {
                    prep.payload
                        .insert("remote_path".to_owned(), Value::String(a.remote_path));
                    prep.payload.insert(
                        "encoding".to_owned(),
                        Value::String(a.encoding.as_str().to_owned()),
                    );
                    if let Some(mb) = a.max_bytes {
                        prep.payload
                            .insert("max_bytes".to_owned(), Value::Number(Number::from(mb)));
                    }
                }
            }
        }
    }

    prep.payload
        .insert("version".to_owned(), Value::Number(Number::from(1)));
    prep.payload.insert(
        "operation".to_owned(),
        Value::String(prep.operation.to_owned()),
    );

    let ctx_obj = build_context_object(&config.context);
    if !ctx_obj.is_empty() {
        prep.payload
            .insert("context".to_owned(), Value::Object(ctx_obj));
    }

    Ok(prep)
}

async fn run_prepared_command(
    mut prep: PreparedCommand,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let op = prep.operation;

    let exec_result: Result<(Value, bool), CliError> = async {
        let mut input_data: Option<Vec<u8>> = None;
        if prep.read_stdin_upload {
            let bytes = read_bounded_stdin(stdin, UPLOAD_LIMIT + 1)
                .map_err(|_| CliError::protocol(ErrorCode::TooLarge, None))?;
            if bytes.is_empty() || bytes.len() > UPLOAD_LIMIT {
                return Err(CliError::protocol(ErrorCode::TooLarge, None));
            }
            let digest = hex::encode(Sha256::digest(&bytes));
            prep.payload.insert(
                "upload".to_owned(),
                json!({"size": bytes.len(), "sha256": digest}),
            );
            input_data = Some(bytes);
        }

        if prep.read_stdin_usage {
            let descriptor_res = (|| -> Result<Value, String> {
                let raw = read_bounded_stdin(stdin, REQUEST_LIMIT)
                    .map_err(|_| "Descriptor exceeds the request size limit.".to_owned())?;
                if raw.len() >= REQUEST_LIMIT {
                    return Err("Descriptor exceeds the request size limit.".to_owned());
                }
                let mut desc = parse_strict_json_bytes(&raw, REQUEST_MAX_DEPTH)
                    .map_err(|e| e.to_string())?;
                if let Some(account_id) = &prep.provision_account {
                    let obj = desc.as_object().ok_or_else(|| {
                        "Provide a JSON object with workflow, body_type, and fields for account provisioning."
                            .to_owned()
                    })?;
                    let missing = find_missing_keys(obj, &["workflow", "body_type", "fields"]);
                    if !missing.is_empty() {
                        return Err(format!(
                            "Missing required field(s) for account provisioning: {}.",
                            missing.join(", ")
                        ));
                    }
                    let extra = find_unexpected_keys(obj, &["workflow", "body_type", "fields"]);
                    if !extra.is_empty() {
                        return Err(format!(
                            "Unexpected field(s) for account provisioning: {}.",
                            extra.join(", ")
                        ));
                    }
                    let vault_str = prep
                        .payload
                        .get("vault")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "Account provisioning requires --vault.".to_owned())?;
                    let entry_str = prep
                        .payload
                        .get("entry")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "Account provisioning requires --entry.".to_owned())?;
                    let receipt_str = prep
                        .payload
                        .get("receipt")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "Account provisioning requires --receipt.".to_owned())?;
                    if account_id == entry_str {
                        return Err("account and entry must refer to separate entries.".to_owned());
                    }
                    let validated_wf =
                        validate_usage_request(&obj["workflow"]).map_err(|e| e.to_string())?;
                    let contract_input = json!({
                        "vault": vault_str,
                        "entry": entry_str,
                        "account": account_id,
                        "receipt": receipt_str,
                        "workflow": validated_wf,
                        "body_type": obj["body_type"],
                        "fields": obj["fields"],
                    });
                    let contract: ProvisionAccountPayload =
                        serde_json::from_value(contract_input).map_err(|e| {
                            format!("Invalid account provisioning payload: {e}")
                        })?;
                    contract
                        .validate()
                        .map_err(|e| format!("Invalid account provisioning payload: {e}"))?;
                    prep.payload.insert(
                        "provision".to_owned(),
                        json!({
                            "entry": contract.account.hyphenated().to_string(),
                            "body_type": contract.body_type,
                            "fields": contract.fields,
                        }),
                    );
                    desc = serde_json::to_value(&contract.workflow)
                        .map_err(|e| format!("Failed to encode provisioning workflow: {e}"))?;
                }
                if let Some(pin) = &prep.certificate_sha256 {
                    let obj = desc.as_object_mut().ok_or_else(|| {
                        "--certificate-sha256 applies only to https or https_results usage."
                            .to_owned()
                    })?;
                    let kind = obj.get("type").and_then(Value::as_str);
                    if !matches!(kind, Some("https" | "https_results")) {
                        return Err(
                            "--certificate-sha256 applies only to https or https_results usage."
                                .to_owned(),
                        );
                    }
                    if let Some(existing) = obj.get("certificate_sha256") {
                        if existing.as_str() != Some(pin.as_str()) {
                            return Err("Conflicting certificate_sha256 values.".to_owned());
                        }
                    }
                    obj.insert("certificate_sha256".to_owned(), Value::String(pin.clone()));
                }
                validate_usage_request(&desc).map_err(|e| e.to_string())
            })();

            match descriptor_res {
                Ok(validated) => {
                    prep.payload.insert("usage".to_owned(), validated);
                }
                Err(msg) => {
                    let detail = sanitize_error_detail(&msg)
                        .unwrap_or_else(|| "Supply a valid JSON credential-use descriptor on stdin.".to_owned());
                    return Err(CliError::protocol(ErrorCode::InvalidRequest, Some(&detail)));
                }
            }
        }

        match prep.stdin_json_kind {
            Some("console_open") => {
                let fallback = "Supply a valid JSON console descriptor on stdin.";
                let val = read_strict_stdin_json(stdin, fallback)?;
                let desc: ConsoleOpenDescriptor = serde_json::from_value(val)
                    .map_err(|e| cli_invalid_detail(&format!("Invalid console descriptor: {e}"), fallback))?;
                let normalized = desc
                    .validate()
                    .map_err(|e| cli_invalid_detail(&format!("Invalid console descriptor: {e}"), fallback))?;
                let encoded = serde_json::to_value(&normalized)
                    .map_err(|e| cli_invalid_detail(&format!("Invalid console descriptor: {e}"), fallback))?;
                prep.payload.insert("request".to_owned(), encoded);
            }
            Some("console_input") => {
                let fallback = "Supply a valid JSON list of console input events on stdin.";
                let val = read_strict_stdin_json(stdin, fallback)?;
                let arr = val
                    .as_array()
                    .ok_or_else(|| CliError::protocol(ErrorCode::InvalidRequest, Some(fallback)))?;
                let mut events = Vec::with_capacity(arr.len());
                for (idx, item) in arr.iter().enumerate() {
                    let ev: ConsoleInputEvent = serde_json::from_value(item.clone()).map_err(|_| {
                        cli_invalid_detail(
                            &format!(
                                "Invalid console input event at index {idx}: use {{\"key\":\"...\"}}, {{\"text\":\"...\"}}, or {{\"x\":0..2047,\"y\":0..2047}}."
                            ),
                            fallback,
                        )
                    })?;
                    events.push(ev);
                }
                validate_console_inputs(&events)
                    .map_err(|e| cli_invalid_detail(&format!("Invalid console input events: {e}"), fallback))?;
                let encoded = serde_json::to_value(&events)
                    .map_err(|e| cli_invalid_detail(&format!("Invalid console input events: {e}"), fallback))?;
                prep.payload.insert("events".to_owned(), encoded);
            }
            Some("guest_run") => {
                let fallback = "Supply a JSON object with workflow and command on stdin.";
                let val = read_strict_stdin_json(stdin, fallback)?;
                let obj = val
                    .as_object()
                    .ok_or_else(|| CliError::protocol(ErrorCode::InvalidRequest, Some(fallback)))?;
                let missing = find_missing_keys(obj, &["workflow", "command"]);
                if !missing.is_empty() {
                    return Err(cli_invalid_detail(
                        &format!("Missing required field(s) in guest_run stdin JSON: {}.", missing.join(", ")),
                        fallback,
                    ));
                }
                let extra = find_unexpected_keys(obj, &["workflow", "command"]);
                if !extra.is_empty() {
                    return Err(cli_invalid_detail(
                        &format!("Unexpected field(s) in guest_run stdin JSON: {}.", extra.join(", ")),
                        fallback,
                    ));
                }
                let wf_desc: GuestWorkflowDescriptor = serde_json::from_value(obj["workflow"].clone())
                    .map_err(|e| cli_invalid_detail(&format!("Invalid guest workflow: {e}"), fallback))?;
                let normalized_wf = wf_desc
                    .validate()
                    .map_err(|e| cli_invalid_detail(&format!("Invalid guest workflow: {e}"), fallback))?;
                let cmd = obj["command"]
                    .as_str()
                    .ok_or_else(|| cli_invalid_detail("guest_run command must be a string.", fallback))?;
                validate_cli_guest_command(cmd, normalized_wf.body_type)
                    .map_err(|e| cli_invalid_detail(&e, fallback))?;
                let wf_val = serde_json::to_value(&normalized_wf)
                    .map_err(|e| cli_invalid_detail(&format!("Invalid guest workflow: {e}"), fallback))?;
                prep.payload.insert("workflow".to_owned(), wf_val);
                prep.payload.insert("command".to_owned(), Value::String(cmd.to_owned()));
            }
            Some("request_access") => {
                let detail = "Supply a valid access request JSON object matching the registered identity and project.";
                let mut val = read_strict_stdin_json(stdin, detail)?;
                {
                    let obj = val.as_object_mut().ok_or_else(|| {
                        CliError::protocol(ErrorCode::InvalidRequest, Some(detail))
                    })?;
                    if let Some(mode_val) = obj.get("mode") {
                        let mode = mode_val.as_str().ok_or_else(|| {
                            CliError::protocol(ErrorCode::InvalidRequest, Some("mode must be 'replace' or 'add'."))
                        })?;
                        if !matches!(mode, "replace" | "add") {
                            return Err(CliError::protocol(
                                ErrorCode::InvalidRequest,
                                Some("mode must be 'replace' or 'add'."),
                            ));
                        }
                        if mode == "add" && !obj.contains_key("change_id") {
                            return Err(CliError::protocol(
                                ErrorCode::InvalidRequest,
                                Some("mode 'add' requires change_id."),
                            ));
                        }
                    }
                    if let Some(items) = obj.get("items").and_then(Value::as_array) {
                        for (idx, item) in items.iter().enumerate() {
                            if let Some(item_obj) = item.as_object() {
                                let selectors: Vec<&str> = ["entry", "label", "group"]
                                    .into_iter()
                                    .filter(|k| item_obj.contains_key(*k))
                                    .collect();
                                if selectors.len() > 1 {
                                    return Err(cli_invalid_detail(
                                        &format!(
                                            "items[{idx}] must specify at most one of entry, label, or group (mutually exclusive; found: {}).",
                                            selectors.join(", ")
                                        ),
                                        detail,
                                    ));
                                }
                            }
                        }
                    }
                    if config.context.identity.is_some() || config.context.project.is_some() {
                        let id = config
                            .context
                            .identity
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                CliError::protocol(ErrorCode::InvalidRequest, Some(detail))
                            })?;
                        let proj = config
                            .context
                            .project
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                CliError::protocol(ErrorCode::InvalidRequest, Some(detail))
                            })?;
                        if let Some(sub_id) = obj.get("identity") {
                            if sub_id.as_str() != Some(id) {
                                return Err(CliError::protocol(
                                    ErrorCode::InvalidRequest,
                                    Some(detail),
                                ));
                            }
                        }
                        if let Some(sub_proj) = obj.get("project") {
                            if sub_proj.as_str() != Some(proj) {
                                return Err(CliError::protocol(
                                    ErrorCode::InvalidRequest,
                                    Some(detail),
                                ));
                            }
                        }
                        obj.insert("identity".to_owned(), Value::String(id.to_owned()));
                        obj.insert("project".to_owned(), Value::String(proj.to_owned()));
                    }
                }
                prep.payload.insert("request".to_owned(), val);
            }
            Some("request_edit") => {
                let detail = "Supply a valid vault edit request JSON object on stdin.";
                let val = read_strict_stdin_json(stdin, detail)?;
                let validated = validate_edit_request(&val)
                    .map_err(|msg| cli_invalid_detail(&msg, detail))?;
                prep.payload.insert("request".to_owned(), validated);
            }
            Some("workflow_request") => {
                let detail = "Supply a valid workflow manifest JSON object on stdin.";
                let mut val = read_strict_stdin_json(stdin, detail)?;
                {
                    let obj = val.as_object_mut().ok_or_else(|| {
                        CliError::protocol(ErrorCode::InvalidRequest, Some(detail))
                    })?;
                    let raw_id = obj.get("id").and_then(Value::as_str).ok_or_else(|| {
                        CliError::protocol(ErrorCode::InvalidRequest, Some(detail))
                    })?;
                    let norm_id = normalize_uuid(raw_id).map_err(|_| {
                        CliError::protocol(ErrorCode::InvalidRequest, Some(detail))
                    })?;
                    obj.insert("id".to_owned(), Value::String(norm_id));
                    let mut requested = obj.remove("registration");
                    if prep.register_workflow {
                        if config.context.identity.is_some() || config.context.project.is_some() {
                            let id = config
                                .context
                                .identity
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    CliError::protocol(ErrorCode::InvalidRequest, Some(detail))
                                })?;
                            let proj = config
                                .context
                                .project
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    CliError::protocol(ErrorCode::InvalidRequest, Some(detail))
                                })?;
                            let verified = json!({"identity": id, "project": proj});
                            if let Some(req_val) = &requested {
                                if req_val != &verified {
                                    return Err(CliError::protocol(
                                        ErrorCode::InvalidRequest,
                                        Some(detail),
                                    ));
                                }
                            }
                            requested = Some(verified);
                        }
                        let reg = requested.ok_or_else(|| {
                            CliError::protocol(ErrorCode::InvalidRequest, Some(detail))
                        })?;
                        let reg_obj = reg.as_object().ok_or_else(|| {
                            CliError::protocol(ErrorCode::InvalidRequest, Some(detail))
                        })?;
                        if reg_obj.len() != 2
                            || !reg_obj.contains_key("identity")
                            || !reg_obj.contains_key("project")
                        {
                            return Err(CliError::protocol(
                                ErrorCode::InvalidRequest,
                                Some(detail),
                            ));
                        }
                        prep.payload.insert("enrollment".to_owned(), reg);
                    } else if requested.is_some() {
                        return Err(CliError::protocol(
                            ErrorCode::InvalidRequest,
                            Some(detail),
                        ));
                    }
                }
                prep.payload.insert("request".to_owned(), val);
            }
            Some("ssh_exec") => {
                let detail = "Supply a JSON object with command on stdin.";
                let val = read_strict_stdin_json(stdin, detail)?;
                let obj = val
                    .as_object()
                    .ok_or_else(|| CliError::protocol(ErrorCode::InvalidRequest, Some(detail)))?;
                let cmd_str = obj
                    .get("command")
                    .and_then(Value::as_str)
                    .filter(|_| obj.len() == 1)
                    .ok_or_else(|| CliError::protocol(ErrorCode::InvalidRequest, Some(detail)))?;
                prep.payload
                    .insert("command".to_owned(), Value::String(cmd_str.to_owned()));
            }
            _ => {}
        }

        let requires_token = config.token_file.is_some()
            || GUEST_OPERATIONS.contains(&op)
            || WORKFLOW_OPERATIONS.contains(&op)
            || SSH_OPERATIONS.contains(&op)
            || matches!(
                op,
                "request_access"
                    | "access_status"
                    | "extend_access"
                    | "release_entry"
                    | "list_vaults"
                    | "request_edit"
                    | "edit_status"
                    | "write_status"
            );

        if op != "discover" && requires_token {
            let token_path = config
                .token_file
                .as_deref()
                .ok_or_else(|| CliError::protocol(ErrorCode::TokenStorage, None))?;
            let create = (op == "request_access"
                && prep
                    .payload
                    .get("request")
                    .and_then(Value::as_object)
                    .is_some_and(|r| !r.contains_key("change_id")))
                || (op == "workflow_request" && prep.payload.contains_key("enrollment"));
            let cred = credential_from_token_file(token_path, create)?;
            prep.payload
                .insert("token".to_owned(), Value::String(cred));
        }

        let payload_val = Value::Object(prep.payload);
        let encoded_check = encode_ndjson_frame(&payload_val, REQUEST_LIMIT)
            .map_err(|_| CliError::protocol(ErrorCode::TooLarge, None))?;
        drop(encoded_check);

        let endpoint = config
            .endpoint
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CliError::protocol(ErrorCode::Unavailable, None))?;

        let result = if let Some(timeout) = prep.timeout_seconds {
            if !SSH_OPERATIONS.contains(&op) {
                wait_status(
                    transport,
                    endpoint,
                    &payload_val,
                    timeout,
                    prep.until_field.as_deref(),
                    prep.expected_scalar.as_ref(),
                )
                .await?
            } else {
                let deadline = Instant::now() + Duration::from_secs(CLIENT_TIMEOUT + timeout);
                let raw = send_broker_request(
                    transport,
                    endpoint,
                    &payload_val,
                    input_data.as_deref(),
                    Some(deadline),
                )
                .await?;
                validate_response(&raw, &payload_val)?
            }
        } else if SSH_OPERATIONS.contains(&op) {
            let deadline = Instant::now() + Duration::from_secs(CLIENT_TIMEOUT + 30);
            let raw = send_broker_request(
                transport,
                endpoint,
                &payload_val,
                input_data.as_deref(),
                Some(deadline),
            )
            .await?;
            validate_response(&raw, &payload_val)?
        } else {
            let raw = send_broker_request(
                transport,
                endpoint,
                &payload_val,
                input_data.as_deref(),
                None,
            )
            .await?;
            validate_response(&raw, &payload_val)?
        };

        Ok((result, prep.emit_png))
    }
    .await;

    match exec_result {
        Ok((result, emit_png)) => {
            if emit_png {
                let Some(b64) = result.get("png_base64").and_then(Value::as_str) else {
                    let _ = writeln!(
                        stderr,
                        "{}",
                        ProtocolError::new(ErrorCode::InvalidResponse, None)
                    );
                    return 1;
                };
                match B64_STANDARD.decode(b64.as_bytes()) {
                    Ok(png_bytes) => {
                        if stdout.write_all(&png_bytes).is_err() || stdout.flush().is_err() {
                            return 1;
                        }
                    }
                    Err(_) => {
                        let _ = writeln!(
                            stderr,
                            "{}",
                            ProtocolError::new(ErrorCode::InvalidResponse, None)
                        );
                        return 1;
                    }
                }
            } else {
                match encode_ndjson_frame(&result, usize::MAX) {
                    Ok(frame) => {
                        if stdout.write_all(&frame).is_err() || stdout.flush().is_err() {
                            return 1;
                        }
                    }
                    Err(_) => {
                        let _ = writeln!(
                            stderr,
                            "{}",
                            ProtocolError::new(ErrorCode::InvalidResponse, None)
                        );
                        return 1;
                    }
                }
            }
            let failed_or_uncertain = matches!(
                result.get("outcome").and_then(Value::as_str),
                Some("failed" | "uncertain")
            );
            u8::from(failed_or_uncertain)
        }
        Err(CliError::UninitializedProfile) => {
            if op == "access_status" {
                let mut map = Map::new();
                map.insert(
                    "status".to_owned(),
                    Value::String("uninitialized".to_owned()),
                );
                if prep.details_flag {
                    let opt_str = |s: &Option<String>| match s {
                        Some(v) => Value::String(v.clone()),
                        None => Value::Null,
                    };
                    map.insert("identity".to_owned(), opt_str(&config.context.identity));
                    map.insert("project".to_owned(), opt_str(&config.context.project));
                    map.insert("model".to_owned(), opt_str(&config.context.model));
                    map.insert("chat".to_owned(), opt_str(&config.context.chat));
                    map.insert("chat_id".to_owned(), opt_str(&config.context.chat_id));
                    map.insert("scope".to_owned(), Value::Array(Vec::new()));
                    map.insert("requested_items".to_owned(), Value::Array(Vec::new()));
                    map.insert("pending_change".to_owned(), Value::Null);
                }
                if let Ok(frame) = encode_ndjson_frame(&Value::Object(map), usize::MAX) {
                    if stdout.write_all(&frame).is_ok() && stdout.flush().is_ok() {
                        return 0;
                    }
                }
                return 1;
            }
            let _ = writeln!(stderr, "{}", CliError::UninitializedProfile);
            1
        }
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            1
        }
    }
}

/// Executes a pre-parsed [`AgentCommand`] against `config`, `transport`, and explicit stdio streams.
///
/// Returns `0` on success / `dispatched` / uninitialized `access status`, `1` on `failed` /
/// `uncertain` / runtime or protocol errors, and `2` on CLI argument validation errors.
pub async fn execute_agent_command(
    command: AgentCommand,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    match prepare_command(command, config) {
        Ok(prep) => run_prepared_command(prep, config, transport, stdin, stdout, stderr).await,
        Err((code, msg)) => {
            let _ = stderr.write_all(msg.as_bytes());
            code
        }
    }
}

/// Parses `argv` (including `argv[0]` program name) and executes `keepassxc-agent`.
pub async fn run_keepassxc_agent_with<I, S>(
    argv: I,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
{
    match KeepassxcAgentArgs::try_parse_from(argv) {
        Ok(parsed) => {
            execute_agent_command(parsed.command, config, transport, stdin, stdout, stderr).await
        }
        Err(err) => {
            let exit = err.exit_code();
            if err.use_stderr() {
                let _ = write!(stderr, "{err}");
            } else {
                let _ = write!(stdout, "{err}");
            }
            exit.clamp(0, 255) as u8
        }
    }
}

/// Production entry point invoked by the `keepassxc-agent` binary.
pub async fn run_keepassxc_agent_binary() -> u8 {
    let config = CliRuntimeConfig::from_env();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let transport = match LocalPipeClient::platform_default_authenticated() {
        Ok(transport) => transport,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            return 1;
        }
    };
    run_keepassxc_agent_with(
        std::env::args_os(),
        &config,
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    #[cfg(unix)]
    use std::sync::Arc;

    use keeper_core::protocol::RESPONSE_LIMIT;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    use super::*;
    #[cfg(unix)]
    use crate::transport::EndpointKind;
    use crate::transport::MockCliTransport;

    fn sample_uuid(n: u8) -> String {
        format!("00000000-0000-4000-8000-{n:012}")
    }

    fn private_tempdir() -> tempfile::TempDir {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap()
        }
        #[cfg(not(unix))]
        {
            let dir = tempfile::tempdir().unwrap();
            #[cfg(windows)]
            keeper_win_sandbox::restrict_path_to_owner(dir.path()).unwrap();
            dir
        }
    }

    #[test]
    fn clap_parses_all_subcommands_and_rejects_missing_json_or_invalid_bounds() {
        let vault = sample_uuid(1);
        let entry = sample_uuid(2);
        let req_id = sample_uuid(3);
        let receipt = sample_uuid(4);
        let wf = sample_uuid(5);
        let con = sample_uuid(6);
        let acc = sample_uuid(7);

        let valid_cases: Vec<Vec<String>> = vec![
            vec!["keepassxc-agent".into(), "discover".into(), "--json".into()],
            vec![
                "keepassxc-agent".into(),
                "discover".into(),
                "--vault".into(),
                vault.clone(),
                "--summary".into(),
                "--query".into(),
                "forgejo".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "access".into(),
                "request".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "access".into(),
                "status".into(),
                "--details".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "access".into(),
                "extend".into(),
                "--days".into(),
                "7".into(),
                "--id".into(),
                req_id.clone(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "access".into(),
                "release".into(),
                "--vault".into(),
                vault.clone(),
                "--entry".into(),
                entry.clone(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "edits".into(),
                "request".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "edits".into(),
                "status".into(),
                "--request".into(),
                req_id.clone(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "results".into(),
                "status".into(),
                "--receipt".into(),
                receipt.clone(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "workflows".into(),
                "request".into(),
                "--register".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "workflows".into(),
                "status".into(),
                "--workflow".into(),
                wf.clone(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "workflows".into(),
                "run".into(),
                "--workflow".into(),
                wf.clone(),
                "--step".into(),
                "create".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "vaults".into(),
                "list".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "entries".into(),
                "list".into(),
                "--vault".into(),
                vault.clone(),
                "--field".into(),
                "username".into(),
                "--field".into(),
                "has_totp".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "use".into(),
                "--vault".into(),
                vault.clone(),
                "--entry".into(),
                entry.clone(),
                "--receipt".into(),
                receipt.clone(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "run".into(),
                "--vault".into(),
                vault.clone(),
                "--entry".into(),
                entry.clone(),
                "--origin".into(),
                "https://git.example.test/".into(),
                "--prompt-variable".into(),
                "GIT_ASKPASS".into(),
                "--input".into(),
                "--json".into(),
                "--".into(),
                r"C:\Windows\System32\curl.exe".into(),
                "--version".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "accounts".into(),
                "provision".into(),
                "--vault".into(),
                vault.clone(),
                "--entry".into(),
                entry.clone(),
                "--account".into(),
                acc,
                "--receipt".into(),
                receipt.clone(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "console".into(),
                "open".into(),
                "--vault".into(),
                vault.clone(),
                "--entry".into(),
                entry.clone(),
                "--reuse-for".into(),
                "15".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "console".into(),
                "view".into(),
                "--console".into(),
                con.clone(),
                "--png".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "console".into(),
                "view".into(),
                "--console".into(),
                con.clone(),
                "--status".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "console".into(),
                "wait".into(),
                "--console".into(),
                con.clone(),
                "--timeout".into(),
                "10".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "console".into(),
                "input".into(),
                "--console".into(),
                con.clone(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "console".into(),
                "close".into(),
                "--console".into(),
                con,
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "guest".into(),
                "run".into(),
                "--vault".into(),
                vault.clone(),
                "--entry".into(),
                entry.clone(),
                "--receipt".into(),
                receipt.clone(),
                "--reuse-for".into(),
                "30".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "guest".into(),
                "status".into(),
                "--receipt".into(),
                receipt.clone(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "guest".into(),
                "wait".into(),
                "--receipt".into(),
                receipt.clone(),
                "--until".into(),
                "exited".into(),
                "--equals-json".into(),
                "true".into(),
                "--timeout".into(),
                "20".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "guest".into(),
                "release".into(),
                "--receipt".into(),
                receipt,
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "ssh".into(),
                "exec".into(),
                "--vault".into(),
                vault.clone(),
                "--entry".into(),
                entry.clone(),
                "--origin".into(),
                "ssh://bastion.example.test:22".into(),
                "--command".into(),
                "uname -a".into(),
                "--sudo".into(),
                "--sudo-entry".into(),
                req_id,
                "--timeout".into(),
                "45".into(),
                "--reuse-for".into(),
                "10".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "ssh".into(),
                "upload".into(),
                "--vault".into(),
                vault.clone(),
                "--entry".into(),
                entry.clone(),
                "--origin".into(),
                "ssh://bastion.example.test".into(),
                "--remote-path".into(),
                "/tmp/a.txt".into(),
                "--content-base64=".into(),
                "--json".into(),
            ],
            vec![
                "keepassxc-agent".into(),
                "ssh".into(),
                "download".into(),
                "--vault".into(),
                vault,
                "--entry".into(),
                entry,
                "--origin".into(),
                "ssh://bastion.example.test".into(),
                "--remote-path".into(),
                "/tmp/a.txt".into(),
                "--encoding".into(),
                "base64".into(),
                "--max-bytes".into(),
                "1024".into(),
                "--json".into(),
            ],
        ];

        for argv in valid_cases {
            assert!(
                KeepassxcAgentArgs::try_parse_from(&argv).is_ok(),
                "expected clap parse success for {argv:?}"
            );
        }

        // Omitting --json must fail.
        assert!(KeepassxcAgentArgs::try_parse_from(["keepassxc-agent", "discover"]).is_err());
        assert!(KeepassxcAgentArgs::try_parse_from(["keepassxc-agent", "vaults", "list"]).is_err());
        // Mutually exclusive console view modes.
        assert!(KeepassxcAgentArgs::try_parse_from([
            "keepassxc-agent",
            "console",
            "view",
            "--console",
            &sample_uuid(1),
            "--png",
            "--json"
        ])
        .is_err());
        assert!(KeepassxcAgentArgs::try_parse_from([
            "keepassxc-agent",
            "console",
            "view",
            "--console",
            &sample_uuid(1)
        ])
        .is_err());
    }

    #[tokio::test]
    async fn uninitialized_access_status_returns_exit_0_with_details() {
        let dir = private_tempdir();
        let token_path = dir.path().join("token");
        let (transport, _acceptor) = MockCliTransport::channel();
        let cfg = CliRuntimeConfig {
            endpoint: Some(r"\\.\pipe\keeper-broker-test".to_owned()),
            token_file: Some(token_path),
            context: CliContextConfig {
                identity: Some("Deploy Bot".to_owned()),
                project: Some("Prod".to_owned()),
                model: Some("Claude".to_owned()),
                chat: Some("Task 1".to_owned()),
                chat_id: None,
                note: None,
            },
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_keepassxc_agent_with(
            ["keepassxc-agent", "access", "status", "--details", "--json"],
            &cfg,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        let parsed: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(parsed["status"], "uninitialized");
        assert_eq!(parsed["identity"], "Deploy Bot");
        assert_eq!(parsed["project"], "Prod");
        assert_eq!(parsed["model"], "Claude");
        assert_eq!(parsed["chat"], "Task 1");
        assert!(parsed["chat_id"].is_null());
        assert_eq!(parsed["scope"], json!([]));
        assert_eq!(parsed["requested_items"], json!([]));
        assert!(parsed["pending_change"].is_null());

        // Non-access_status on uninitialized profile exits 1.
        let mut stdout2 = Vec::new();
        let mut stderr2 = Vec::new();
        let code2 = run_keepassxc_agent_with(
            ["keepassxc-agent", "vaults", "list", "--json"],
            &cfg,
            &transport,
            &mut stdin,
            &mut stdout2,
            &mut stderr2,
        )
        .await;
        assert_eq!(code2, 1);
        assert!(stdout2.is_empty());
        assert!(String::from_utf8_lossy(&stderr2).contains("has no token"));
    }

    #[tokio::test]
    async fn console_view_png_writes_raw_binary_bytes_and_exit_0() {
        let dir = private_tempdir();
        let token_path = dir.path().join("token");
        let _token = credential_from_token_file(&token_path, true).unwrap();
        let (transport, acceptor) = MockCliTransport::channel();
        let cfg = CliRuntimeConfig {
            endpoint: Some(r"\\.\pipe\keeper-broker-test".to_owned()),
            token_file: Some(token_path),
            context: CliContextConfig::default(),
        };

        let mut png_bytes = PNG_MAGIC.to_vec();
        png_bytes.extend_from_slice(b"synthetic-ihdr-iend");
        let png_b64 = B64_STANDARD.encode(&png_bytes);

        let server = tokio::spawn(async move {
            let (_ep, stream) = acceptor.accept().await.unwrap();
            let (reader, mut writer) = tokio::io::split(stream);
            let mut br = BufReader::new(reader);
            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["operation"], "console_view");
            assert!(req.get("status_only").is_none());
            let resp = json!({
                "width": 800,
                "height": 600,
                "scale": 1,
                "png_base64": png_b64,
            });
            writer
                .write_all(&encode_ndjson_frame(&resp, RESPONSE_LIMIT).unwrap())
                .await
                .unwrap();
            writer.flush().await.unwrap();
        });

        let con = sample_uuid(9);
        let mut stdin = Cursor::new(Vec::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "console",
                "view",
                "--console",
                &con,
                "--png",
            ],
            &cfg,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
        assert_eq!(stdout, png_bytes);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn run_and_ssh_roundtrips_and_exit_codes_0_vs_1() {
        let dir = private_tempdir();
        let token_path = dir.path().join("token");
        let token = credential_from_token_file(&token_path, true).unwrap();
        let (transport, acceptor) = MockCliTransport::channel();
        let cfg = CliRuntimeConfig {
            endpoint: Some(r"\\.\pipe\keeper-broker-test".to_owned()),
            token_file: Some(token_path),
            context: CliContextConfig {
                note: Some("Test run".to_owned()),
                ..CliContextConfig::default()
            },
        };

        let server = tokio::spawn(async move {
            // 1. Dynamic local run -> dispatched (exit 0)
            let (_ep, stream) = acceptor.accept().await.unwrap();
            let (reader, mut writer) = tokio::io::split(stream);
            let mut br = BufReader::new(reader);
            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            let req1: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req1["operation"], "use_password");
            assert_eq!(req1["usage"]["type"], "local_command");
            assert_eq!(req1["token"], token);
            writer
                .write_all(b"{\"outcome\":\"dispatched\"}\n")
                .await
                .unwrap();
            writer.flush().await.unwrap();

            // 2. Networked run with --input upload -> dispatched (exit 0)
            let (_ep, stream2) = acceptor.accept().await.unwrap();
            let (reader2, mut writer2) = tokio::io::split(stream2);
            let mut br2 = BufReader::new(reader2);
            let mut line2 = String::new();
            br2.read_line(&mut line2).await.unwrap();
            let req2: Value = serde_json::from_str(&line2).unwrap();
            assert_eq!(req2["usage"]["type"], "networked_command");
            assert_eq!(req2["upload"]["size"], 7);
            writer2.write_all(b"{\"upload\":true}\n").await.unwrap();
            writer2.flush().await.unwrap();
            let mut uploaded = vec![0u8; 7];
            br2.read_exact(&mut uploaded).await.unwrap();
            assert_eq!(&uploaded, b"payload");
            writer2
                .write_all(b"{\"outcome\":\"dispatched\"}\n")
                .await
                .unwrap();
            writer2.flush().await.unwrap();

            // 3. ssh exec failed -> exit 1
            let (_ep, stream3) = acceptor.accept().await.unwrap();
            let (reader3, mut writer3) = tokio::io::split(stream3);
            let mut br3 = BufReader::new(reader3);
            let mut line3 = String::new();
            br3.read_line(&mut line3).await.unwrap();
            let req3: Value = serde_json::from_str(&line3).unwrap();
            assert_eq!(req3["operation"], "ssh_exec");
            assert_eq!(req3["command"], "false");
            writer3
                .write_all(
                    b"{\"outcome\":\"failed\",\"exit_code\":1,\"stdout\":\"\",\"stderr\":\"err\"}\n",
                )
                .await
                .unwrap();
            writer3.flush().await.unwrap();

            // 4. https uncertain -> exit 1
            let (_ep, stream4) = acceptor.accept().await.unwrap();
            let (reader4, mut writer4) = tokio::io::split(stream4);
            let mut br4 = BufReader::new(reader4);
            let mut line4 = String::new();
            br4.read_line(&mut line4).await.unwrap();
            writer4
                .write_all(b"{\"outcome\":\"uncertain\",\"error_detail\":\"reset\"}\n")
                .await
                .unwrap();
            writer4.flush().await.unwrap();
        });

        let vault = sample_uuid(1);
        let entry = sample_uuid(2);

        // 1. local run
        let mut stdin = Cursor::new(Vec::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let c1 = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "run",
                "--vault",
                &vault,
                "--entry",
                &entry,
                "--json",
                "--",
                r"C:\Windows\System32\curl.exe",
                "--version",
            ],
            &cfg,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(c1, 0);
        assert_eq!(
            serde_json::from_slice::<Value>(&stdout).unwrap(),
            json!({"outcome": "dispatched"})
        );

        // 2. networked run with --input
        let mut stdin2 = Cursor::new(b"payload".to_vec());
        let mut stdout2 = Vec::new();
        let mut stderr2 = Vec::new();
        let c2 = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "run",
                "--entry",
                &entry,
                "--origin",
                "https://git.example.test/",
                "--prompt-variable",
                "GIT_ASKPASS",
                "--input",
                "--json",
                "--",
                r"C:\Program Files\Git\cmd\git.exe",
                "ls-remote",
            ],
            &cfg,
            &transport,
            &mut stdin2,
            &mut stdout2,
            &mut stderr2,
        )
        .await;
        assert_eq!(c2, 0);

        // 3. ssh exec failed -> exit 1
        let mut stdin3 = Cursor::new(b"{\"command\":\"false\"}\n".to_vec());
        let mut stdout3 = Vec::new();
        let mut stderr3 = Vec::new();
        let c3 = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "ssh",
                "exec",
                "--vault",
                &vault,
                "--entry",
                &entry,
                "--origin",
                "ssh://host.example.test:22",
                "--json",
            ],
            &cfg,
            &transport,
            &mut stdin3,
            &mut stdout3,
            &mut stderr3,
        )
        .await;
        assert_eq!(c3, 1);
        assert_eq!(
            serde_json::from_slice::<Value>(&stdout3).unwrap()["outcome"],
            "failed"
        );

        // 4. https uncertain -> exit 1
        let mut stdin4 = Cursor::new(
            b"{\"type\":\"https\",\"url\":\"https://api.example.test/post\",\"auth\":\"bearer\",\"method\":\"POST\"}\n"
                .to_vec(),
        );
        let mut stdout4 = Vec::new();
        let mut stderr4 = Vec::new();
        let c4 = run_keepassxc_agent_with(
            ["keepassxc-agent", "use", "--entry", &entry, "--json"],
            &cfg,
            &transport,
            &mut stdin4,
            &mut stdout4,
            &mut stderr4,
        )
        .await;
        assert_eq!(c4, 1);
        assert_eq!(
            serde_json::from_slice::<Value>(&stdout4).unwrap()["outcome"],
            "uncertain"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn guest_wait_and_console_wait_poll_with_exponential_backoff() {
        let dir = private_tempdir();
        let token_path = dir.path().join("token");
        let _token = credential_from_token_file(&token_path, true).unwrap();
        let (transport, acceptor) = MockCliTransport::channel();
        let cfg = CliRuntimeConfig {
            endpoint: Some(r"\\.\pipe\keeper-broker-test".to_owned()),
            token_file: Some(token_path),
            context: CliContextConfig::default(),
        };
        let receipt = sample_uuid(10);
        let receipt_srv = receipt.clone();

        let server = tokio::spawn(async move {
            // 1. guest wait CLI roundtrip: immediate match after ready: true
            let (_ep, stream) = acceptor.accept().await.unwrap();
            let (reader, mut writer) = tokio::io::split(stream);
            let mut br = BufReader::new(reader);
            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            let reply1 = json!({"id": receipt_srv, "outcome": "succeeded", "http_status": 200, "data": [{"ready": true}]});
            writer
                .write_all(&encode_ndjson_frame(&reply1, RESPONSE_LIMIT).unwrap())
                .await
                .unwrap();
            writer.flush().await.unwrap();

            // 2. wait_status_with_backoff: 1) ready: 1 (int != bool), 2) {}, 3) busy, 4) ready: true
            for reply in [
                json!({"id": receipt_srv, "outcome": "succeeded", "http_status": 200, "data": [{"ready": 1}]}),
                json!({"id": receipt_srv, "outcome": "succeeded", "http_status": 200, "data": [{}]}),
                json!({"error": "busy"}),
                json!({"id": receipt_srv, "outcome": "succeeded", "http_status": 200, "data": [{"ready": true}]}),
            ] {
                let (_ep, stream) = acceptor.accept().await.unwrap();
                let (reader, mut writer) = tokio::io::split(stream);
                let mut br = BufReader::new(reader);
                let mut line = String::new();
                br.read_line(&mut line).await.unwrap();
                writer
                    .write_all(&encode_ndjson_frame(&reply, RESPONSE_LIMIT).unwrap())
                    .await
                    .unwrap();
                writer.flush().await.unwrap();
            }

            // 3. console wait CLI roundtrip: immediate changed: true
            let (_ep, stream) = acceptor.accept().await.unwrap();
            let (reader, mut writer) = tokio::io::split(stream);
            let mut br = BufReader::new(reader);
            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            writer
                .write_all(b"{\"width\":640,\"height\":480,\"changed\":true}\n")
                .await
                .unwrap();
            writer.flush().await.unwrap();

            // 4. console wait timeout without data
            for _ in 0..4 {
                if let Some((_ep, stream)) = acceptor.accept().await {
                    let (reader, mut writer) = tokio::io::split(stream);
                    let mut br = BufReader::new(reader);
                    let mut line = String::new();
                    if br.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let _ = writer
                            .write_all(b"{\"width\":640,\"height\":480,\"changed\":false}\n")
                            .await;
                        let _ = writer.flush().await;
                    }
                }
            }
        });

        let mut stdin = Cursor::new(Vec::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let c1 = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "guest",
                "wait",
                "--receipt",
                &receipt,
                "--until",
                "ready",
                "--equals-json",
                "true",
                "--timeout",
                "5",
                "--json",
            ],
            &cfg,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(c1, 0);
        assert_eq!(
            serde_json::from_slice::<Value>(&stdout).unwrap()["wait"],
            "matched"
        );

        let mut delays = Vec::new();
        let waited = wait_status_with_backoff(
            &transport,
            r"\\.\pipe\keeper-broker-test",
            &json!({"version": 1, "operation": "guest_status", "receipt": receipt}),
            Duration::from_secs(2),
            Duration::from_millis(5),
            Duration::from_millis(12),
            Some("ready"),
            Some(&Value::Bool(true)),
            Some(&mut delays),
        )
        .await
        .unwrap();
        assert_eq!(waited["wait"], "matched");
        assert_eq!(
            delays,
            vec![
                Duration::from_millis(5),
                Duration::from_millis(10),
                Duration::from_millis(12)
            ]
        );

        let con = sample_uuid(11);
        let mut stdout2 = Vec::new();
        let mut stderr2 = Vec::new();
        let c2 = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "console",
                "wait",
                "--console",
                &con,
                "--timeout",
                "5",
                "--json",
            ],
            &cfg,
            &transport,
            &mut stdin,
            &mut stdout2,
            &mut stderr2,
        )
        .await;
        assert_eq!(c2, 0);
        assert_eq!(
            serde_json::from_slice::<Value>(&stdout2).unwrap()["wait"],
            "changed"
        );

        let timed_out = wait_status_with_backoff(
            &transport,
            r"\\.\pipe\keeper-broker-test",
            &json!({"version": 1, "operation": "console_view", "console": con, "status_only": true}),
            Duration::from_millis(25),
            Duration::from_millis(10),
            Duration::from_millis(20),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(timed_out["wait"], "timed_out");
        assert!(timed_out.get("data").is_none());

        drop(transport);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn access_request_enforces_identity_and_project_and_rejects_mismatches() {
        let dir = private_tempdir();
        let token_path = dir.path().join("token");
        let (transport, _acceptor) = MockCliTransport::channel();
        let cfg = CliRuntimeConfig {
            endpoint: Some(r"\\.\pipe\keeper-broker-test".to_owned()),
            token_file: Some(token_path),
            context: CliContextConfig {
                identity: Some("Task Agent".to_owned()),
                project: Some("Task Project".to_owned()),
                ..CliContextConfig::default()
            },
        };
        let mut stdin = Cursor::new(
            b"{\"identity\":\"Other Agent\",\"items\":[{\"label\":\"Entry\",\"metadata\":true}]}\n"
                .to_vec(),
        );
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_keepassxc_agent_with(
            ["keepassxc-agent", "access", "request", "--json"],
            &cfg,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert!(String::from_utf8_lossy(&stderr).starts_with("The broker rejected the request."));
    }

    #[tokio::test]
    async fn edits_workflows_provision_and_extend_roundtrips_and_validation() {
        let dir = private_tempdir();
        let token_path = dir.path().join("token");
        let token = credential_from_token_file(&token_path, true).unwrap();
        let (transport, acceptor) = MockCliTransport::channel();
        let cfg = CliRuntimeConfig {
            endpoint: Some(r"\\.\pipe\keeper-broker-test".to_owned()),
            token_file: Some(token_path),
            context: CliContextConfig {
                identity: Some("Deployer".to_owned()),
                project: Some("Infra".to_owned()),
                ..CliContextConfig::default()
            },
        };

        let edit_id = sample_uuid(20);
        let vault_id = sample_uuid(21);
        let entry_id = sample_uuid(22);
        let account_id = sample_uuid(23);
        let receipt_id = sample_uuid(24);
        let wf_id = sample_uuid(25);
        let wf_uuid = Uuid::parse_str(&wf_id).unwrap();
        let step_receipt = Uuid::new_v5(&wf_uuid, b"create").hyphenated().to_string();

        let edit_id_srv = edit_id.clone();
        let entry_id_srv = entry_id.clone();
        let wf_id_srv = wf_id.clone();
        let step_receipt_srv = step_receipt.clone();
        let token_srv = token.clone();

        let server = tokio::spawn(async move {
            // 1. edits request -> applied with created result
            let (_ep, s1) = acceptor.accept().await.unwrap();
            let (r1, mut w1) = tokio::io::split(s1);
            let mut br1 = BufReader::new(r1);
            let mut l1 = String::new();
            br1.read_line(&mut l1).await.unwrap();
            let req1: Value = serde_json::from_str(&l1).unwrap();
            assert_eq!(req1["operation"], "request_edit");
            assert_eq!(req1["token"], token_srv);
            w1.write_all(
                &encode_ndjson_frame(
                    &json!({"id": edit_id_srv, "status": "applied", "result": entry_id_srv}),
                    RESPONSE_LIMIT,
                )
                .unwrap(),
            )
            .await
            .unwrap();
            w1.flush().await.unwrap();

            // 2. workflows request --register -> returns UUIDv5 receipt
            let (_ep, s2) = acceptor.accept().await.unwrap();
            let (r2, mut w2) = tokio::io::split(s2);
            let mut br2 = BufReader::new(r2);
            let mut l2 = String::new();
            br2.read_line(&mut l2).await.unwrap();
            let req2: Value = serde_json::from_str(&l2).unwrap();
            assert_eq!(req2["operation"], "workflow_request");
            assert_eq!(
                req2["enrollment"],
                json!({"identity": "Deployer", "project": "Infra"})
            );
            w2.write_all(
                &encode_ndjson_frame(
                    &json!({"id": wf_id_srv, "expires_in": 1800, "receipts": {"create": step_receipt_srv}}),
                    RESPONSE_LIMIT,
                )
                .unwrap(),
            )
            .await
            .unwrap();
            w2.flush().await.unwrap();

            // 3. accounts provision -> acknowledged 204 (exit 0)
            let (_ep, s3) = acceptor.accept().await.unwrap();
            let (r3, mut w3) = tokio::io::split(s3);
            let mut br3 = BufReader::new(r3);
            let mut l3 = String::new();
            br3.read_line(&mut l3).await.unwrap();
            let req3: Value = serde_json::from_str(&l3).unwrap();
            assert_eq!(req3["operation"], "use_password");
            assert_eq!(req3["provision"]["body_type"], "json");
            w3.write_all(b"{\"outcome\":\"acknowledged\",\"http_status\":204}\n")
                .await
                .unwrap();
            w3.flush().await.unwrap();

            // 4. access extend --days 7
            let (_ep, s4) = acceptor.accept().await.unwrap();
            let (r4, mut w4) = tokio::io::split(s4);
            let mut br4 = BufReader::new(r4);
            let mut l4 = String::new();
            br4.read_line(&mut l4).await.unwrap();
            let req4: Value = serde_json::from_str(&l4).unwrap();
            assert_eq!(req4["operation"], "extend_access");
            assert_eq!(req4["days"], 7);
            w4.write_all(
                &encode_ndjson_frame(
                    &json!({"status": "active", "expires_at": 1700604800, "expires_in": 604800}),
                    RESPONSE_LIMIT,
                )
                .unwrap(),
            )
            .await
            .unwrap();
            w4.flush().await.unwrap();
        });

        // 1. edits request
        let edit_payload = json!({
            "id": edit_id,
            "operation": "create_entry",
            "vault": vault_id,
            "parent": entry_id,
            "fields": {"title": "Service"}
        });
        let mut stdin1 = Cursor::new(encode_ndjson_frame(&edit_payload, REQUEST_LIMIT).unwrap());
        let mut out1 = Vec::new();
        let mut err1 = Vec::new();
        assert_eq!(
            run_keepassxc_agent_with(
                ["keepassxc-agent", "edits", "request", "--json"],
                &cfg,
                &transport,
                &mut stdin1,
                &mut out1,
                &mut err1,
            )
            .await,
            0
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&out1).unwrap()["result"],
            entry_id
        );

        // 2. workflows request --register
        let wf_payload = json!({
            "id": wf_id,
            "vault": vault_id,
            "entry": entry_id,
            "origin": "https://api.example.test/",
            "steps": [{"name": "create", "request": {"path": "/items", "auth": "bearer"}, "result": {"columns": ["id"]}}]
        });
        let mut stdin2 = Cursor::new(encode_ndjson_frame(&wf_payload, REQUEST_LIMIT).unwrap());
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        assert_eq!(
            run_keepassxc_agent_with(
                [
                    "keepassxc-agent",
                    "workflows",
                    "request",
                    "--register",
                    "--json"
                ],
                &cfg,
                &transport,
                &mut stdin2,
                &mut out2,
                &mut err2,
            )
            .await,
            0
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&out2).unwrap()["receipts"]["create"],
            step_receipt
        );

        // 3. accounts provision
        let prov_payload = json!({
            "workflow": {
                "type": "https_results",
                "origin": "https://api.example.test/",
                "approve_write_once": true,
                "request": {"path": "/accounts", "method": "POST", "auth": "bearer"},
                "result": {"path": "/data", "columns": ["id"]}
            },
            "body_type": "json",
            "fields": {"password": "initial_password"}
        });
        let mut stdin3 = Cursor::new(encode_ndjson_frame(&prov_payload, REQUEST_LIMIT).unwrap());
        let mut out3 = Vec::new();
        let mut err3 = Vec::new();
        assert_eq!(
            run_keepassxc_agent_with(
                [
                    "keepassxc-agent",
                    "accounts",
                    "provision",
                    "--vault",
                    &vault_id,
                    "--entry",
                    &entry_id,
                    "--account",
                    &account_id,
                    "--receipt",
                    &receipt_id,
                    "--json",
                ],
                &cfg,
                &transport,
                &mut stdin3,
                &mut out3,
                &mut err3,
            )
            .await,
            0
        );

        // 4. access extend --days 7
        let mut stdin4 = Cursor::new(Vec::new());
        let mut out4 = Vec::new();
        let mut err4 = Vec::new();
        assert_eq!(
            run_keepassxc_agent_with(
                [
                    "keepassxc-agent",
                    "access",
                    "extend",
                    "--days",
                    "7",
                    "--json"
                ],
                &cfg,
                &transport,
                &mut stdin4,
                &mut out4,
                &mut err4,
            )
            .await,
            0
        );

        // Invalid --days 0 and 366 exit 2
        for bad_days in ["0", "366"] {
            let mut out_bad = Vec::new();
            let mut err_bad = Vec::new();
            assert_eq!(
                run_keepassxc_agent_with(
                    [
                        "keepassxc-agent",
                        "access",
                        "extend",
                        "--days",
                        bad_days,
                        "--json"
                    ],
                    &cfg,
                    &transport,
                    &mut stdin4,
                    &mut out_bad,
                    &mut err_bad,
                )
                .await,
                2
            );
        }

        // Malformed edit request with extra password field fails before transport (exit 1).
        let mut bad_edit = Cursor::new(
            format!(
                "{{\"id\":\"{edit_id}\",\"operation\":\"replace_password\",\"vault\":\"{vault_id}\",\"entry\":\"{entry_id}\",\"password_source\":\"owner\",\"password\":\"sentinel-secret\"}}\n"
            )
            .into_bytes(),
        );
        let mut out_e = Vec::new();
        let mut err_e = Vec::new();
        assert_eq!(
            run_keepassxc_agent_with(
                ["keepassxc-agent", "edits", "request", "--json"],
                &cfg,
                &transport,
                &mut bad_edit,
                &mut out_e,
                &mut err_e,
            )
            .await,
            1
        );
        assert!(out_e.is_empty());
        let err_e_str = String::from_utf8_lossy(&err_e);
        assert!(!err_e_str.contains("sentinel-secret"));
        assert!(
            err_e_str.contains("password"),
            "expected unexpected field name 'password' in diagnostic, got: {err_e_str}"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn cli_validates_contracts_and_returns_specific_diagnostics() {
        let dir = private_tempdir();
        let token_path = dir.path().join("token");
        let _token = credential_from_token_file(&token_path, true).unwrap();
        let (transport, acceptor) = MockCliTransport::channel();
        let cfg = CliRuntimeConfig {
            endpoint: Some(r"\\.\pipe\keeper-broker-test".to_owned()),
            token_file: Some(token_path),
            context: CliContextConfig::default(),
        };
        let vault = sample_uuid(31);
        let entry = sample_uuid(32);
        let console_id = sample_uuid(33);
        let receipt_id = sample_uuid(34);
        let account_id = sample_uuid(35);

        // 1. request_access with both entry and label fails with clear mutual-exclusion error.
        let mut stdin_dup = Cursor::new(
            format!(
                "{{\"identity\":\"A\",\"project\":\"P\",\"items\":[{{\"vault\":\"{vault}\",\"entry\":\"{entry}\",\"label\":\"X\",\"metadata\":true}}]}}\n"
            )
            .into_bytes(),
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_keepassxc_agent_with(
            ["keepassxc-agent", "access", "request", "--json"],
            &cfg,
            &transport,
            &mut stdin_dup,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code, 1);
        let err_str = String::from_utf8_lossy(&err);
        assert!(
            err_str.contains("entry, label"),
            "unexpected err: {err_str}"
        );

        // 2. console open rejects invalid descriptor before hitting transport.
        let mut bad_console = Cursor::new(b"{\"origin\":\"https://pve.example.test/\"}\n".to_vec());
        out.clear();
        err.clear();
        let code_con = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "console",
                "open",
                "--vault",
                &vault,
                "--entry",
                &entry,
                "--json",
            ],
            &cfg,
            &transport,
            &mut bad_console,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code_con, 1);
        assert!(String::from_utf8_lossy(&err).contains("Invalid console descriptor"));

        // 3. console input rejects mixed event keys before hitting transport.
        let mut bad_input = Cursor::new(b"[{\"key\":\"Enter\",\"text\":\"oops\"}]\n".to_vec());
        out.clear();
        err.clear();
        let code_in = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "console",
                "input",
                "--console",
                &console_id,
                "--json",
            ],
            &cfg,
            &transport,
            &mut bad_input,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code_in, 1);
        assert!(String::from_utf8_lossy(&err).contains("Invalid console input event at index 0"));

        // 4. guest run rejects NUL/control characters in command and allows multiline/tab JSON command.
        let guest_wf = json!({
            "origin": "https://guest.example.test/",
            "body_type": "json",
            "command_field": "command",
            "job_query": "pid",
            "submit": {
                "request": {"method": "POST", "path": "/exec", "auth": "bearer"},
                "job_path": "/data/pid"
            },
            "poll": {
                "request": {"method": "GET", "path": "/status", "auth": "bearer"},
                "result": {"path": "/data", "columns": ["done"]}
            }
        });
        let mut bad_guest = Cursor::new(
            encode_ndjson_frame(
                &json!({"workflow": guest_wf, "command": "echo hi\u{0007}bad"}),
                REQUEST_LIMIT,
            )
            .unwrap(),
        );
        out.clear();
        err.clear();
        let code_g_bad = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "guest",
                "run",
                "--vault",
                &vault,
                "--entry",
                &entry,
                "--receipt",
                &receipt_id,
                "--json",
            ],
            &cfg,
            &transport,
            &mut bad_guest,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code_g_bad, 1);
        assert!(String::from_utf8_lossy(&err).contains("control characters"));

        // 5. accounts provision rejects colliding body field via ProvisionAccountPayload::validate().
        let mut bad_prov = Cursor::new(
            encode_ndjson_frame(
                &json!({
                    "workflow": {
                        "type": "https_results",
                        "origin": "https://api.example.test/",
                        "approve_write_once": true,
                        "request": {
                            "path": "/accounts",
                            "method": "POST",
                            "auth": "bearer",
                            "json": {"initial_password": "assigned"}
                        },
                        "result": {"path": "/data", "columns": ["id"]}
                    },
                    "body_type": "json",
                    "fields": {"password": "initial_password"}
                }),
                REQUEST_LIMIT,
            )
            .unwrap(),
        );
        out.clear();
        err.clear();
        let code_prov = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "accounts",
                "provision",
                "--vault",
                &vault,
                "--entry",
                &entry,
                "--account",
                &account_id,
                "--receipt",
                &receipt_id,
                "--json",
            ],
            &cfg,
            &transport,
            &mut bad_prov,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code_prov, 1);
        assert!(String::from_utf8_lossy(&err).contains("unassigned account body fields"));

        // 6. Valid multiline JSON guest_run succeeds against mock broker.
        let receipt_srv = receipt_id.clone();
        let server = tokio::spawn(async move {
            let (_ep, stream) = acceptor.accept().await.unwrap();
            let (reader, mut writer) = tokio::io::split(stream);
            let mut br = BufReader::new(reader);
            let mut line = String::new();
            br.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["operation"], "guest_run");
            assert_eq!(req["command"], "echo a\necho\tb");
            let reply = json!({"id": receipt_srv, "outcome": "succeeded", "http_status": 200});
            writer
                .write_all(&encode_ndjson_frame(&reply, RESPONSE_LIMIT).unwrap())
                .await
                .unwrap();
            writer.flush().await.unwrap();
        });
        let mut good_guest = Cursor::new(
            encode_ndjson_frame(
                &json!({"workflow": guest_wf, "command": "echo a\necho\tb"}),
                REQUEST_LIMIT,
            )
            .unwrap(),
        );
        out.clear();
        err.clear();
        let code_g_ok = run_keepassxc_agent_with(
            [
                "keepassxc-agent",
                "guest",
                "run",
                "--vault",
                &vault,
                "--entry",
                &entry,
                "--receipt",
                &receipt_id,
                "--json",
            ],
            &cfg,
            &transport,
            &mut good_guest,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code_g_ok, 0, "stderr: {}", String::from_utf8_lossy(&err));
        server.await.unwrap();
    }

    #[test]
    fn validate_response_enforces_schema_invariants() {
        let vault = sample_uuid(1);
        let entry = sample_uuid(2);
        let ok_details = json!({
            "status": "active",
            "identity": "Agent",
            "project": "Proj",
            "model": null,
            "chat": null,
            "chat_id": null,
            "scope": [{
                "vault": vault,
                "entry": entry,
                "group": null,
                "metadata": true,
                "username": false,
                "url": false,
                "action": null,
                "edits": [],
                "uses": ["ssh_exec", "ssh_sudo"],
                "origins": ["ssh://host.example.test:22"],
                "pinned_ssh_hosts": ["ssh://host.example.test:22"]
            }],
            "requested_items": [],
            "pending_change": null
        });
        assert!(validate_response(
            &ok_details,
            &json!({"operation": "access_status", "details": true})
        )
        .is_ok());

        // ssh_sudo without ssh_exec rejected
        let mut bad_ssh = ok_details.clone();
        bad_ssh["scope"][0]["uses"] = json!(["ssh_sudo"]);
        assert!(validate_response(
            &bad_ssh,
            &json!({"operation": "access_status", "details": true})
        )
        .is_err());

        // Non-create edit cannot return result UUID
        assert!(validate_response(
            &json!({"id": sample_uuid(3), "status": "applied", "result": entry}),
            &json!({"operation": "request_edit", "request": {"id": sample_uuid(3), "operation": "replace_password"}})
        )
        .is_err());

        // Error detail with newline rejected as invalid_response
        let err = validate_response(
            &json!({"error": "invalid_request", "detail": "line1\nline2"}),
            &json!({"operation": "list_vaults"}),
        )
        .unwrap_err();
        assert_eq!(err.error_code(), Some(ErrorCode::InvalidResponse));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_pipe_client_unix_socket_roundtrip() {
        use keeper_win_sandbox::ipc::mock_pipe::{
            UnixLocalTransportClient, UnixLocalTransportServer,
        };
        use keeper_win_sandbox::ipc::LocalTransportServer;

        let dir = private_tempdir();
        let sock = dir.path().join("broker.sock");
        let uid = current_unix_euid();
        let server = UnixLocalTransportServer::bind(&sock, uid, "S-1-5-21-1-2-3-1001").unwrap();
        let endpoint = server.endpoint().to_owned();

        let srv_task = tokio::spawn(async move {
            let mut conn = server.accept().await.unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            loop {
                conn.read_exact(&mut b).await.unwrap();
                line.push(b[0]);
                if b[0] == b'\n' {
                    break;
                }
            }
            let req: Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(req["operation"], "discover");
            conn.write_all(b"{\"vaults\":[]}\n").await.unwrap();
            conn.flush().await.unwrap();
        });

        let client =
            LocalPipeClient::new(Arc::new(UnixLocalTransportClient), EndpointKind::UnixSocket);
        let cfg = CliRuntimeConfig {
            endpoint: Some(endpoint),
            token_file: None,
            context: CliContextConfig::default(),
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_keepassxc_agent_with(
            ["keepassxc-agent", "discover", "--json"],
            &cfg,
            &client,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(
            serde_json::from_slice::<Value>(&stdout).unwrap(),
            json!({"vaults": []})
        );
        srv_task.await.unwrap();
    }
}
