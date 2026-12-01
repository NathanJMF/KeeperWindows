//! Windows client setup, truthful configuration detection, and one-click integration installer
//! for Keeper MCP and isolated CLI agents.
//!
//! Produces exact installation-anchored commands referencing `keeper-connect.exe` and
//! `keeper-agent.exe` without placeholder or unexpanded `%USERPROFILE%`/`%APPDATA%` paths for
//! Antigravity (including T3 Antigravity profiles), Claude Code, Codex, Cursor, VS Code, and
//! T3 Code.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use keeper_win_sandbox::paths::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::service::{AgentClientSnippetDto, ClientIntegrationInstallResult, ServiceError};

/// Default MSI/WiX installation directory on Windows (`[ProgramFiles64Folder]\Keeper`).
pub const DEFAULT_WINDOWS_INSTALL_DIR: &str = r"C:\Program Files\Keeper";

/// Fallback unexpanded user-facing Keeper skill markdown path used only when no home directory
/// environment variable is available.
pub const DEFAULT_WINDOWS_SKILL_PATH: &str = r"%USERPROFILE%\Documents\Skills\Keeper\SKILL.md";

/// Embedded canonical Windows Keeper `SKILL.md` shipped with the workspace.
pub const EMBEDDED_KEEPER_SKILL_MD: &str = include_str!("../../../skills/keeper/SKILL.md");

const MANIFEST_FILENAME: &str = "client-integrations.json";
const CODEX_MARKER_BEGIN: &str = "# BEGIN KEEPER MCP";
const CODEX_MARKER_END: &str = "# END KEEPER MCP";

/// Resolved Keeper binary executables and skill locations used in client integration snippets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSetupPaths {
    pub install_dir: String,
    pub keeper_connect_exe: String,
    pub keeper_agent_exe: String,
    pub skill_path: String,
}

/// Complete client-specific setup instructions and generated config snippets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientIntegrationSnippet {
    pub id: String,
    pub key: String,
    pub label: String,
    pub skill_path: String,
    pub config_path: Option<String>,
    pub config_format: String,
    pub config_snippet: String,
    pub mcp_command: String,
    pub agent_cli_command: String,
    pub installed: bool,
    pub configured: bool,
    pub skill_installed: bool,
    pub mcp_configured: bool,
}

/// Complete setup bundle consumed by `AccessSettingsDto` and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSetupBundle {
    pub paths: ClientSetupPaths,
    pub mcp_json_snippet: String,
    pub codex_toml_snippet: String,
    pub vscode_mcp_json_snippet: String,
    pub clients: Vec<AgentClientSnippetDto>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum McpConfigFormat {
    JsonMcpServers,
    JsonVsCodeServers,
    TomlCodex,
}

#[derive(Debug, Clone)]
struct ClientTargets {
    key: &'static str,
    label: &'static str,
    primary_skill_display: String,
    primary_mcp_display: String,
    skill_paths: Vec<PathBuf>,
    mcp_paths: Vec<PathBuf>,
    mcp_format: McpConfigFormat,
    installed: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct IntegrationManifest {
    #[serde(default = "default_manifest_version")]
    version: u32,
    #[serde(default)]
    skill_sha256: BTreeMap<String, String>,
    #[serde(default)]
    mcp_json_entries: BTreeMap<String, Value>,
    #[serde(default)]
    mcp_toml_blocks: BTreeMap<String, String>,
}

fn default_manifest_version() -> u32 {
    1
}

/// Resolves the Windows installation directory without emitting placeholder strings.
///
/// Priority:
/// 1. Explicit `override_dir` when provided.
/// 2. Parent directory of the running executable when it already hosts `keeper-connect.exe`
///    or `keeper-agent.exe`.
/// 3. `%ProgramFiles%\Keeper` on Windows when that directory exists.
/// 4. Canonical MSI location `C:\Program Files\Keeper`.
pub fn resolve_windows_install_dir(override_dir: Option<&Path>) -> String {
    if let Some(dir) = override_dir {
        let rendered = dir
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_owned();
        if !rendered.is_empty() {
            return rendered;
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if parent.join("keeper-connect.exe").is_file()
                || parent.join("keeper-agent.exe").is_file()
            {
                return parent
                    .to_string_lossy()
                    .trim_end_matches(['\\', '/'])
                    .to_owned();
            }
        }
    }

    if cfg!(windows) {
        if let Ok(pf) = std::env::var("ProgramFiles") {
            if !pf.trim().is_empty() {
                let candidate = PathBuf::from(pf.trim()).join("Keeper");
                if candidate.is_dir() {
                    return candidate.to_string_lossy().into_owned();
                }
            }
        }
    }

    DEFAULT_WINDOWS_INSTALL_DIR.to_owned()
}

fn join_windows_binary(install_dir: &str, binary_name: &str) -> String {
    let trimmed = install_dir.trim_end_matches(['\\', '/']);
    let sep = if trimmed.contains('\\') || trimmed.starts_with(r"\\") || trimmed.contains(':') {
        '\\'
    } else {
        std::path::MAIN_SEPARATOR
    };
    format!("{trimmed}{sep}{binary_name}")
}

fn resolve_user_profile(override_profile: Option<&Path>) -> Option<PathBuf> {
    override_profile.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
}

fn resolve_appdata(
    override_appdata: Option<&Path>,
    user_profile: Option<&Path>,
) -> Option<PathBuf> {
    override_appdata
        .map(Path::to_path_buf)
        .or_else(|| {
            std::env::var_os("APPDATA")
                .or_else(|| std::env::var_os("XDG_CONFIG_HOME"))
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| {
            user_profile.map(|home| {
                if cfg!(windows) {
                    home.join("AppData").join("Roaming")
                } else {
                    home.join(".config")
                }
            })
        })
}

/// Expands `%USERPROFILE%`, `%APPDATA%`, and `%LOCALAPPDATA%` tokens in a path template using the
/// resolved environment or test overrides.
pub fn expand_windows_path_vars(
    template: &str,
    user_profile: Option<&Path>,
    appdata: Option<&Path>,
    local_appdata: Option<&Path>,
) -> String {
    let mut out = template.to_owned();
    if let Some(profile) = user_profile {
        let p = profile
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_owned();
        out = replace_ascii_case_insensitive(&out, "%USERPROFILE%", &p);
    }
    if let Some(roaming) = appdata {
        let r = roaming
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_owned();
        out = replace_ascii_case_insensitive(&out, "%APPDATA%", &r);
    }
    if let Some(local) = local_appdata {
        let l = local
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_owned();
        out = replace_ascii_case_insensitive(&out, "%LOCALAPPDATA%", &l);
    }
    out
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let lower_haystack = haystack.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    if lower_needle.is_empty() || !lower_haystack.contains(&lower_needle) {
        return haystack.to_owned();
    }
    let mut result = String::with_capacity(haystack.len());
    let mut start = 0;
    while let Some(pos) = lower_haystack[start..].find(&lower_needle) {
        let abs = start + pos;
        result.push_str(&haystack[start..abs]);
        result.push_str(replacement);
        start = abs + needle.len();
    }
    result.push_str(&haystack[start..]);
    result
}

fn join_segments(base: &Path, segments: &[&str]) -> PathBuf {
    let mut path = base.to_path_buf();
    for seg in segments {
        path.push(seg);
    }
    path
}

fn display_path(base: Option<&Path>, fallback_template: &str, segments: &[&str]) -> String {
    match base {
        Some(root) => join_segments(root, segments).to_string_lossy().into_owned(),
        None => fallback_template.to_owned(),
    }
}

/// Resolves exact concrete paths to `keeper-connect.exe`, `keeper-agent.exe`, and `SKILL.md`.
pub fn resolve_client_setup_paths(override_install_dir: Option<&Path>) -> ClientSetupPaths {
    resolve_client_setup_paths_with_profile(override_install_dir, None)
}

fn resolve_client_setup_paths_with_profile(
    override_install_dir: Option<&Path>,
    user_profile: Option<&Path>,
) -> ClientSetupPaths {
    let install_dir = resolve_windows_install_dir(override_install_dir);
    let keeper_connect_exe = join_windows_binary(&install_dir, "keeper-connect.exe");
    let keeper_agent_exe = join_windows_binary(&install_dir, "keeper-agent.exe");
    let profile = resolve_user_profile(user_profile);
    let skill_path = display_path(
        profile.as_deref(),
        DEFAULT_WINDOWS_SKILL_PATH,
        &["Documents", "Skills", "Keeper", "SKILL.md"],
    );
    ClientSetupPaths {
        install_dir,
        keeper_connect_exe,
        keeper_agent_exe,
        skill_path,
    }
}

/// Generates standard `"mcpServers"` JSON snippet (Antigravity, Claude Code, Cursor, T3 Code).
pub fn render_mcp_json_snippet(keeper_connect_exe: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "keeper": {
                "command": keeper_connect_exe,
                "args": []
            }
        }
    }))
    .unwrap_or_default()
}

/// Generates VS Code `mcp.json` `"servers"` snippet pointing to `keeper-connect.exe`.
pub fn render_vscode_mcp_json_snippet(keeper_connect_exe: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "servers": {
            "keeper": {
                "type": "stdio",
                "command": keeper_connect_exe,
                "args": []
            }
        }
    }))
    .unwrap_or_default()
}

/// Generates Codex `config.toml` `[mcp_servers.keeper]` snippet pointing to `keeper-connect.exe`.
pub fn render_codex_toml_snippet(keeper_connect_exe: &str) -> String {
    let quoted = serde_json::to_string(keeper_connect_exe).unwrap_or_else(|_| {
        format!(
            "\"{}\"",
            keeper_connect_exe
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
        )
    });
    format!("[mcp_servers.keeper]\ncommand = {quoted}\nargs = []")
}

fn render_codex_managed_block(keeper_connect_exe: &str) -> String {
    format!(
        "{CODEX_MARKER_BEGIN}\n{}\n{CODEX_MARKER_END}\n",
        render_codex_toml_snippet(keeper_connect_exe)
    )
}

fn discover_t3_antigravity_config_dirs(user_profile: Option<&Path>) -> Vec<PathBuf> {
    let Some(home) = user_profile else {
        return Vec::new();
    };
    let providers_root = home
        .join(".t3")
        .join("userdata")
        .join("providers")
        .join("antigravity");
    let Ok(entries) = fs::read_dir(&providers_root) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let candidate = entry.path().join("config");
        if is_non_symlink_dir(&candidate) {
            dirs.push(candidate);
        }
    }
    dirs.sort();
    dirs
}

fn is_non_symlink_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
}

fn is_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn build_client_targets(user_profile: Option<&Path>, appdata: Option<&Path>) -> Vec<ClientTargets> {
    let mut out = Vec::with_capacity(6);

    // 1. Antigravity (+ T3 Antigravity provider configs if present)
    let t3_ag_dirs = discover_t3_antigravity_config_dirs(user_profile);
    let mut ag_skill_paths = Vec::new();
    let mut ag_mcp_paths = Vec::new();
    if let Some(home) = user_profile {
        ag_skill_paths.push(join_segments(
            home,
            &[".gemini", "config", "skills", "keeper", "SKILL.md"],
        ));
        ag_mcp_paths.push(join_segments(
            home,
            &[".gemini", "antigravity", "mcp_config.json"],
        ));
        let gemini_cfg_mcp = join_segments(home, &[".gemini", "config", "mcp_config.json"]);
        if is_non_symlink_file(&gemini_cfg_mcp) {
            ag_mcp_paths.push(gemini_cfg_mcp);
        }
        for cfg_dir in &t3_ag_dirs {
            let t3_skills_dir = cfg_dir.join("skills");
            // T3 Code often links `<provider>\config\skills` as a Windows directory junction to
            // `%USERPROFILE%\.gemini\config\skills`. When the junction already resolves to a
            // managed non-symlink skill directory in `ag_skill_paths`, avoid writing twice or
            // tripping the symlink guard on T3's own junction.
            let aliases_existing_skill_dir =
                fs::canonicalize(&t3_skills_dir)
                    .ok()
                    .is_some_and(|canon_t3| {
                        ag_skill_paths.iter().any(|existing| {
                            existing
                                .parent()
                                .and_then(Path::parent)
                                .and_then(|base| fs::canonicalize(base).ok())
                                .is_some_and(|canon_existing| canon_existing == canon_t3)
                        })
                    });
            if !aliases_existing_skill_dir {
                ag_skill_paths.push(join_segments(cfg_dir, &["skills", "keeper", "SKILL.md"]));
            }
            let t3_mcp_path = cfg_dir.join("mcp_config.json");
            let aliases_existing_mcp =
                fs::canonicalize(&t3_mcp_path).ok().is_some_and(|canon_t3| {
                    ag_mcp_paths.iter().any(|existing| {
                        fs::canonicalize(existing)
                            .ok()
                            .is_some_and(|c| c == canon_t3)
                    })
                });
            if !aliases_existing_mcp {
                ag_mcp_paths.push(t3_mcp_path);
            }
        }
    }
    let ag_installed = !t3_ag_dirs.is_empty()
        || user_profile
            .map(|h| {
                h.join(".gemini").join("config").exists()
                    || h.join(".gemini").join("antigravity").exists()
            })
            .unwrap_or(false);
    out.push(ClientTargets {
        key: "antigravity",
        label: "Antigravity",
        primary_skill_display: display_path(
            user_profile,
            r"%USERPROFILE%\.gemini\config\skills\keeper\SKILL.md",
            &[".gemini", "config", "skills", "keeper", "SKILL.md"],
        ),
        primary_mcp_display: display_path(
            user_profile,
            r"%USERPROFILE%\.gemini\antigravity\mcp_config.json",
            &[".gemini", "antigravity", "mcp_config.json"],
        ),
        skill_paths: ag_skill_paths,
        mcp_paths: ag_mcp_paths,
        mcp_format: McpConfigFormat::JsonMcpServers,
        installed: ag_installed,
    });

    // 2. Claude Code
    out.push(ClientTargets {
        key: "claude",
        label: "Claude Code",
        primary_skill_display: display_path(
            user_profile,
            r"%USERPROFILE%\.claude\skills\keeper\SKILL.md",
            &[".claude", "skills", "keeper", "SKILL.md"],
        ),
        primary_mcp_display: display_path(
            user_profile,
            r"%USERPROFILE%\.claude.json",
            &[".claude.json"],
        ),
        skill_paths: user_profile
            .map(|h| {
                vec![join_segments(
                    h,
                    &[".claude", "skills", "keeper", "SKILL.md"],
                )]
            })
            .unwrap_or_default(),
        mcp_paths: user_profile
            .map(|h| vec![h.join(".claude.json")])
            .unwrap_or_default(),
        mcp_format: McpConfigFormat::JsonMcpServers,
        installed: user_profile
            .map(|h| h.join(".claude").exists() || h.join(".claude.json").exists())
            .unwrap_or(false),
    });

    // 3. Codex
    out.push(ClientTargets {
        key: "codex",
        label: "Codex",
        primary_skill_display: display_path(
            user_profile,
            r"%USERPROFILE%\.codex\skills\keeper\SKILL.md",
            &[".codex", "skills", "keeper", "SKILL.md"],
        ),
        primary_mcp_display: display_path(
            user_profile,
            r"%USERPROFILE%\.codex\config.toml",
            &[".codex", "config.toml"],
        ),
        skill_paths: user_profile
            .map(|h| {
                vec![join_segments(
                    h,
                    &[".codex", "skills", "keeper", "SKILL.md"],
                )]
            })
            .unwrap_or_default(),
        mcp_paths: user_profile
            .map(|h| vec![join_segments(h, &[".codex", "config.toml"])])
            .unwrap_or_default(),
        mcp_format: McpConfigFormat::TomlCodex,
        installed: user_profile
            .map(|h| h.join(".codex").exists())
            .unwrap_or(false),
    });

    // 4. Cursor
    out.push(ClientTargets {
        key: "cursor",
        label: "Cursor",
        primary_skill_display: display_path(
            user_profile,
            r"%USERPROFILE%\.cursor\skills\keeper\SKILL.md",
            &[".cursor", "skills", "keeper", "SKILL.md"],
        ),
        primary_mcp_display: display_path(
            user_profile,
            r"%USERPROFILE%\.cursor\mcp.json",
            &[".cursor", "mcp.json"],
        ),
        skill_paths: user_profile
            .map(|h| {
                vec![join_segments(
                    h,
                    &[".cursor", "skills", "keeper", "SKILL.md"],
                )]
            })
            .unwrap_or_default(),
        mcp_paths: user_profile
            .map(|h| vec![join_segments(h, &[".cursor", "mcp.json"])])
            .unwrap_or_default(),
        mcp_format: McpConfigFormat::JsonMcpServers,
        installed: user_profile
            .map(|h| h.join(".cursor").exists())
            .unwrap_or(false),
    });

    // 5. VS Code
    out.push(ClientTargets {
        key: "vscode",
        label: "VS Code",
        primary_skill_display: display_path(
            user_profile,
            r"%USERPROFILE%\.copilot\skills\keeper\SKILL.md",
            &[".copilot", "skills", "keeper", "SKILL.md"],
        ),
        primary_mcp_display: display_path(
            appdata,
            r"%APPDATA%\Code\User\mcp.json",
            &["Code", "User", "mcp.json"],
        ),
        skill_paths: user_profile
            .map(|h| {
                vec![join_segments(
                    h,
                    &[".copilot", "skills", "keeper", "SKILL.md"],
                )]
            })
            .unwrap_or_default(),
        mcp_paths: appdata
            .map(|a| vec![join_segments(a, &["Code", "User", "mcp.json"])])
            .unwrap_or_default(),
        mcp_format: McpConfigFormat::JsonVsCodeServers,
        installed: appdata.map(|a| a.join("Code").exists()).unwrap_or(false)
            || user_profile
                .map(|h| h.join(".vscode").exists() || h.join(".copilot").exists())
                .unwrap_or(false),
    });

    // 6. T3 Code
    out.push(ClientTargets {
        key: "t3code",
        label: "T3 Code",
        primary_skill_display: display_path(
            user_profile,
            r"%USERPROFILE%\.t3\skills\keeper\SKILL.md",
            &[".t3", "skills", "keeper", "SKILL.md"],
        ),
        primary_mcp_display: display_path(
            user_profile,
            r"%USERPROFILE%\.t3\mcp.json",
            &[".t3", "mcp.json"],
        ),
        skill_paths: user_profile
            .map(|h| vec![join_segments(h, &[".t3", "skills", "keeper", "SKILL.md"])])
            .unwrap_or_default(),
        mcp_paths: user_profile
            .map(|h| vec![join_segments(h, &[".t3", "mcp.json"])])
            .unwrap_or_default(),
        mcp_format: McpConfigFormat::JsonMcpServers,
        installed: user_profile
            .map(|h| h.join(".t3").exists())
            .unwrap_or(false),
    });

    out
}

fn is_keeper_connect_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let file_name = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed);
    file_name.eq_ignore_ascii_case("keeper-connect.exe")
        || file_name.eq_ignore_ascii_case("keeper-connect")
}

fn detect_skill_file_present(path: &Path) -> bool {
    if !is_non_symlink_file(path) {
        return false;
    }
    fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false)
}

fn detect_json_mcp_configured(path: &Path, root_key: &str) -> bool {
    if !is_non_symlink_file(path) {
        return false;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let Some(command) = parsed
        .as_object()
        .and_then(|o| o.get(root_key))
        .and_then(Value::as_object)
        .and_then(|servers| servers.get("keeper"))
        .and_then(Value::as_object)
        .and_then(|entry| entry.get("command"))
        .and_then(Value::as_str)
    else {
        return false;
    };
    is_keeper_connect_command(command)
}

fn detect_codex_toml_configured(path: &Path) -> bool {
    if !is_non_symlink_file(path) {
        return false;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let mut in_keeper_section = false;
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line[1..line.len() - 1].trim();
            in_keeper_section =
                header == "mcp_servers.keeper" || header == r#"mcp_servers."keeper""#;
            continue;
        }
        if in_keeper_section {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "command" {
                    let val_str = v.trim();
                    if let Ok(parsed_cmd) = serde_json::from_str::<String>(val_str) {
                        if is_keeper_connect_command(&parsed_cmd) {
                            return true;
                        }
                    } else if is_keeper_connect_command(val_str.trim_matches(['"', '\''])) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn detect_client_configuration(target: &ClientTargets) -> (bool, bool, bool) {
    let skill_installed = !target.skill_paths.is_empty()
        && target
            .skill_paths
            .iter()
            .all(|p| detect_skill_file_present(p));
    let mcp_configured = !target.mcp_paths.is_empty()
        && target.mcp_paths.iter().all(|p| match target.mcp_format {
            McpConfigFormat::JsonMcpServers => detect_json_mcp_configured(p, "mcpServers"),
            McpConfigFormat::JsonVsCodeServers => detect_json_mcp_configured(p, "servers"),
            McpConfigFormat::TomlCodex => detect_codex_toml_configured(p),
        });
    let configured = skill_installed && mcp_configured;
    (skill_installed, mcp_configured, configured)
}

/// Generates the full client setup bundle for Antigravity, Claude Code, Codex, Cursor, VS Code,
/// and T3 Code with expanded paths and truthful configuration detection.
pub fn build_windows_client_setup(
    override_install_dir: Option<&Path>,
    user_profile_override: Option<&Path>,
    appdata_override: Option<&Path>,
) -> ClientSetupBundle {
    let env_profile = resolve_user_profile(user_profile_override);
    let env_appdata = resolve_appdata(appdata_override, env_profile.as_deref());

    let paths =
        resolve_client_setup_paths_with_profile(override_install_dir, env_profile.as_deref());
    let mcp_json_snippet = render_mcp_json_snippet(&paths.keeper_connect_exe);
    let codex_toml_snippet = render_codex_toml_snippet(&paths.keeper_connect_exe);
    let vscode_mcp_json_snippet = render_vscode_mcp_json_snippet(&paths.keeper_connect_exe);

    let targets = build_client_targets(env_profile.as_deref(), env_appdata.as_deref());
    let clients = targets
        .iter()
        .map(|target| {
            let (skill_installed, mcp_configured, configured) = detect_client_configuration(target);
            AgentClientSnippetDto {
                id: target.key.to_owned(),
                key: target.key.to_owned(),
                label: target.label.to_owned(),
                skill_path: target.primary_skill_display.clone(),
                mcp_path: Some(target.primary_mcp_display.clone()),
                installed: target.installed || configured,
                configured,
                skill_installed,
                mcp_configured,
            }
        })
        .collect();

    ClientSetupBundle {
        paths,
        mcp_json_snippet,
        codex_toml_snippet,
        vscode_mcp_json_snippet,
        clients,
    }
}

/// Returns a complete snippet card (including client-specific format & `keeper-agent.exe` path)
/// for one of `"antigravity"`, `"claude"`, `"codex"`, `"cursor"`, `"vscode"`, or `"t3code"`.
pub fn client_integration_snippet(
    bundle: &ClientSetupBundle,
    client_key: &str,
) -> Option<ClientIntegrationSnippet> {
    let dto = bundle.clients.iter().find(|c| {
        c.key.eq_ignore_ascii_case(client_key) || c.id.eq_ignore_ascii_case(client_key)
    })?;
    let (config_format, config_snippet) = match dto.key.as_str() {
        "codex" => ("toml", bundle.codex_toml_snippet.clone()),
        "vscode" => ("json", bundle.vscode_mcp_json_snippet.clone()),
        _ => ("json", bundle.mcp_json_snippet.clone()),
    };
    Some(ClientIntegrationSnippet {
        id: dto.id.clone(),
        key: dto.key.clone(),
        label: dto.label.clone(),
        skill_path: dto.skill_path.clone(),
        config_path: dto.mcp_path.clone(),
        config_format: config_format.to_owned(),
        config_snippet,
        mcp_command: bundle.paths.keeper_connect_exe.clone(),
        agent_cli_command: bundle.paths.keeper_agent_exe.clone(),
        installed: dto.installed,
        configured: dto.configured,
        skill_installed: dto.skill_installed,
        mcp_configured: dto.mcp_configured,
    })
}

/// Installs or refreshes Keeper's `SKILL.md` and MCP server registration for `client_id` using
/// the current user's resolved environment paths.
pub fn install_client_integration(
    client_id: &str,
    override_install_dir: Option<&Path>,
    manifest_dir: Option<&Path>,
) -> Result<ClientIntegrationInstallResult, ServiceError> {
    install_client_integration_with_overrides(
        client_id,
        override_install_dir,
        None,
        None,
        manifest_dir,
    )
}

/// Installs or refreshes Keeper's `SKILL.md` and MCP server registration for `client_id`,
/// allowing explicit `user_profile_override`, `appdata_override`, and `manifest_dir` for
/// deterministic testing.
pub fn install_client_integration_with_overrides(
    client_id: &str,
    override_install_dir: Option<&Path>,
    user_profile_override: Option<&Path>,
    appdata_override: Option<&Path>,
    manifest_dir: Option<&Path>,
) -> Result<ClientIntegrationInstallResult, ServiceError> {
    let normalized_id = client_id.trim().to_ascii_lowercase();
    let user_profile = resolve_user_profile(user_profile_override).ok_or_else(|| {
        ServiceError::Conflict("Could not determine the user profile directory.".to_owned())
    })?;
    let appdata = resolve_appdata(appdata_override, Some(&user_profile));
    let paths = resolve_client_setup_paths_with_profile(override_install_dir, Some(&user_profile));
    let targets = build_client_targets(Some(&user_profile), appdata.as_deref());
    let target = targets
        .into_iter()
        .find(|t| t.key == normalized_id)
        .ok_or_else(|| {
            ServiceError::Validation(format!("Unsupported client integration: {client_id}"))
        })?;

    let source_skill = load_source_skill_bytes(Path::new(&paths.install_dir));
    let mut manifest = load_manifest(manifest_dir);

    // 1. Install client-specific SKILL.md target(s) safely with checksum/symlink checks.
    for skill_path in &target.skill_paths {
        install_skill_file(skill_path, &source_skill, &mut manifest)?;
    }

    // 2. Also ensure the shared user skill copy in Documents\Skills\Keeper\SKILL.md exists
    //    without clobbering any user-customized copy.
    let shared_skill_path = PathBuf::from(&paths.skill_path);
    let _ = install_skill_file(&shared_skill_path, &source_skill, &mut manifest);

    // 3. Merge "keeper" MCP server configuration into every client MCP config path without
    //    clobbering existing MCP servers or custom user-defined "keeper" entries.
    for mcp_path in &target.mcp_paths {
        match target.mcp_format {
            McpConfigFormat::JsonMcpServers => {
                let entry = serde_json::json!({
                    "command": paths.keeper_connect_exe,
                    "args": []
                });
                merge_json_mcp_file(mcp_path, "mcpServers", &entry, &mut manifest)?;
            }
            McpConfigFormat::JsonVsCodeServers => {
                let entry = serde_json::json!({
                    "type": "stdio",
                    "command": paths.keeper_connect_exe,
                    "args": []
                });
                merge_json_mcp_file(mcp_path, "servers", &entry, &mut manifest)?;
            }
            McpConfigFormat::TomlCodex => {
                let block = render_codex_managed_block(&paths.keeper_connect_exe);
                merge_codex_toml_file(mcp_path, &block, &mut manifest)?;
            }
        }
    }

    save_manifest(manifest_dir, &manifest)?;

    let (skill_installed, mcp_configured, configured) = detect_client_configuration(&target);
    let message = if configured {
        format!(
            "Configured Keeper skill and MCP server for {}.",
            target.label
        )
    } else {
        format!(
            "Partially updated {} integration (skill: {}, mcp: {}).",
            target.label, skill_installed, mcp_configured
        )
    };

    Ok(ClientIntegrationInstallResult {
        client_id: target.key.to_owned(),
        configured,
        skill_installed,
        mcp_configured,
        message,
    })
}

fn load_source_skill_bytes(install_dir: &Path) -> Vec<u8> {
    let installed_copy = install_dir.join("skills").join("SKILL.md");
    if is_non_symlink_file(&installed_copy) {
        if let Ok(bytes) = fs::read(&installed_copy) {
            if !bytes.is_empty() {
                return bytes;
            }
        }
    }
    EMBEDDED_KEEPER_SKILL_MD.as_bytes().to_vec()
}

fn check_no_symlink_in_tail(path: &Path) -> Result<(), ServiceError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(ServiceError::Conflict(format!(
                "Refusing to write through symlink at {}.",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent() {
        if let Ok(meta) = fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() {
                return Err(ServiceError::Conflict(format!(
                    "Refusing to write inside symlinked directory {}.",
                    parent.display()
                )));
            }
        }
        if let Some(grandparent) = parent.parent() {
            if let Ok(meta) = fs::symlink_metadata(grandparent) {
                if meta.file_type().is_symlink() {
                    return Err(ServiceError::Conflict(format!(
                        "Refusing to write inside symlinked directory {}.",
                        grandparent.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn install_skill_file(
    dest: &Path,
    source_bytes: &[u8],
    manifest: &mut IntegrationManifest,
) -> Result<(), ServiceError> {
    check_no_symlink_in_tail(dest)?;
    let key = dest.to_string_lossy().into_owned();
    let source_hash = sha256_hex(source_bytes);

    if dest.exists() {
        let meta = fs::symlink_metadata(dest).map_err(|e| {
            ServiceError::Conflict(format!("Failed to inspect {}: {e}", dest.display()))
        })?;
        if !meta.is_file() {
            return Err(ServiceError::Conflict(format!(
                "Keeper requires a regular file at {}.",
                dest.display()
            )));
        }
        let existing = fs::read(dest).map_err(|e| {
            ServiceError::Conflict(format!("Failed to read {}: {e}", dest.display()))
        })?;
        if existing == source_bytes {
            manifest.skill_sha256.insert(key, source_hash);
            return Ok(());
        }
        let existing_hash = sha256_hex(&existing);
        let managed = manifest
            .skill_sha256
            .get(&key)
            .is_some_and(|prev| prev == &existing_hash);
        if !managed {
            return Err(ServiceError::Conflict(format!(
                "Keeper found a customized SKILL.md at {}. Move it aside before installing over it.",
                dest.display()
            )));
        }
    }

    atomic_write_bytes(dest, source_bytes)?;
    manifest.skill_sha256.insert(key, source_hash);
    Ok(())
}

fn merge_json_mcp_file(
    path: &Path,
    root_key: &str,
    desired_entry: &Value,
    manifest: &mut IntegrationManifest,
) -> Result<(), ServiceError> {
    check_no_symlink_in_tail(path)?;
    let key = path.to_string_lossy().into_owned();
    let mut root_obj: Map<String, Value> = if path.exists() {
        let meta = fs::symlink_metadata(path).map_err(|e| {
            ServiceError::Conflict(format!("Failed to inspect {}: {e}", path.display()))
        })?;
        if !meta.is_file() {
            return Err(ServiceError::Conflict(format!(
                "Keeper requires a regular JSON file at {}.",
                path.display()
            )));
        }
        let raw = fs::read_to_string(path).map_err(|e| {
            ServiceError::Conflict(format!("Failed to read {}: {e}", path.display()))
        })?;
        if raw.trim().is_empty() {
            Map::new()
        } else {
            let parsed: Value = serde_json::from_str(&raw).map_err(|e| {
                ServiceError::Conflict(format!(
                    "Existing JSON config at {} could not be parsed: {e}",
                    path.display()
                ))
            })?;
            match parsed {
                Value::Object(map) => map,
                _ => {
                    return Err(ServiceError::Conflict(format!(
                        "Existing config at {} must be a JSON object.",
                        path.display()
                    )));
                }
            }
        }
    } else {
        Map::new()
    };

    let servers_val = root_obj
        .entry(root_key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers = servers_val.as_object_mut().ok_or_else(|| {
        ServiceError::Conflict(format!(
            "Existing `{root_key}` field in {} must be a JSON object.",
            path.display()
        ))
    })?;

    if let Some(existing) = servers.get("keeper") {
        if existing == desired_entry {
            manifest.mcp_json_entries.insert(key, desired_entry.clone());
            return Ok(());
        }
        let prev_managed = manifest
            .mcp_json_entries
            .get(&key)
            .is_some_and(|prev| prev == existing);
        let points_to_keeper_connect = existing
            .as_object()
            .and_then(|o| o.get("command"))
            .and_then(Value::as_str)
            .is_some_and(is_keeper_connect_command);
        if !prev_managed && !points_to_keeper_connect {
            return Err(ServiceError::Conflict(format!(
                "Existing custom `keeper` MCP server in {} was preserved. Update or remove it before installing.",
                path.display()
            )));
        }
    }

    servers.insert("keeper".to_owned(), desired_entry.clone());
    let mut rendered = serde_json::to_string_pretty(&Value::Object(root_obj))
        .map_err(|e| ServiceError::Conflict(format!("Failed to serialize MCP JSON config: {e}")))?;
    rendered.push('\n');
    atomic_write_bytes(path, rendered.as_bytes())?;
    manifest.mcp_json_entries.insert(key, desired_entry.clone());
    Ok(())
}

fn find_codex_marker_spans(text: &str) -> Result<Vec<(usize, usize)>, ServiceError> {
    let mut spans = Vec::new();
    let mut search_from = 0;
    while let Some(rel_begin) = text[search_from..].find(CODEX_MARKER_BEGIN) {
        let begin = search_from + rel_begin;
        let at_line_start = begin == 0 || text.as_bytes()[begin - 1] == b'\n';
        let after_begin = begin + CODEX_MARKER_BEGIN.len();
        let begin_eol =
            text[after_begin..].starts_with('\n') || text[after_begin..].starts_with("\r\n");
        if !at_line_start || !begin_eol {
            return Err(ServiceError::Conflict(
                "Found malformed Keeper MCP markers in Codex config.toml.".to_owned(),
            ));
        }
        let Some(rel_end) = text[after_begin..].find(CODEX_MARKER_END) else {
            return Err(ServiceError::Conflict(
                "Found unterminated Keeper MCP marker block in Codex config.toml.".to_owned(),
            ));
        };
        let end_marker_start = after_begin + rel_end;
        let end_at_line_start =
            end_marker_start == 0 || text.as_bytes()[end_marker_start - 1] == b'\n';
        let mut end = end_marker_start + CODEX_MARKER_END.len();
        if text[end..].starts_with("\r\n") {
            end += 2;
        } else if text[end..].starts_with('\n') {
            end += 1;
        } else if end != text.len() {
            return Err(ServiceError::Conflict(
                "Found malformed Keeper MCP end marker in Codex config.toml.".to_owned(),
            ));
        }
        if !end_at_line_start {
            return Err(ServiceError::Conflict(
                "Found malformed Keeper MCP end marker in Codex config.toml.".to_owned(),
            ));
        }
        spans.push((begin, end));
        search_from = end;
    }
    if spans.is_empty() && text.contains(CODEX_MARKER_END) {
        return Err(ServiceError::Conflict(
            "Found stray Keeper MCP end marker in Codex config.toml.".to_owned(),
        ));
    }
    Ok(spans)
}

fn toml_has_keeper_mcp_table(text: &str) -> bool {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line[1..line.len() - 1].trim();
            if header == "mcp_servers.keeper"
                || header == r#"mcp_servers."keeper""#
                || header.starts_with("mcp_servers.keeper.")
            {
                return true;
            }
        }
    }
    false
}

fn merge_codex_toml_file(
    path: &Path,
    desired_block: &str,
    manifest: &mut IntegrationManifest,
) -> Result<(), ServiceError> {
    check_no_symlink_in_tail(path)?;
    let key = path.to_string_lossy().into_owned();

    if !path.exists() {
        atomic_write_bytes(path, desired_block.as_bytes())?;
        manifest
            .mcp_toml_blocks
            .insert(key, desired_block.to_owned());
        return Ok(());
    }

    let meta = fs::symlink_metadata(path).map_err(|e| {
        ServiceError::Conflict(format!("Failed to inspect {}: {e}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(ServiceError::Conflict(format!(
            "Keeper requires a regular TOML file at {}.",
            path.display()
        )));
    }
    let text = fs::read_to_string(path)
        .map_err(|e| ServiceError::Conflict(format!("Failed to read {}: {e}", path.display())))?;

    let spans = find_codex_marker_spans(&text)?;
    if spans.len() > 1 {
        return Err(ServiceError::Conflict(format!(
            "Found multiple Keeper MCP marker blocks in {}.",
            path.display()
        )));
    }

    let next_text = if let Some((start, end)) = spans.first().copied() {
        let existing_block = &text[start..end];
        let normalized_existing = if existing_block.ends_with('\n') {
            existing_block.replace("\r\n", "\n")
        } else {
            format!("{}\n", existing_block.replace("\r\n", "\n"))
        };
        if normalized_existing == desired_block {
            manifest
                .mcp_toml_blocks
                .insert(key, desired_block.to_owned());
            return Ok(());
        }
        let prev_managed = manifest
            .mcp_toml_blocks
            .get(&key)
            .is_some_and(|prev| prev == &normalized_existing);
        let existing_points_to_keeper = normalized_existing.contains("keeper-connect");
        if !prev_managed && !existing_points_to_keeper {
            return Err(ServiceError::Conflict(format!(
                "Existing customized Keeper MCP block in {} was preserved.",
                path.display()
            )));
        }
        format!("{}{}{}", &text[..start], desired_block, &text[end..])
    } else if toml_has_keeper_mcp_table(&text) {
        if detect_codex_toml_configured(path) {
            return Ok(());
        }
        return Err(ServiceError::Conflict(format!(
            "Existing custom `[mcp_servers.keeper]` entry in {} was preserved.",
            path.display()
        )));
    } else if text.is_empty() {
        desired_block.to_owned()
    } else if text.ends_with("\n\n") || text.ends_with("\r\n\r\n") {
        format!("{text}{desired_block}")
    } else if text.ends_with('\n') {
        format!("{text}\n{desired_block}")
    } else {
        format!("{text}\n\n{desired_block}")
    };

    atomic_write_bytes(path, next_text.as_bytes())?;
    manifest
        .mcp_toml_blocks
        .insert(key, desired_block.to_owned());
    Ok(())
}

fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> Result<(), ServiceError> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            ServiceError::Conflict(format!("Invalid destination path: {}", dest.display()))
        })?;
    fs::create_dir_all(parent).map_err(|e| {
        ServiceError::Conflict(format!(
            "Failed to create directory {}: {e}",
            parent.display()
        ))
    })?;

    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("keeper-file");
    let tmp_path = parent.join(format!(
        ".{file_name}.keeper.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ServiceError::Conflict(format!(
            "Failed to write {}: {err}",
            dest.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ServiceError::Conflict(format!(
            "Failed to replace {}: {err}",
            dest.display()
        )));
    }
    Ok(())
}

fn load_manifest(manifest_dir: Option<&Path>) -> IntegrationManifest {
    let Some(dir) = manifest_dir else {
        return IntegrationManifest::default();
    };
    let path = dir.join(MANIFEST_FILENAME);
    if !is_non_symlink_file(&path) {
        return IntegrationManifest::default();
    }
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_manifest(
    manifest_dir: Option<&Path>,
    manifest: &IntegrationManifest,
) -> Result<(), ServiceError> {
    let Some(dir) = manifest_dir else {
        return Ok(());
    };
    let path = dir.join(MANIFEST_FILENAME);
    let mut data = serde_json::to_vec_pretty(manifest).map_err(|e| {
        ServiceError::Conflict(format!(
            "Failed to serialize client integration manifest: {e}"
        ))
    })?;
    data.push(b'\n');
    atomic_write_bytes(&path, &data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generates_all_six_windows_clients_with_expanded_paths_and_no_placeholders() {
        let dir = tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let appdata = dir.path().join("appdata");
        let bundle = build_windows_client_setup(
            Some(Path::new(r"C:\Program Files\Keeper")),
            Some(&home),
            Some(&appdata),
        );
        assert_eq!(
            bundle.paths.keeper_connect_exe,
            r"C:\Program Files\Keeper\keeper-connect.exe"
        );
        assert_eq!(
            bundle.paths.keeper_agent_exe,
            r"C:\Program Files\Keeper\keeper-agent.exe"
        );
        assert_eq!(
            bundle
                .clients
                .iter()
                .map(|c| c.key.as_str())
                .collect::<Vec<_>>(),
            vec![
                "antigravity",
                "claude",
                "codex",
                "cursor",
                "vscode",
                "t3code"
            ]
        );

        // Paths MUST be expanded (no raw %USERPROFILE% / %APPDATA% / placeholders).
        assert!(!bundle.paths.skill_path.contains("%USERPROFILE%"));
        assert!(bundle
            .paths
            .skill_path
            .starts_with(home.to_string_lossy().as_ref()));
        let expanded = expand_windows_path_vars(
            r"%USERPROFILE%\.gemini;%APPDATA%\Code;%LOCALAPPDATA%\Keeper",
            Some(&home),
            Some(&appdata),
            Some(Path::new(r"C:\Users\Test\AppData\Local")),
        );
        assert!(!expanded.contains("%USERPROFILE%"));
        assert!(!expanded.contains("%APPDATA%"));
        assert!(!expanded.contains("%LOCALAPPDATA%"));
        assert!(expanded.contains(r"C:\Users\Test\AppData\Local\Keeper"));
        for client in &bundle.clients {
            assert_eq!(client.id, client.key);
            assert!(!client.skill_path.contains("%USERPROFILE%"));
            assert!(!client.skill_path.contains("%APPDATA%"));
            let mcp = client.mcp_path.as_deref().expect("mcp path");
            assert!(!mcp.contains("%USERPROFILE%"));
            assert!(!mcp.contains("%APPDATA%"));
            assert!(!client.configured);
            assert!(!client.skill_installed);
            assert!(!client.mcp_configured);
        }

        for forbidden in ["<", ">", "PATH_TO", "YOUR_", "TODO", "PLACEHOLDER"] {
            assert!(!bundle.paths.keeper_connect_exe.contains(forbidden));
            assert!(!bundle.paths.keeper_agent_exe.contains(forbidden));
            assert!(!bundle.mcp_json_snippet.contains(forbidden));
            assert!(!bundle.codex_toml_snippet.contains(forbidden));
            assert!(!bundle.vscode_mcp_json_snippet.contains(forbidden));
        }

        let codex = client_integration_snippet(&bundle, "codex").expect("codex snippet");
        assert_eq!(codex.config_format, "toml");
        assert!(codex.config_snippet.contains("keeper-connect.exe"));
        assert_eq!(codex.agent_cli_command, bundle.paths.keeper_agent_exe);

        let vscode = client_integration_snippet(&bundle, "vscode").expect("vscode snippet");
        assert!(vscode.config_snippet.contains("\"servers\""));
        assert!(vscode.config_snippet.contains("keeper-connect.exe"));

        let ag = client_integration_snippet(&bundle, "antigravity").expect("antigravity snippet");
        assert!(
            ag.skill_path.ends_with(r"skills\keeper\SKILL.md")
                || ag.skill_path.ends_with("skills/keeper/SKILL.md")
        );
        assert!(ag
            .config_path
            .as_deref()
            .unwrap()
            .ends_with("mcp_config.json"));
    }

    #[test]
    fn mere_directory_presence_marks_installed_but_not_configured() {
        let dir = tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let appdata = dir.path().join("appdata");
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::create_dir_all(home.join(".gemini").join("antigravity")).unwrap();
        fs::create_dir_all(appdata.join("Code")).unwrap();

        let custom_install = PathBuf::from(r"D:\Apps\Keeper");
        let bundle = build_windows_client_setup(Some(&custom_install), Some(&home), Some(&appdata));

        let status: Vec<(&str, bool, bool)> = bundle
            .clients
            .iter()
            .map(|c| (c.key.as_str(), c.installed, c.configured))
            .collect();
        assert_eq!(
            status,
            vec![
                ("antigravity", true, false),
                ("claude", true, false),
                ("codex", false, false),
                ("cursor", true, false),
                ("vscode", true, false),
                ("t3code", false, false),
            ]
        );
    }

    #[test]
    fn install_preserves_existing_json_servers_and_is_idempotent_for_all_json_clients() {
        let dir = tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let appdata = dir.path().join("appdata");
        let manifest_dir = dir.path().join("data");
        let install_dir = PathBuf::from(r"C:\Program Files\Keeper");

        // Pre-populate Claude, VS Code, and Antigravity (+ T3 Antigravity) with existing servers.
        fs::create_dir_all(&home).unwrap();
        fs::write(
            home.join(".claude.json"),
            r#"{"theme":"dark","mcpServers":{"other":{"command":"other.exe","args":["--foo"]}}}"#,
        )
        .unwrap();

        let vscode_mcp = appdata.join("Code").join("User").join("mcp.json");
        fs::create_dir_all(vscode_mcp.parent().unwrap()).unwrap();
        fs::write(
            &vscode_mcp,
            r#"{"servers":{"existing":{"type":"stdio","command":"tool.exe","args":[]}}}"#,
        )
        .unwrap();

        let ag_mcp = home
            .join(".gemini")
            .join("antigravity")
            .join("mcp_config.json");
        fs::create_dir_all(ag_mcp.parent().unwrap()).unwrap();
        fs::write(
            &ag_mcp,
            r#"{"mcpServers":{"docs":{"command":"docs-mcp.exe","args":[]}}}"#,
        )
        .unwrap();

        let t3_ag_cfg = home
            .join(".t3")
            .join("userdata")
            .join("providers")
            .join("antigravity")
            .join("profile-1")
            .join("config");
        fs::create_dir_all(&t3_ag_cfg).unwrap();
        fs::write(
            t3_ag_cfg.join("mcp_config.json"),
            r#"{"mcpServers":{"t3-existing":{"command":"t3.exe","args":[]}}}"#,
        )
        .unwrap();

        for client_id in ["antigravity", "claude", "cursor", "vscode", "t3code"] {
            let first = install_client_integration_with_overrides(
                client_id,
                Some(&install_dir),
                Some(&home),
                Some(&appdata),
                Some(&manifest_dir),
            )
            .expect("first install succeeds");
            assert!(first.configured, "{client_id} should be configured");
            assert!(first.skill_installed);
            assert!(first.mcp_configured);

            // Idempotent re-run succeeds without error or duplication.
            let second = install_client_integration_with_overrides(
                client_id,
                Some(&install_dir),
                Some(&home),
                Some(&appdata),
                Some(&manifest_dir),
            )
            .expect("second install idempotent");
            assert!(second.configured);
        }

        // Verify shared Documents\Skills\Keeper\SKILL.md was installed.
        let shared_skill = home
            .join("Documents")
            .join("Skills")
            .join("Keeper")
            .join("SKILL.md");
        assert!(shared_skill.is_file());
        assert_eq!(
            fs::read(&shared_skill).unwrap(),
            load_source_skill_bytes(&install_dir)
        );

        // Verify Claude kept both top-level keys and existing MCP server.
        let claude_json: Value =
            serde_json::from_str(&fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
        assert_eq!(claude_json["theme"], "dark");
        assert_eq!(claude_json["mcpServers"]["other"]["command"], "other.exe");
        assert_eq!(
            claude_json["mcpServers"]["keeper"]["command"],
            r"C:\Program Files\Keeper\keeper-connect.exe"
        );

        // Verify VS Code uses "servers" with type "stdio" and preserved existing server.
        let vscode_json: Value =
            serde_json::from_str(&fs::read_to_string(&vscode_mcp).unwrap()).unwrap();
        assert_eq!(vscode_json["servers"]["existing"]["command"], "tool.exe");
        assert_eq!(vscode_json["servers"]["keeper"]["type"], "stdio");
        assert_eq!(
            vscode_json["servers"]["keeper"]["command"],
            r"C:\Program Files\Keeper\keeper-connect.exe"
        );

        // Verify Antigravity updated BOTH .gemini\antigravity\mcp_config.json AND T3 Antigravity config!
        let ag_json: Value = serde_json::from_str(&fs::read_to_string(&ag_mcp).unwrap()).unwrap();
        assert_eq!(ag_json["mcpServers"]["docs"]["command"], "docs-mcp.exe");
        assert_eq!(
            ag_json["mcpServers"]["keeper"]["command"],
            r"C:\Program Files\Keeper\keeper-connect.exe"
        );
        let t3_ag_json: Value =
            serde_json::from_str(&fs::read_to_string(t3_ag_cfg.join("mcp_config.json")).unwrap())
                .unwrap();
        assert_eq!(t3_ag_json["mcpServers"]["t3-existing"]["command"], "t3.exe");
        assert_eq!(
            t3_ag_json["mcpServers"]["keeper"]["command"],
            r"C:\Program Files\Keeper\keeper-connect.exe"
        );
        assert!(t3_ag_cfg
            .join("skills")
            .join("keeper")
            .join("SKILL.md")
            .is_file());

        // Truthful detection now reports configured=true for all 5 JSON clients.
        let bundle = build_windows_client_setup(Some(&install_dir), Some(&home), Some(&appdata));
        for key in ["antigravity", "claude", "cursor", "vscode", "t3code"] {
            let dto = bundle.clients.iter().find(|c| c.key == key).unwrap();
            assert!(dto.configured, "{key} must detect as configured");
            assert!(dto.skill_installed);
            assert!(dto.mcp_configured);
        }
    }

    #[test]
    fn codex_toml_merge_preserves_existing_sections_and_updates_managed_block() {
        let dir = tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let manifest_dir = dir.path().join("data");
        let codex_cfg = home.join(".codex").join("config.toml");
        fs::create_dir_all(codex_cfg.parent().unwrap()).unwrap();
        fs::write(
            &codex_cfg,
            "model = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other.exe\"\nargs = []\n",
        )
        .unwrap();

        let install_v1 = PathBuf::from(r"C:\Program Files\Keeper");
        let res1 = install_client_integration_with_overrides(
            "codex",
            Some(&install_v1),
            Some(&home),
            None,
            Some(&manifest_dir),
        )
        .expect("codex install v1");
        assert!(res1.configured);

        let content1 = fs::read_to_string(&codex_cfg).unwrap();
        assert!(content1.contains("model = \"gpt-5\""));
        assert!(content1.contains("[mcp_servers.other]"));
        assert!(content1.contains(CODEX_MARKER_BEGIN));
        assert!(content1.contains(CODEX_MARKER_END));
        assert!(content1.contains("keeper-connect.exe"));

        // Re-running with an updated install path cleanly replaces only the managed block.
        let install_v2 = PathBuf::from(r"D:\Custom\Keeper");
        let res2 = install_client_integration_with_overrides(
            "codex",
            Some(&install_v2),
            Some(&home),
            None,
            Some(&manifest_dir),
        )
        .expect("codex install v2");
        assert!(res2.configured);

        let content2 = fs::read_to_string(&codex_cfg).unwrap();
        assert_eq!(content2.matches(CODEX_MARKER_BEGIN).count(), 1);
        assert!(content2.contains(r"D:\\Custom\\Keeper\\keeper-connect.exe"));
        assert!(content2.contains("[mcp_servers.other]"));

        let bundle = build_windows_client_setup(Some(&install_v2), Some(&home), None);
        let codex_dto = bundle.clients.iter().find(|c| c.key == "codex").unwrap();
        assert!(codex_dto.configured);
        assert!(codex_dto.skill_installed);
        assert!(codex_dto.mcp_configured);
    }

    #[test]
    fn refuses_to_overwrite_customized_skill_or_custom_keeper_mcp_server() {
        let dir = tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let manifest_dir = dir.path().join("data");
        let install_dir = PathBuf::from(r"C:\Program Files\Keeper");

        // Customized SKILL.md must be preserved.
        let claude_skill = home
            .join(".claude")
            .join("skills")
            .join("keeper")
            .join("SKILL.md");
        fs::create_dir_all(claude_skill.parent().unwrap()).unwrap();
        fs::write(&claude_skill, "custom user skill").unwrap();
        let err = install_client_integration_with_overrides(
            "claude",
            Some(&install_dir),
            Some(&home),
            None,
            Some(&manifest_dir),
        )
        .expect_err("must not overwrite customized SKILL.md");
        assert!(matches!(err, ServiceError::Conflict(_)));
        assert_eq!(
            fs::read_to_string(&claude_skill).unwrap(),
            "custom user skill"
        );

        // Customized non-keeper MCP server under key "keeper" must be preserved.
        let cursor_mcp = home.join(".cursor").join("mcp.json");
        fs::create_dir_all(cursor_mcp.parent().unwrap()).unwrap();
        fs::write(
            &cursor_mcp,
            r#"{"mcpServers":{"keeper":{"command":"my-custom-tool.exe","args":[]}}}"#,
        )
        .unwrap();
        let err2 = install_client_integration_with_overrides(
            "cursor",
            Some(&install_dir),
            Some(&home),
            None,
            Some(&manifest_dir),
        )
        .expect_err("must not overwrite custom keeper MCP entry");
        assert!(matches!(err2, ServiceError::Conflict(_)));
        assert!(fs::read_to_string(&cursor_mcp)
            .unwrap()
            .contains("my-custom-tool.exe"));
    }
}
