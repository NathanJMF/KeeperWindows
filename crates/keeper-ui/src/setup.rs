//! Windows client setup and configuration snippet generator for Keeper MCP and isolated CLI agents.
//!
//! Produces exact installation-anchored commands referencing `keeper-connect.exe` and
//! `keeper-agent.exe` without placeholder paths for Claude Code, Codex, Cursor, VS Code,
//! and T3 Code.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::service::AgentClientSnippetDto;

/// Default MSI/WiX installation directory on Windows (`[ProgramFiles64Folder]\Keeper`).
pub const DEFAULT_WINDOWS_INSTALL_DIR: &str = r"C:\Program Files\Keeper";

/// Default user-facing Keeper skill markdown file location on Windows.
pub const DEFAULT_WINDOWS_SKILL_PATH: &str = r"%USERPROFILE%\Documents\Skills\Keeper\SKILL.md";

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
    pub key: String,
    pub label: String,
    pub skill_path: String,
    pub config_path: Option<String>,
    pub config_format: String,
    pub config_snippet: String,
    pub mcp_command: String,
    pub agent_cli_command: String,
    pub installed: bool,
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
        let rendered = dir.to_string_lossy().trim_end_matches(['\\', '/']).to_owned();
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

/// Resolves exact concrete paths to `keeper-connect.exe`, `keeper-agent.exe`, and `SKILL.md`.
pub fn resolve_client_setup_paths(override_install_dir: Option<&Path>) -> ClientSetupPaths {
    let install_dir = resolve_windows_install_dir(override_install_dir);
    let keeper_connect_exe = join_windows_binary(&install_dir, "keeper-connect.exe");
    let keeper_agent_exe = join_windows_binary(&install_dir, "keeper-agent.exe");
    ClientSetupPaths {
        install_dir,
        keeper_connect_exe,
        keeper_agent_exe,
        skill_path: DEFAULT_WINDOWS_SKILL_PATH.to_owned(),
    }
}

/// Generates standard `"mcpServers"` JSON snippet (Claude Code, Cursor, T3 Code).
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
            keeper_connect_exe.replace('\\', "\\\\").replace('"', "\\\"")
        )
    });
    format!("[mcp_servers.keeper]\ncommand = {quoted}\nargs = []")
}

/// Generates the full client setup bundle for Claude Code, Codex, Cursor, VS Code, and T3 Code.
pub fn build_windows_client_setup(
    override_install_dir: Option<&Path>,
    user_profile_override: Option<&Path>,
    appdata_override: Option<&Path>,
) -> ClientSetupBundle {
    let paths = resolve_client_setup_paths(override_install_dir);
    let mcp_json_snippet = render_mcp_json_snippet(&paths.keeper_connect_exe);
    let codex_toml_snippet = render_codex_toml_snippet(&paths.keeper_connect_exe);
    let vscode_mcp_json_snippet = render_vscode_mcp_json_snippet(&paths.keeper_connect_exe);

    let env_profile = user_profile_override.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let env_appdata = appdata_override.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("APPDATA")
            .or_else(|| std::env::var_os("XDG_CONFIG_HOME"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    let clients = vec![
        AgentClientSnippetDto {
            key: "claude".to_owned(),
            label: "Claude Code".to_owned(),
            skill_path: r"%USERPROFILE%\.claude\skills\keeper\SKILL.md".to_owned(),
            mcp_path: Some(r"%USERPROFILE%\.claude.json".to_owned()),
            installed: detect_client_installed(
                "claude",
                env_profile.as_deref(),
                env_appdata.as_deref(),
            ),
        },
        AgentClientSnippetDto {
            key: "codex".to_owned(),
            label: "Codex".to_owned(),
            skill_path: r"%USERPROFILE%\.codex\skills\keeper\SKILL.md".to_owned(),
            mcp_path: Some(r"%USERPROFILE%\.codex\config.toml".to_owned()),
            installed: detect_client_installed(
                "codex",
                env_profile.as_deref(),
                env_appdata.as_deref(),
            ),
        },
        AgentClientSnippetDto {
            key: "cursor".to_owned(),
            label: "Cursor".to_owned(),
            skill_path: r"%USERPROFILE%\.cursor\skills\keeper\SKILL.md".to_owned(),
            mcp_path: Some(r"%USERPROFILE%\.cursor\mcp.json".to_owned()),
            installed: detect_client_installed(
                "cursor",
                env_profile.as_deref(),
                env_appdata.as_deref(),
            ),
        },
        AgentClientSnippetDto {
            key: "vscode".to_owned(),
            label: "VS Code".to_owned(),
            skill_path: r"%USERPROFILE%\.copilot\skills\keeper\SKILL.md".to_owned(),
            mcp_path: Some(r"%APPDATA%\Code\User\mcp.json".to_owned()),
            installed: detect_client_installed(
                "vscode",
                env_profile.as_deref(),
                env_appdata.as_deref(),
            ),
        },
        AgentClientSnippetDto {
            key: "t3code".to_owned(),
            label: "T3 Code".to_owned(),
            skill_path: r"%USERPROFILE%\.t3\skills\keeper\SKILL.md".to_owned(),
            mcp_path: Some(r"%USERPROFILE%\.t3\mcp.json".to_owned()),
            installed: detect_client_installed(
                "t3code",
                env_profile.as_deref(),
                env_appdata.as_deref(),
            ),
        },
    ];

    ClientSetupBundle {
        paths,
        mcp_json_snippet,
        codex_toml_snippet,
        vscode_mcp_json_snippet,
        clients,
    }
}

/// Returns a complete snippet card (including client-specific format & `keeper-agent.exe` path)
/// for one of `"claude"`, `"codex"`, `"cursor"`, `"vscode"`, or `"t3code"`.
pub fn client_integration_snippet(
    bundle: &ClientSetupBundle,
    client_key: &str,
) -> Option<ClientIntegrationSnippet> {
    let dto = bundle.clients.iter().find(|c| c.key == client_key)?;
    let (config_format, config_snippet) = match client_key {
        "codex" => ("toml", bundle.codex_toml_snippet.clone()),
        "vscode" => ("json", bundle.vscode_mcp_json_snippet.clone()),
        _ => ("json", bundle.mcp_json_snippet.clone()),
    };
    Some(ClientIntegrationSnippet {
        key: dto.key.clone(),
        label: dto.label.clone(),
        skill_path: dto.skill_path.clone(),
        config_path: dto.mcp_path.clone(),
        config_format: config_format.to_owned(),
        config_snippet,
        mcp_command: bundle.paths.keeper_connect_exe.clone(),
        agent_cli_command: bundle.paths.keeper_agent_exe.clone(),
        installed: dto.installed,
    })
}

fn detect_client_installed(
    key: &str,
    user_profile: Option<&Path>,
    appdata: Option<&Path>,
) -> bool {
    match key {
        "claude" => user_profile
            .map(|h| h.join(".claude").exists() || h.join(".claude.json").exists())
            .unwrap_or(false),
        "codex" => user_profile.map(|h| h.join(".codex").exists()).unwrap_or(false),
        "cursor" => user_profile
            .map(|h| h.join(".cursor").exists())
            .unwrap_or(false),
        "vscode" => {
            appdata.map(|a| a.join("Code").exists()).unwrap_or(false)
                || user_profile
                    .map(|h| h.join(".vscode").exists() || h.join(".copilot").exists())
                    .unwrap_or(false)
        }
        "t3code" => user_profile.map(|h| h.join(".t3").exists()).unwrap_or(false),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generates_all_five_windows_clients_without_placeholder_paths() {
        let bundle = build_windows_client_setup(None, None, None);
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
            vec!["claude", "codex", "cursor", "vscode", "t3code"]
        );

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
    }

    #[test]
    fn detects_installed_clients_from_profile_and_appdata() {
        let dir = tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let appdata = dir.path().join("appdata");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(home.join(".cursor")).unwrap();
        std::fs::create_dir_all(appdata.join("Code")).unwrap();

        let custom_install = PathBuf::from(r"D:\Apps\Keeper");
        let bundle =
            build_windows_client_setup(Some(&custom_install), Some(&home), Some(&appdata));
        assert_eq!(
            bundle.paths.keeper_connect_exe,
            r"D:\Apps\Keeper\keeper-connect.exe"
        );
        assert_eq!(
            bundle.paths.keeper_agent_exe,
            r"D:\Apps\Keeper\keeper-agent.exe"
        );

        let installed_keys: Vec<(&str, bool)> = bundle
            .clients
            .iter()
            .map(|c| (c.key.as_str(), c.installed))
            .collect();
        assert_eq!(
            installed_keys,
            vec![
                ("claude", true),
                ("codex", false),
                ("cursor", true),
                ("vscode", true),
                ("t3code", false),
            ]
        );
    }
}
