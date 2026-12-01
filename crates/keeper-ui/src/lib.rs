//! UI-agnostic [`WorkspaceService`] facade, DTOs, live backend service, Windows client setup,
//! installation metadata/updates, and review security validation bridging the Rust backend crates
//! to the Tauri v2 desktop shell (`src-tauri`) and frontend (`ui/`).

pub mod live;
pub mod security;
pub mod service;
pub mod setup;
pub mod updates;

pub use live::{
    bind_default_transport_server, spawn_session_lock_watcher, start_broker_server,
    start_broker_server_with_listener, start_mcp_connect_bridge,
    start_mcp_connect_bridge_with_paths, LiveVaultMode, LiveWorkspaceConfig, LiveWorkspaceService,
    RunningBrokerServer, RunningMcpRunner, SessionWatcherHandle,
};
pub use security::{
    is_allowed_navigation_url, require_mouse_decisions, ActiveReviewRequest, ReviewDecisionInput,
    ReviewDecisionKind, ReviewKind, ReviewModalGuard, ReviewSecurityError, SecretInput,
    ValidatedReviewDecision, STRICT_CSP,
};
pub use service::{
    AccessSettingsDto, ActivityFilter, ActivityRow, AgentClientSnippetDto, AgentStatusDto,
    ClientIntegrationInstallResult, ClipboardCopyReceipt, CreateEntryInput, CreateGroupInput,
    CredentialActionSummary, EditFieldDiffDto, EditSummaryDto, EntryDetail, EntryRow,
    ExtensionSummaryDto, GrantRow, GrantStatus, GroupNode, MockWorkspaceService, PendingReviewItem,
    PermissionDiffDto, ReviewCandidateDto, ReviewDecisionOutcome, ReviewPermissionDetailDto,
    ReviewResourceDto, ScopeRow, ServiceError, SettingsUpdateDto, ToggleOptionMeta,
    UpdateEntryInput, UsageSummaryDto, VaultSummary, WorkspaceService, DEFAULT_TOKEN_LIFESPAN_DAYS,
    MAX_DAYS_SETTING, MIN_DAYS_SETTING, PASSWORD_CLIPBOARD_TTL_SECS, TOKEN_DANGER_KEYS,
};
pub use setup::{
    build_windows_client_setup, client_integration_snippet, expand_windows_path_vars,
    install_client_integration, install_client_integration_with_overrides,
    render_codex_toml_snippet, render_mcp_json_snippet, render_vscode_mcp_json_snippet,
    resolve_client_setup_paths, resolve_windows_install_dir, ClientIntegrationSnippet,
    ClientSetupBundle, ClientSetupPaths, DEFAULT_WINDOWS_INSTALL_DIR, DEFAULT_WINDOWS_SKILL_PATH,
    EMBEDDED_KEEPER_SKILL_MD,
};
pub use updates::{
    download_and_launch_msi_update, evaluate_update_non_destructive, fetch_latest_release_advisory,
    load_or_init_installation, parse_github_release_advisory, parse_sha256sums_for_asset,
    save_installation, validate_trusted_update_url, verify_msi_payload, InstallMethod,
    InstallationMetadata, ReleaseAdvisory, UpdateApplyOutcome, UpdateChannel, UpdateCheckOutcome,
    UpdateError, UpdateStatus, DEFAULT_RELEASES_API_URL, DEFAULT_RELEASE_FEED_URL,
    DEFAULT_UPSTREAM_REPO, INSTALLATION_METADATA_FILENAME, INSTALLATION_SCHEMA_VERSION,
};

/// Crate identifier for the UI workspace service facade.
pub const UI_CRATE_NAME: &str = "keeper-ui";

#[cfg(test)]
mod tests {
    use super::UI_CRATE_NAME;

    #[test]
    fn ui_crate_smoke() {
        assert_eq!(UI_CRATE_NAME, "keeper-ui");
    }
}
