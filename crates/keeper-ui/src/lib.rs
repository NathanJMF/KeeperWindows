//! UI-agnostic `WorkspaceService` facade, DTOs, and review security validation bridging
//! the Rust backend crates to the Tauri v2 desktop shell (`src-tauri`) and frontend (`ui/`).

pub mod security;
pub mod service;

pub use security::{
    is_allowed_navigation_url, require_mouse_decisions, ActiveReviewRequest, ReviewDecisionInput,
    ReviewDecisionKind, ReviewKind, ReviewModalGuard, ReviewSecurityError, SecretInput,
    ValidatedReviewDecision, STRICT_CSP,
};
pub use service::{
    AccessSettingsDto, ActivityFilter, ActivityRow, AgentClientSnippetDto, AgentStatusDto,
    ClipboardCopyReceipt, CredentialActionSummary, EditFieldDiffDto, EditSummaryDto, EntryDetail,
    EntryRow, ExtensionSummaryDto, GrantRow, GrantStatus, GroupNode, MockWorkspaceService,
    PendingReviewItem, PermissionDiffDto, ReviewCandidateDto, ReviewDecisionOutcome,
    ReviewPermissionDetailDto, ReviewResourceDto, ScopeRow, ServiceError, SettingsUpdateDto,
    ToggleOptionMeta, UsageSummaryDto, VaultSummary, WorkspaceService, DEFAULT_TOKEN_LIFESPAN_DAYS,
    MAX_DAYS_SETTING, MIN_DAYS_SETTING, PASSWORD_CLIPBOARD_TTL_SECS, TOKEN_DANGER_KEYS,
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
