//! Access settings, scoped grant lifecycle, edit requests, discovery catalog, approval queue,
//! workspace registry, and SQLite audit store.

pub mod activity;
pub mod discovery;
pub mod edits;
pub mod error;
pub mod grants;
pub mod settings;
pub mod workspace;

pub use activity::{
    entry_label, entry_target_labels, folder_label, now_unix_secs, ActivityQueryFilter,
    ActivityRow, ActivityStore, Attribution, BeginActivity, ClaimOutcome, EditRequestRow,
    EntryLabelRef, FinishActivity, RecoverySummary, WriteReceiptRecord, WRITE_RECEIPTS_PER_TOKEN,
};
pub use discovery::{
    Approval, ApprovalOutcome, ApprovalQueue, DiscoveryCatalog, DiscoveryEntry, DiscoveryGroup,
    DiscoveryResponse, DiscoverySource, DiscoveryVault, DiscoveryVaultInput, VaultCatalogSnapshot,
    APPROVAL_TIMEOUT_DURATION, DEFAULT_APPROVAL_CAPACITY,
};
pub use edits::{
    EditPolicy, EditPreview, EditRecord, EditResponse, EditStatus, ENTRY_EDITS, GROUP_EDITS,
    MAX_EDITS_PER_TOKEN, MAX_PENDING_EDITS,
};
pub use error::{PolicyError, PolicyResult};
pub use grants::{
    verifier, AutoApprovalTarget, ChangeMode, ChangeStatus, Choice, EnrollRequest,
    ExtensionDecisionResult, ExtensionRequest, ExtensionStatus, Grant, GrantStatus, GrantStore,
    Item, PermissionChange, ReleaseResult, Scope, CREDENTIAL_USES, MAX_ITEMS, MAX_PENDING,
};
pub use settings::{
    normalize_review_actions, write_private_bytes, write_private_json, AccessMode, AccessSettings,
    AccessStore, ActionType, BrowserForm, DesktopNotifications, DesktopNotificationsStore,
    GuestAutoApprovalKey, IntoGuestAutoApprovalKey, IntoReviewActionKey, IntoScopedAutoApprovalKey,
    ReviewActionKey, SavedAction, ScopedAutoApprovalKey, VaultPolicy, CREDENTIAL_REVIEW_ACTIONS,
    DEFAULT_RETENTION_DAYS, DEFAULT_TOKEN_LIFESPAN_DAYS, GUEST_AUTO_APPROVAL_OPTIONS,
    MAX_RETENTION_DAYS, MAX_TOKEN_LIFESPAN_DAYS, MIN_TOKEN_LIFESPAN_DAYS, REVIEW_ACTIONS,
    SCOPED_AUTO_APPROVAL_OPTIONS, TOKEN_AUTO_APPROVAL_OPTIONS,
};
pub use workspace::{
    group_location, ordered_groups, Binding, RecycleBinInfo, Registration, UnlockedEntrySnapshot,
    UnlockedVaultSnapshot, VaultTarget, Workspace, WorkspaceRegistry, CREDENTIAL_REVISION_PREFIX,
};

/// Crate identifier for policy storage.
pub const POLICY_CRATE_NAME: &str = "keeper-policy";

#[cfg(test)]
mod tests {
    use super::POLICY_CRATE_NAME;

    #[test]
    fn policy_crate_smoke() {
        assert_eq!(POLICY_CRATE_NAME, "keeper-policy");
    }
}
