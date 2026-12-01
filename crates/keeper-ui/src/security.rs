//! Rust-side security controls for review popups and WebView navigation boundaries.
//!
//! Mirrors Linux Keeper's `require_mouse_decisions` and `ReviewPopups` guards on the Rust side
//! of the Tauri IPC boundary so synthetic keyboard events, stale modal replays, or duplicate
//! request submissions cannot approve or deny sensitive agent requests.

use std::collections::{HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

/// Strict Content Security Policy applied to the Tauri v2 WebView2 host.
pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'";

/// Maximum number of recently decided request IDs retained for replay/duplicate protection.
const MAX_DECIDED_HISTORY: usize = 4096;

/// Classification of a pending owner review request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewKind {
    AccessRequest,
    PermissionChange,
    ExtensionRequest,
    EditRequest,
    UsageApproval,
}

/// Normalized owner decision accepted by [`require_mouse_decisions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecisionKind {
    Approve,
    Deny,
    ResumeAndApprove,
}

impl ReviewDecisionKind {
    /// Parse a non-empty decision string into a validated variant.
    pub fn parse(raw: &str) -> Result<Self, ReviewSecurityError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ReviewSecurityError::EmptyDecision);
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "approve" => Ok(Self::Approve),
            "deny" => Ok(Self::Deny),
            "resume_and_approve" => Ok(Self::ResumeAndApprove),
            _ => Err(ReviewSecurityError::InvalidDecision(trimmed.to_string())),
        }
    }
}

/// Wrapper for secret input transferred across IPC so buffers are zeroized on drop.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct SecretInput(String);

impl SecretInput {
    /// Create a new secret input wrapper.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Borrow the secret string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretInput {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretInput([REDACTED])")
    }
}

/// IPC payload submitted by the frontend when the owner clicks Approve or Deny in a review modal.
#[derive(Debug, Clone, Deserialize)]
pub struct ReviewDecisionInput {
    pub request_id: String,
    pub decision: String,
    pub pointer_origin: bool,
    pub is_trusted: bool,
    pub pointer_type: String,
    #[serde(default)]
    pub button: Option<u16>,
    #[serde(default)]
    pub selected_resource_ids: Vec<String>,
    #[serde(default)]
    pub owner_password: Option<SecretInput>,
}

/// Currently active modal state tracked by the Rust service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveReviewRequest {
    pub request_id: String,
    pub kind: ReviewKind,
    pub opened_at_ms: i64,
    pub expires_at_ms: Option<i64>,
}

/// Verified review decision returned after passing all mouse-only and anti-replay checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedReviewDecision {
    pub request_id: String,
    pub kind: ReviewKind,
    pub decision: ReviewDecisionKind,
    pub selected_resource_ids: Vec<String>,
    pub validated_at_ms: i64,
}

/// Security rejection reasons returned when a review modal decision fails validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReviewSecurityError {
    #[error("Desktop session is locked; review decisions are suspended.")]
    DesktopLocked,
    #[error("No review modal is currently active.")]
    NoActiveModal,
    #[error("Review request ID cannot be empty.")]
    EmptyRequestId,
    #[error("Review request `{0}` has already been decided.")]
    DuplicateRequestId(String),
    #[error("Stale review request `{received}`; active modal is `{active}`.")]
    StaleRequestId { active: String, received: String },
    #[error("Review request `{0}` expired before a decision was submitted.")]
    ExpiredRequest(String),
    #[error("Review decision rejected: browser event is not trusted (synthetic event blocked).")]
    UntrustedEvent,
    #[error("Review decision rejected: pointer-origin interaction is required (got `{0}`).")]
    NonPointerOrigin(String),
    #[error("Review decision rejected: primary pointer button required (got button {0}).")]
    NonPrimaryButton(u16),
    #[error("Review decision cannot be empty.")]
    EmptyDecision,
    #[error("Unsupported review decision `{0}`.")]
    InvalidDecision(String),
}

/// Tracks the single active review modal and prevents duplicate or stale decision replay.
#[derive(Debug, Default)]
pub struct ReviewModalGuard {
    active: Option<ActiveReviewRequest>,
    decided_ids: HashSet<String>,
    decided_order: VecDeque<String>,
    desktop_locked: bool,
}

impl ReviewModalGuard {
    /// Create a fresh modal guard.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the currently open modal request, if any.
    pub fn active(&self) -> Option<&ActiveReviewRequest> {
        self.active.as_ref()
    }

    /// Return whether a request ID was already decided.
    pub fn is_decided(&self, request_id: &str) -> bool {
        self.decided_ids.contains(request_id)
    }

    /// Update desktop lock state; locking immediately closes any active review modal.
    pub fn set_desktop_locked(&mut self, locked: bool) {
        self.desktop_locked = locked;
        if locked {
            self.active = None;
        }
    }

    /// Open (or re-focus) the active review modal for `request_id`.
    pub fn open_modal(
        &mut self,
        request_id: impl Into<String>,
        kind: ReviewKind,
        opened_at_ms: i64,
        expires_at_ms: Option<i64>,
    ) -> Result<&ActiveReviewRequest, ReviewSecurityError> {
        if self.desktop_locked {
            return Err(ReviewSecurityError::DesktopLocked);
        }
        let request_id = request_id.into();
        let trimmed = request_id.trim();
        if trimmed.is_empty() {
            return Err(ReviewSecurityError::EmptyRequestId);
        }
        if self.decided_ids.contains(trimmed) {
            return Err(ReviewSecurityError::DuplicateRequestId(trimmed.to_string()));
        }
        if let Some(exp) = expires_at_ms {
            if opened_at_ms > exp {
                return Err(ReviewSecurityError::ExpiredRequest(trimmed.to_string()));
            }
        }
        self.active = Some(ActiveReviewRequest {
            request_id: trimmed.to_string(),
            kind,
            opened_at_ms,
            expires_at_ms,
        });
        Ok(self.active.as_ref().expect("active review just set"))
    }

    /// Close the active modal without recording a decision.
    pub fn close_modal(&mut self) {
        self.active = None;
    }

    fn record_decided(&mut self, request_id: String) {
        if self.decided_ids.insert(request_id.clone()) {
            self.decided_order.push_back(request_id);
            while self.decided_order.len() > MAX_DECIDED_HISTORY {
                if let Some(oldest) = self.decided_order.pop_front() {
                    self.decided_ids.remove(&oldest);
                }
            }
        }
    }
}

/// Validate a review modal decision against active modal state, replay history, and pointer provenance.
///
/// Enforces:
/// 1. Desktop is unlocked and an active modal is open.
/// 2. `request_id` is non-empty, not previously decided (duplicate), matches the active modal (not stale),
///    and has not expired.
/// 3. `input.is_trusted` and `input.pointer_origin` are both true, `pointer_type` is strictly
///    `"mouse"` (rejecting `"keyboard"`, `"pen"`, and `"touch"`), and any supplied pointer `button`
///    is primary (`0`).
/// 4. `input.decision` is non-empty and parses as a valid decision variant.
pub fn require_mouse_decisions(
    guard: &mut ReviewModalGuard,
    input: &ReviewDecisionInput,
    now_ms: i64,
) -> Result<ValidatedReviewDecision, ReviewSecurityError> {
    if guard.desktop_locked {
        return Err(ReviewSecurityError::DesktopLocked);
    }

    let request_id = input.request_id.trim();
    if request_id.is_empty() {
        return Err(ReviewSecurityError::EmptyRequestId);
    }

    if guard.decided_ids.contains(request_id) {
        return Err(ReviewSecurityError::DuplicateRequestId(
            request_id.to_string(),
        ));
    }

    let active = guard
        .active
        .as_ref()
        .ok_or(ReviewSecurityError::NoActiveModal)?;

    if active.request_id != request_id {
        return Err(ReviewSecurityError::StaleRequestId {
            active: active.request_id.clone(),
            received: request_id.to_string(),
        });
    }

    if let Some(expires_at_ms) = active.expires_at_ms {
        if now_ms > expires_at_ms {
            guard.active = None;
            return Err(ReviewSecurityError::ExpiredRequest(request_id.to_string()));
        }
    }

    if !input.is_trusted {
        return Err(ReviewSecurityError::UntrustedEvent);
    }

    let pointer_type = input.pointer_type.trim().to_ascii_lowercase();
    if !input.pointer_origin || pointer_type != "mouse" {
        let reported = if pointer_type.is_empty() {
            "empty".to_string()
        } else {
            pointer_type
        };
        return Err(ReviewSecurityError::NonPointerOrigin(reported));
    }

    if let Some(button) = input.button {
        if button != 0 {
            return Err(ReviewSecurityError::NonPrimaryButton(button));
        }
    }

    let decision = ReviewDecisionKind::parse(&input.decision)?;
    let kind = active.kind;
    let selected_resource_ids = input
        .selected_resource_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    guard.active = None;
    guard.record_decided(request_id.to_string());

    Ok(ValidatedReviewDecision {
        request_id: request_id.to_string(),
        kind,
        decision,
        selected_resource_ids,
        validated_at_ms: now_ms,
    })
}

/// Restrict WebView navigation strictly to bundled Tauri origins (or Vite dev localhost in debug builds).
pub fn is_allowed_navigation_url(raw_url: &str, allow_dev_localhost: bool) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lowered = trimmed.to_ascii_lowercase();
    if lowered.starts_with("tauri://localhost/")
        || lowered == "tauri://localhost"
        || lowered.starts_with("https://tauri.localhost/")
        || lowered == "https://tauri.localhost"
        || lowered.starts_with("http://tauri.localhost/")
        || lowered == "http://tauri.localhost"
    {
        return true;
    }
    if allow_dev_localhost
        && (lowered.starts_with("http://localhost:1420/")
            || lowered == "http://localhost:1420"
            || lowered.starts_with("http://127.0.0.1:1420/")
            || lowered == "http://127.0.0.1:1420")
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_mouse_input(request_id: &str, decision: &str) -> ReviewDecisionInput {
        ReviewDecisionInput {
            request_id: request_id.to_string(),
            decision: decision.to_string(),
            pointer_origin: true,
            is_trusted: true,
            pointer_type: "mouse".to_string(),
            button: Some(0),
            selected_resource_ids: vec!["entry-1".to_string()],
            owner_password: None,
        }
    }

    #[test]
    fn accepts_valid_mouse_decision_and_blocks_duplicate_replay() {
        let mut guard = ReviewModalGuard::new();
        guard
            .open_modal("req-100", ReviewKind::AccessRequest, 1_000, Some(61_000))
            .unwrap();

        let validated =
            require_mouse_decisions(&mut guard, &valid_mouse_input("req-100", "approve"), 2_000)
                .expect("valid mouse decision must pass");
        assert_eq!(validated.request_id, "req-100");
        assert_eq!(validated.decision, ReviewDecisionKind::Approve);
        assert!(guard.active().is_none());
        assert!(guard.is_decided("req-100"));

        let replay =
            require_mouse_decisions(&mut guard, &valid_mouse_input("req-100", "approve"), 2_100);
        assert_eq!(
            replay,
            Err(ReviewSecurityError::DuplicateRequestId(
                "req-100".to_string()
            ))
        );
    }

    #[test]
    fn rejects_inactive_modal_and_stale_request_ids() {
        let mut guard = ReviewModalGuard::new();
        let no_modal =
            require_mouse_decisions(&mut guard, &valid_mouse_input("req-1", "deny"), 1_000);
        assert_eq!(no_modal, Err(ReviewSecurityError::NoActiveModal));

        guard
            .open_modal("req-2", ReviewKind::UsageApproval, 1_000, Some(61_000))
            .unwrap();
        let stale =
            require_mouse_decisions(&mut guard, &valid_mouse_input("req-1", "approve"), 2_000);
        assert_eq!(
            stale,
            Err(ReviewSecurityError::StaleRequestId {
                active: "req-2".to_string(),
                received: "req-1".to_string(),
            })
        );
    }

    #[test]
    fn rejects_non_pointer_untrusted_empty_decision_and_non_primary_button() {
        let mut guard = ReviewModalGuard::new();
        guard
            .open_modal("req-3", ReviewKind::EditRequest, 1_000, None)
            .unwrap();

        let mut untrusted = valid_mouse_input("req-3", "approve");
        untrusted.is_trusted = false;
        assert_eq!(
            require_mouse_decisions(&mut guard, &untrusted, 1_100),
            Err(ReviewSecurityError::UntrustedEvent)
        );

        let mut keyboard_origin = valid_mouse_input("req-3", "approve");
        keyboard_origin.pointer_origin = false;
        keyboard_origin.pointer_type = String::new();
        assert_eq!(
            require_mouse_decisions(&mut guard, &keyboard_origin, 1_100),
            Err(ReviewSecurityError::NonPointerOrigin("empty".to_string()))
        );

        let mut keyboard_type = valid_mouse_input("req-3", "approve");
        keyboard_type.pointer_type = "keyboard".to_string();
        assert_eq!(
            require_mouse_decisions(&mut guard, &keyboard_type, 1_100),
            Err(ReviewSecurityError::NonPointerOrigin(
                "keyboard".to_string()
            ))
        );

        let mut pen_type = valid_mouse_input("req-3", "approve");
        pen_type.pointer_type = "pen".to_string();
        assert_eq!(
            require_mouse_decisions(&mut guard, &pen_type, 1_100),
            Err(ReviewSecurityError::NonPointerOrigin("pen".to_string()))
        );

        let mut touch_type = valid_mouse_input("req-3", "approve");
        touch_type.pointer_type = "touch".to_string();
        assert_eq!(
            require_mouse_decisions(&mut guard, &touch_type, 1_100),
            Err(ReviewSecurityError::NonPointerOrigin("touch".to_string()))
        );

        let mut right_click = valid_mouse_input("req-3", "approve");
        right_click.button = Some(2);
        assert_eq!(
            require_mouse_decisions(&mut guard, &right_click, 1_100),
            Err(ReviewSecurityError::NonPrimaryButton(2))
        );

        let empty_decision = valid_mouse_input("req-3", "   ");
        assert_eq!(
            require_mouse_decisions(&mut guard, &empty_decision, 1_100),
            Err(ReviewSecurityError::EmptyDecision)
        );

        // Modal must still be active after rejected attempts.
        assert!(guard.active().is_some());
    }

    #[test]
    fn rejects_expired_and_desktop_locked_modals() {
        let mut guard = ReviewModalGuard::new();
        guard
            .open_modal("req-4", ReviewKind::UsageApproval, 1_000, Some(5_000))
            .unwrap();

        let expired =
            require_mouse_decisions(&mut guard, &valid_mouse_input("req-4", "approve"), 5_001);
        assert_eq!(
            expired,
            Err(ReviewSecurityError::ExpiredRequest("req-4".to_string()))
        );
        assert!(guard.active().is_none());

        guard
            .open_modal("req-5", ReviewKind::AccessRequest, 6_000, None)
            .unwrap();
        guard.set_desktop_locked(true);
        assert!(guard.active().is_none());
        assert_eq!(
            require_mouse_decisions(&mut guard, &valid_mouse_input("req-5", "deny"), 6_100),
            Err(ReviewSecurityError::DesktopLocked)
        );
    }

    #[test]
    fn navigation_allowlist_blocks_external_urls_and_script_schemes() {
        assert!(is_allowed_navigation_url(
            "tauri://localhost/index.html",
            false
        ));
        assert!(is_allowed_navigation_url(
            "https://tauri.localhost/index.html?mode=review",
            false
        ));
        assert!(is_allowed_navigation_url(
            "http://localhost:1420/index.html",
            true
        ));
        assert!(!is_allowed_navigation_url(
            "http://localhost:1420/index.html",
            false
        ));
        assert!(!is_allowed_navigation_url("https://example.com", true));
        assert!(!is_allowed_navigation_url("javascript:alert(1)", true));
        assert!(!is_allowed_navigation_url(
            "file:///C:/Windows/win.ini",
            true
        ));
        assert!(!is_allowed_navigation_url("data:text/html,<script>", true));
    }
}
