//! One-time agent edit policy, replay-safe digest verification, root-group
//! rejection (`ErrorCode::ChooseEntryGroup`), `move_into` destination checks,
//! and owner-only password guarantees (`edit_requests.py`).

use std::collections::{BTreeMap, BTreeSet};

use keeper_core::json_guard::{canonical_json_ascii, parse_strict_object, REQUEST_MAX_DEPTH};
use keeper_core::protocol::ErrorCode;
use keeper_core::usage::{EditOperation, EditRequest, PasswordSource};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::activity::{
    entry_label, folder_label, ActivityStore, Attribution, BeginActivity, EditRequestRow,
    FinishActivity,
};
use crate::discovery::DiscoveryGroup;
use crate::error::{PolicyError, PolicyResult};
use crate::grants::{Grant, GrantStore};
use crate::settings::uuid_text;
use crate::workspace::{UnlockedVaultSnapshot, Workspace};

/// Entry-level edit permissions (`edit_requests.py` / `grants.py:ENTRY_EDITS`).
pub const ENTRY_EDITS: [EditOperation; 4] = EditOperation::ENTRY_EDITS;
/// Group-level edit permissions (`edit_requests.py` / `grants.py:GROUP_EDITS`).
pub const GROUP_EDITS: [EditOperation; 6] = EditOperation::GROUP_EDITS;

/// Maximum total active edit requests across all tokens (`edit_requests.py:_MAX_PENDING`).
pub const MAX_PENDING_EDITS: usize = 64;
/// Maximum active edit requests per token (`edit_requests.py:_MAX_PER_TOKEN`).
pub const MAX_EDITS_PER_TOKEN: usize = 8;

/// Persisted status of an edit request in SQLite `edit_requests`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditStatus {
    Pending,
    Applying,
    Dispatched,
    Applied,
    Denied,
    Stale,
    Interrupted,
    Failed,
}

impl EditStatus {
    /// Wire status string returned by `request_edit` / `edit_status`, mapping
    /// internal `dispatched` to `"applying"` (`edit_requests.py:_response`).
    pub const fn wire_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applying | Self::Dispatched => "applying",
            Self::Applied => "applied",
            Self::Denied => "denied",
            Self::Stale => "stale",
            Self::Interrupted => "interrupted",
            Self::Failed => "failed",
        }
    }

    /// Parses a stored SQLite status string.
    pub fn from_db(s: &str) -> PolicyResult<Self> {
        match s {
            "pending" => Ok(Self::Pending),
            "applying" => Ok(Self::Applying),
            "dispatched" => Ok(Self::Dispatched),
            "applied" => Ok(Self::Applied),
            "denied" => Ok(Self::Denied),
            "stale" => Ok(Self::Stale),
            "interrupted" => Ok(Self::Interrupted),
            "failed" => Ok(Self::Failed),
            _ => Err(PolicyError::Activity(format!(
                "unknown edit_requests status: {s}"
            ))),
        }
    }
}

/// Wire response returned by `request_edit` and `edit_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditResponse {
    pub id: Uuid,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
}

/// In-memory view of a pending `edit_requests` row (`edit_requests.py:EditRecord`).
#[derive(Debug, Clone, PartialEq)]
pub struct EditRecord {
    pub token_id: Uuid,
    pub request: EditRequest,
    pub requested: f64,
    pub identity: String,
    pub project: String,
    pub status: String,
    pub token_generation: u64,
    pub context: Option<Attribution>,
}

/// Prepared edit preview and staged mutation values (`edit_requests.py:EditPreview`).
#[derive(Debug, Clone, PartialEq)]
pub struct EditPreview {
    pub record: EditRecord,
    pub vault_name: String,
    pub target_path: Vec<String>,
    pub destination_path: Option<Vec<String>>,
    pub old: Vec<(String, String)>,
    pub new: Vec<(String, String)>,
    pub group_count: usize,
    pub entry_count: usize,
    pub session_seq: u64,
    pub change: String,
    pub values: BTreeMap<String, serde_json::Value>,
}

/// Policy evaluator and lifecycle manager for one-time vault edit requests (`edit_requests.py`).
#[derive(Debug, Clone, Copy, Default)]
pub struct EditPolicy;

impl EditPolicy {
    /// Parses and strictly validates raw JSON into an [`EditRequest`], enforcing
    /// exact per-operation keys and field limits (`edit_requests.py:EditRequest.parse`).
    pub fn parse_request_json(raw: &str) -> PolicyResult<EditRequest> {
        let map = parse_strict_object(raw, REQUEST_MAX_DEPTH).map_err(|err| {
            PolicyError::protocol(
                ErrorCode::InvalidRequest,
                Some(format!("Invalid edit request JSON: {err}")),
            )
        })?;
        let Some(op_str) = map.get("operation").and_then(|v| v.as_str()) else {
            return Err(PolicyError::protocol(
                ErrorCode::InvalidRequest,
                Some("Edit request requires a string 'operation' field.".to_owned()),
            ));
        };
        let mut allowed_keys: BTreeSet<&str> = ["id", "operation", "vault", "fields"].into();
        match op_str {
            "create_entry" => {
                allowed_keys.insert("parent");
                allowed_keys.insert("password_source");
            }
            "update_entry" => {
                allowed_keys.insert("entry");
            }
            "create_group" => {
                allowed_keys.insert("parent");
            }
            "rename_group" => {
                allowed_keys.insert("group");
            }
            "move_entry" => {
                allowed_keys.insert("entry");
                allowed_keys.insert("parent");
            }
            "move_group" => {
                allowed_keys.insert("group");
                allowed_keys.insert("parent");
            }
            "recycle_entry" => {
                allowed_keys.insert("entry");
            }
            "recycle_group" => {
                allowed_keys.insert("group");
            }
            "replace_password" => {
                allowed_keys.insert("entry");
                allowed_keys.insert("password_source");
            }
            _ => {
                return Err(PolicyError::protocol(
                    ErrorCode::InvalidRequest,
                    Some(format!("Unsupported edit operation: {op_str}")),
                ));
            }
        }
        let unexpected: Vec<&str> = map
            .keys()
            .map(String::as_str)
            .filter(|k| !allowed_keys.contains(k))
            .collect();
        if !unexpected.is_empty() {
            return Err(PolicyError::protocol(
                ErrorCode::InvalidRequest,
                Some(format!(
                    "Unexpected edit request field(s) for '{op_str}': {}",
                    unexpected.join(", ")
                )),
            ));
        }

        let req: EditRequest =
            serde_json::from_value(serde_json::Value::Object(map)).map_err(|err| {
                PolicyError::protocol(
                    ErrorCode::InvalidRequest,
                    Some(format!("Invalid edit request payload: {err}")),
                )
            })?;
        req.validate().map_err(|err| {
            PolicyError::protocol(ErrorCode::InvalidRequest, Some(err.to_string()))
        })?;
        Ok(req)
    }

    /// Computes canonical SHA-256 hex digest of `request` for replay detection (`edit_requests.py:284-285`).
    pub fn canonical_digest(request: &EditRequest) -> PolicyResult<(Vec<u8>, String)> {
        request.validate().map_err(|err| {
            PolicyError::protocol(ErrorCode::InvalidRequest, Some(err.to_string()))
        })?;
        let val = serde_json::to_value(request).map_err(|err| {
            PolicyError::protocol(
                ErrorCode::InvalidRequest,
                Some(format!("Failed to serialize edit request: {err}")),
            )
        })?;
        let canonical = canonical_json_ascii(&val).map_err(|err| {
            PolicyError::protocol(
                ErrorCode::InvalidRequest,
                Some(format!("Failed to canonicalize edit request: {err}")),
            )
        })?;
        let mut frame = canonical.into_bytes();
        frame.push(b'\n');
        let digest = hex::encode(Sha256::digest(&frame));
        Ok((frame, digest))
    }

    /// Returns `true` when `request` creates or moves an entry directly into the vault root group.
    pub fn targets_root(workspace: &Workspace, request: &EditRequest) -> bool {
        if !matches!(
            request.operation,
            EditOperation::CreateEntry | EditOperation::MoveEntry
        ) {
            return false;
        }
        let Some(parent_id) = request.parent else {
            return false;
        };
        if let Some(session) = workspace.owner_session(request.vault) {
            return session
                .groups
                .iter()
                .any(|g| g.id == parent_id && g.parent.is_none());
        }
        if let Some(cached) = workspace.discovery.snapshot(request.vault) {
            return cached
                .groups
                .iter()
                .any(|g| g.id == parent_id && g.parent.is_none());
        }
        false
    }

    /// Checks whether `token.scope` permits `request`, including `move_into` on destination `parent`
    /// for `move_entry` and `move_group` (`edit_requests.py:_permitted`).
    pub fn is_permitted(token: &Grant, request: &EditRequest) -> bool {
        let covers = |op: EditOperation, entry: Option<Uuid>, group: Option<Uuid>| -> bool {
            token.scope.iter().any(|scope| {
                scope.vault == request.vault
                    && scope.entry == entry
                    && scope.group == group
                    && scope.edits.contains(&op)
            })
        };

        let allowed = if let Some(entry_id) = request.entry {
            covers(request.operation, Some(entry_id), None)
        } else {
            covers(request.operation, None, request.group.or(request.parent))
        };

        if let Some(parent_id) = request.parent {
            if matches!(
                request.operation,
                EditOperation::MoveEntry | EditOperation::MoveGroup
            ) {
                return allowed && covers(EditOperation::MoveInto, None, Some(parent_id));
            }
        }
        allowed
    }

    /// Evaluates whether `request` qualifies for automatic execution without owner review.
    ///
    /// Enforces `password_source: "owner"` NEVER auto-approves, `!paused`,
    /// `!requires_review(operation)`, and either scoped permission (including `move_into`)
    /// or `auto_approve_unscoped_edits`.
    pub fn is_auto_approvable(workspace: &Workspace, token: &Grant, request: &EditRequest) -> bool {
        if request.password_source == Some(PasswordSource::Owner) {
            return false;
        }
        if workspace.paused || workspace.requires_review(request.operation.as_str()) {
            return false;
        }
        Self::is_permitted(token, request)
            || workspace.token_auto_approval_enabled("auto_approve_unscoped_edits")
    }

    fn edit_title(op: EditOperation) -> &'static str {
        match op {
            EditOperation::CreateEntry => "Create entry",
            EditOperation::UpdateEntry => "Update entry",
            EditOperation::CreateGroup => "Create group",
            EditOperation::RenameGroup => "Rename group",
            EditOperation::MoveEntry => "Move entry",
            EditOperation::MoveGroup => "Move group",
            EditOperation::RecycleEntry => "Recycle entry",
            EditOperation::RecycleGroup => "Recycle group",
            EditOperation::ReplacePassword => "Replace password",
            EditOperation::MoveInto => "Move into group",
        }
    }

    fn row_to_response(row: &EditRequestRow) -> PolicyResult<EditResponse> {
        let id = Uuid::parse_str(&row.id)
            .map_err(|_| PolicyError::Activity(format!("corrupt edit_requests id: {}", row.id)))?;
        let status = EditStatus::from_db(&row.status)?.wire_str().to_owned();
        Ok(EditResponse {
            id,
            status,
            result: row.result.clone(),
        })
    }

    fn row_to_record(row: &EditRequestRow) -> PolicyResult<EditRecord> {
        let payload_bytes = row.payload.as_deref().ok_or_else(|| {
            PolicyError::Activity("pending edit request missing payload blob".to_owned())
        })?;
        let payload_str = std::str::from_utf8(payload_bytes).map_err(|_| {
            PolicyError::Activity("corrupt non-UTF8 edit request payload".to_owned())
        })?;
        let request: EditRequest = serde_json::from_str(payload_str)
            .map_err(|err| PolicyError::Activity(format!("corrupt edit payload: {err}")))?;
        let context = match row.context.as_deref() {
            Some(bytes) if !bytes.is_empty() => {
                let s = std::str::from_utf8(bytes).map_err(|_| {
                    PolicyError::Activity("corrupt edit attribution context".to_owned())
                })?;
                Some(
                    serde_json::from_str::<Attribution>(s)
                        .map_err(|err| PolicyError::Activity(err.to_string()))?,
                )
            }
            _ => None,
        };
        let token_id =
            Uuid::parse_str(&row.token).map_err(|err| PolicyError::Activity(err.to_string()))?;
        let status = EditStatus::from_db(&row.status)?.wire_str().to_owned();
        Ok(EditRecord {
            token_id,
            request,
            requested: row.requested,
            identity: row.identity.clone(),
            project: row.project.clone(),
            status,
            token_generation: row.generation,
            context,
        })
    }

    fn token_is_current(grants: &GrantStore, token: &Grant, now: f64) -> bool {
        let current = grants.get(token.id);
        GrantStore::is_active(current, now)
            && current.is_some_and(|c| c.generation == token.generation)
    }

    /// Marks any pending edits whose token is inactive/wrong-generation or targeting root as `stale`.
    pub fn discard_stale_proposals(
        workspace: &Workspace,
        grants: &GrantStore,
        activity: &ActivityStore,
        now: f64,
    ) -> PolicyResult<()> {
        for row in activity.pending_edit_requests()? {
            let record = Self::row_to_record(&row)?;
            let current = grants.get(record.token_id);
            let valid = GrantStore::is_active(current, now)
                && current.is_some_and(|c| c.generation == record.token_generation)
                && !Self::targets_root(workspace, &record.request);
            if !valid {
                if let Some(tok) = current {
                    let event = Self::begin_event(
                        workspace,
                        activity,
                        tok,
                        &record.request,
                        "Cancel edit",
                        record.context.as_ref(),
                        None,
                        now,
                    )?;
                    activity.transition_edit_request(
                        &uuid_text(record.token_id),
                        &uuid_text(record.request.id),
                        "pending",
                        "stale",
                        None,
                    )?;
                    activity.finish(
                        event,
                        FinishActivity {
                            outcome: "Stale",
                            ..Default::default()
                        },
                    )?;
                } else {
                    activity.transition_edit_request(
                        &uuid_text(record.token_id),
                        &uuid_text(record.request.id),
                        "pending",
                        "stale",
                        None,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Submits an [`EditRequest`], enforcing replay-safe digest verification, root-group rejection,
    /// capacity limits (`64` total / `8` per token), and optional automatic execution.
    #[allow(clippy::too_many_arguments)]
    pub fn submit<F>(
        workspace: &Workspace,
        grants: &mut GrantStore,
        activity: &ActivityStore,
        token: &Grant,
        request: EditRequest,
        context: Option<Attribution>,
        live: bool,
        now: f64,
        apply_fn: Option<F>,
    ) -> PolicyResult<EditResponse>
    where
        F: FnMut(&EditPreview) -> PolicyResult<Option<String>>,
    {
        let mut wrapped = apply_fn.map(|mut f| {
            move |preview: &EditPreview,
                  _ws: &mut &Workspace,
                  _grants: &mut GrantStore,
                  _activity: &ActivityStore,
                  mark_dispatched: &mut (dyn FnMut() -> PolicyResult<()> + Send)| {
                mark_dispatched()?;
                f(preview)
            }
        });
        Self::submit_internal(
            workspace,
            grants,
            activity,
            token,
            request,
            context,
            live,
            now,
            wrapped.as_mut(),
        )
    }

    /// Two-phase variant of [`EditPolicy::submit`] that gives `apply_fn` mutable access to
    /// [`Workspace`] and [`GrantStore`] (for pre-commit credential revision invalidation) and only
    /// transitions `edit_requests.status` to `"dispatched"` when `apply_fn` invokes `mark_dispatched`
    /// after vault staging succeeds (before atomic commit).
    #[allow(clippy::too_many_arguments)]
    pub fn submit_staged<F>(
        workspace: &mut Workspace,
        grants: &mut GrantStore,
        activity: &ActivityStore,
        token: &Grant,
        request: EditRequest,
        context: Option<Attribution>,
        live: bool,
        now: f64,
        mut apply_fn: Option<&mut F>,
    ) -> PolicyResult<EditResponse>
    where
        F: FnMut(
            &EditPreview,
            &mut Workspace,
            &mut GrantStore,
            &ActivityStore,
            &mut (dyn FnMut() -> PolicyResult<()> + Send),
        ) -> PolicyResult<Option<String>>,
    {
        let mut wrapped = apply_fn.as_mut().map(|f| {
            move |preview: &EditPreview,
                  ws: &mut &mut Workspace,
                  grants: &mut GrantStore,
                  activity: &ActivityStore,
                  mark_dispatched: &mut (dyn FnMut() -> PolicyResult<()> + Send)| {
                (*f)(preview, ws, grants, activity, mark_dispatched)
            }
        });
        Self::submit_internal(
            workspace,
            grants,
            activity,
            token,
            request,
            context,
            live,
            now,
            wrapped.as_mut(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_internal<W, F>(
        mut workspace: W,
        grants: &mut GrantStore,
        activity: &ActivityStore,
        token: &Grant,
        request: EditRequest,
        context: Option<Attribution>,
        live: bool,
        now: f64,
        mut apply_fn: Option<&mut F>,
    ) -> PolicyResult<EditResponse>
    where
        W: std::ops::Deref<Target = Workspace>,
        F: FnMut(
            &EditPreview,
            &mut W,
            &mut GrantStore,
            &ActivityStore,
            &mut (dyn FnMut() -> PolicyResult<()> + Send),
        ) -> PolicyResult<Option<String>>,
    {
        let (frame, digest) = Self::canonical_digest(&request)?;
        let attr = context
            .unwrap_or_else(|| token.context.clone())
            .validated()?;
        let attr_bytes = canonical_json_ascii(&serde_json::to_value(&attr).unwrap())?.into_bytes();

        if !Self::token_is_current(grants, token, now) {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("An active, current token is required to submit edit requests.".to_owned()),
            ));
        }
        Self::discard_stale_proposals(&workspace, grants, activity, now)?;

        let token_str = uuid_text(token.id);
        let req_id_str = uuid_text(request.id);
        if let Some(previous) = activity.get_edit_request(&token_str, &req_id_str)? {
            if previous.digest != digest {
                return Err(PolicyError::protocol(
                    ErrorCode::InvalidRequest,
                    Some("Edit request ID was reused with different parameters.".to_owned()),
                ));
            }
            return Self::row_to_response(&previous);
        }

        if Self::targets_root(&workspace, &request) {
            return Err(PolicyError::protocol(ErrorCode::ChooseEntryGroup, None));
        }

        let (total, own) = activity.active_edit_counts(&token_str)?;
        if total >= MAX_PENDING_EDITS || own >= MAX_EDITS_PER_TOKEN {
            return Err(PolicyError::protocol(ErrorCode::Busy, None));
        }

        let event = Self::begin_event(
            &workspace,
            activity,
            token,
            &request,
            "Request edit",
            Some(&attr),
            None,
            now,
        )?;
        if let Err(err) = activity.insert_edit_request(
            &token_str,
            &req_id_str,
            token.generation,
            &digest,
            &frame,
            &attr_bytes,
            now,
            &token.identity,
            &token.project,
        ) {
            let _ = activity.finish(
                event,
                FinishActivity {
                    outcome: "Failed",
                    ..Default::default()
                },
            );
            return Err(err);
        }

        let mut preview: Option<EditPreview> = None;
        if live && Self::is_auto_approvable(&workspace, token, &request) {
            if let Ok(p) = Self::preview(&workspace, activity, token.id, request.id) {
                preview = Some(p);
            }
        }
        activity.finish(
            event,
            FinishActivity {
                outcome: if preview.is_some() {
                    "Submitted"
                } else {
                    "Pending review"
                },
                ..Default::default()
            },
        )?;

        if let (Some(prev), Some(exec)) = (preview, apply_fn.as_mut()) {
            match Self::claim_edit(&workspace, grants, activity, &prev, true, live, now) {
                Ok(claim) => {
                    return Self::execute_claim_staged(
                        &mut workspace,
                        grants,
                        activity,
                        claim,
                        None,
                        *exec,
                        now,
                    );
                }
                Err(_) => {
                    return Self::status(&workspace, grants, activity, token, request.id, now);
                }
            }
        }

        Ok(EditResponse {
            id: request.id,
            status: "pending".to_owned(),
            result: None,
        })
    }

    /// Checks the status of an edit request belonging to `token` (`edit_requests.py:status`).
    pub fn status(
        workspace: &Workspace,
        grants: &GrantStore,
        activity: &ActivityStore,
        token: &Grant,
        request_id: Uuid,
        now: f64,
    ) -> PolicyResult<EditResponse> {
        if !Self::token_is_current(grants, token, now) {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("An active, current token is required to check edit status.".to_owned()),
            ));
        }
        Self::discard_stale_proposals(workspace, grants, activity, now)?;
        let row = activity
            .get_edit_request(&uuid_text(token.id), &uuid_text(request_id))?
            .ok_or_else(|| {
                PolicyError::protocol(
                    ErrorCode::Ineligible,
                    Some("Edit request ID was not found for this token.".to_owned()),
                )
            })?;
        Self::row_to_response(&row)
    }

    /// Lists all active (`pending`, `applying`, `dispatched`) edit records after discarding stale proposals.
    pub fn rows(
        workspace: &Workspace,
        grants: &GrantStore,
        activity: &ActivityStore,
        now: f64,
    ) -> PolicyResult<Vec<EditRecord>> {
        Self::discard_stale_proposals(workspace, grants, activity, now)?;
        let mut out = Vec::new();
        for row in activity.active_edit_requests()? {
            if row.payload.is_some() {
                out.push(Self::row_to_record(&row)?);
            }
        }
        Ok(out)
    }

    /// Builds an [`EditPreview`] for a pending edit request against the unlocked vault snapshot.
    pub fn preview(
        workspace: &Workspace,
        activity: &ActivityStore,
        token_id: Uuid,
        request_id: Uuid,
    ) -> PolicyResult<EditPreview> {
        let record = Self::pending_record(activity, token_id, request_id)?;
        let reg = workspace
            .registry
            .get(record.request.vault)
            .ok_or_else(|| {
                PolicyError::Vault("This request refers to a vault that is unavailable.".to_owned())
            })?;
        let session = workspace.session(record.request.vault).ok_or_else(|| {
            PolicyError::Vault("Unlock the requested vault before reviewing this edit.".to_owned())
        })?;
        build_preview(record, &reg.name, session)
    }

    /// Denies a pending edit request (`edit_requests.py:deny`).
    pub fn deny(
        workspace: &Workspace,
        grants: &GrantStore,
        activity: &ActivityStore,
        token_id: Uuid,
        request_id: Uuid,
        preview: Option<&EditPreview>,
        now: f64,
    ) -> PolicyResult<()> {
        let record = Self::pending_record(activity, token_id, request_id)?;
        let token = grants
            .get(token_id)
            .ok_or_else(|| PolicyError::Vault("The requesting token is unavailable.".to_owned()))?;
        if let Some(prev) = preview {
            if prev.record != record {
                return Err(PolicyError::Vault(
                    "The review belongs to a different edit request.".to_owned(),
                ));
            }
        }
        let event = Self::begin_event(
            workspace,
            activity,
            token,
            &record.request,
            "Deny edit",
            record.context.as_ref(),
            preview,
            now,
        )?;
        activity.transition_edit_request(
            &uuid_text(token_id),
            &uuid_text(request_id),
            "pending",
            "denied",
            None,
        )?;
        activity.finish(
            event,
            FinishActivity {
                outcome: "Denied",
                ..Default::default()
            },
        )
    }

    /// Approves and executes a reviewed [`EditPreview`] (`edit_requests.py:approve`).
    #[allow(clippy::too_many_arguments)]
    pub fn approve<F>(
        workspace: &Workspace,
        grants: &mut GrantStore,
        activity: &ActivityStore,
        preview: &EditPreview,
        owner_password: Option<&str>,
        now: f64,
        mut apply_fn: F,
    ) -> PolicyResult<EditResponse>
    where
        F: FnMut(&EditPreview) -> PolicyResult<Option<String>>,
    {
        Self::approve_internal(
            workspace,
            grants,
            activity,
            preview,
            owner_password,
            now,
            move |prev, _ws, _grants, _activity, mark_dispatched| {
                mark_dispatched()?;
                apply_fn(prev)
            },
        )
    }

    /// Two-phase variant of [`EditPolicy::approve`] that gives `apply_fn` mutable access to
    /// [`Workspace`] and [`GrantStore`] (for pre-commit credential revision invalidation) and only
    /// marks the edit request as `"dispatched"` when `apply_fn` calls `mark_dispatched` after
    /// staging succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn approve_staged<F>(
        workspace: &mut Workspace,
        grants: &mut GrantStore,
        activity: &ActivityStore,
        preview: &EditPreview,
        owner_password: Option<&str>,
        now: f64,
        mut apply_fn: F,
    ) -> PolicyResult<EditResponse>
    where
        F: FnMut(
            &EditPreview,
            &mut Workspace,
            &mut GrantStore,
            &ActivityStore,
            &mut (dyn FnMut() -> PolicyResult<()> + Send),
        ) -> PolicyResult<Option<String>>,
    {
        Self::approve_internal(
            workspace,
            grants,
            activity,
            preview,
            owner_password,
            now,
            move |prev, ws, grants, activity, mark_dispatched| {
                apply_fn(prev, ws, grants, activity, mark_dispatched)
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn approve_internal<W, F>(
        mut workspace: W,
        grants: &mut GrantStore,
        activity: &ActivityStore,
        preview: &EditPreview,
        owner_password: Option<&str>,
        now: f64,
        mut apply_fn: F,
    ) -> PolicyResult<EditResponse>
    where
        W: std::ops::Deref<Target = Workspace>,
        F: FnMut(
            &EditPreview,
            &mut W,
            &mut GrantStore,
            &ActivityStore,
            &mut (dyn FnMut() -> PolicyResult<()> + Send),
        ) -> PolicyResult<Option<String>>,
    {
        if preview.record.request.password_source == Some(PasswordSource::Owner) {
            let pw = owner_password.ok_or_else(|| {
                PolicyError::Vault(
                    "Enter the password to save in Keeper before approving.".to_owned(),
                )
            })?;
            if pw.trim().is_empty() || pw.len() > 4096 {
                return Err(PolicyError::Vault(
                    "Enter the password to save in Keeper before approving.".to_owned(),
                ));
            }
        } else if owner_password.is_some() {
            return Err(PolicyError::Vault(
                "This edit request does not accept a password.".to_owned(),
            ));
        }

        let claim = Self::claim_edit(&workspace, grants, activity, preview, false, true, now)?;
        Self::execute_claim_staged(
            &mut workspace,
            grants,
            activity,
            claim,
            owner_password,
            &mut apply_fn,
            now,
        )
    }

    fn pending_record(
        activity: &ActivityStore,
        token_id: Uuid,
        request_id: Uuid,
    ) -> PolicyResult<EditRecord> {
        let row = activity
            .get_edit_request(&uuid_text(token_id), &uuid_text(request_id))?
            .ok_or_else(|| {
                PolicyError::Vault("This edit request is no longer pending.".to_owned())
            })?;
        if row.status != "pending" {
            return Err(PolicyError::Vault(
                "This edit request is no longer pending.".to_owned(),
            ));
        }
        Self::row_to_record(&row)
    }

    fn claim_edit(
        workspace: &Workspace,
        grants: &GrantStore,
        activity: &ActivityStore,
        preview: &EditPreview,
        automatic: bool,
        live: bool,
        now: f64,
    ) -> PolicyResult<ClaimedEdit> {
        let record = &preview.record;
        let pending = Self::pending_record(activity, record.token_id, record.request.id)?;
        let token = grants.get(record.token_id).cloned();
        let active_token = match token {
            Some(t)
                if GrantStore::is_active(Some(&t), now)
                    && t.generation == pending.token_generation =>
            {
                t
            }
            maybe_tok => {
                if let Some(ref tok) = maybe_tok {
                    let event = Self::begin_event(
                        workspace,
                        activity,
                        tok,
                        &record.request,
                        "Apply edit",
                        record.context.as_ref(),
                        Some(preview),
                        now,
                    )?;
                    activity.transition_edit_request(
                        &uuid_text(record.token_id),
                        &uuid_text(record.request.id),
                        "pending",
                        "stale",
                        None,
                    )?;
                    activity.finish(
                        event,
                        FinishActivity {
                            outcome: "Stale",
                            ..Default::default()
                        },
                    )?;
                }
                return Err(PolicyError::Vault(
                    "The requesting token changed. Ask the agent to submit a fresh request."
                        .to_owned(),
                ));
            }
        };

        if workspace.paused {
            return Err(PolicyError::Vault(
                "Resume agent access before approving this edit.".to_owned(),
            ));
        }
        if automatic
            && (!Self::is_auto_approvable(workspace, &active_token, &record.request) || !live)
        {
            return Err(PolicyError::Vault("The edit requires review.".to_owned()));
        }

        let checked = match Self::preview(workspace, activity, record.token_id, record.request.id) {
            Ok(c) if c == *preview && c.session_seq == preview.session_seq => c,
            _ => {
                let event = Self::begin_event(
                    workspace,
                    activity,
                    &active_token,
                    &record.request,
                    "Apply edit",
                    record.context.as_ref(),
                    Some(preview),
                    now,
                )?;
                activity.transition_edit_request(
                    &uuid_text(record.token_id),
                    &uuid_text(record.request.id),
                    "pending",
                    "stale",
                    None,
                )?;
                activity.finish(
                    event,
                    FinishActivity {
                        outcome: "Stale",
                        ..Default::default()
                    },
                )?;
                return Err(PolicyError::Vault(
                    "The vault changed. Ask the agent to submit a fresh request.".to_owned(),
                ));
            }
        };

        let event = Self::begin_event(
            workspace,
            activity,
            &active_token,
            &record.request,
            "Apply edit",
            record.context.as_ref(),
            Some(&checked),
            now,
        )?;
        activity.authorize(
            event,
            if automatic {
                "Allowed by approved edit scope"
            } else {
                "Approved in edit review"
            },
        )?;
        activity.transition_edit_request(
            &uuid_text(record.token_id),
            &uuid_text(record.request.id),
            "pending",
            "applying",
            None,
        )?;
        Ok(ClaimedEdit {
            checked,
            token: active_token,
            event,
        })
    }

    fn execute_claim_staged<W, F>(
        workspace: &mut W,
        grants: &mut GrantStore,
        activity: &ActivityStore,
        claim: ClaimedEdit,
        owner_password: Option<&str>,
        apply_fn: &mut F,
        now: f64,
    ) -> PolicyResult<EditResponse>
    where
        W: std::ops::Deref<Target = Workspace>,
        F: FnMut(
            &EditPreview,
            &mut W,
            &mut GrantStore,
            &ActivityStore,
            &mut (dyn FnMut() -> PolicyResult<()> + Send),
        ) -> PolicyResult<Option<String>>,
    {
        let mut preview = claim.checked;
        if preview.record.request.password_source == Some(PasswordSource::Owner) {
            if let Some(pw) = owner_password {
                preview.values.insert(
                    "password".to_owned(),
                    serde_json::Value::String(pw.to_owned()),
                );
            }
        }
        let token_str = uuid_text(claim.token.id);
        let req_id_str = uuid_text(preview.record.request.id);

        if workspace.paused || !Self::token_is_current(grants, &claim.token, now) {
            activity.transition_edit_request(&token_str, &req_id_str, "applying", "stale", None)?;
            activity.finish(
                claim.event,
                FinishActivity {
                    outcome: "Stale",
                    ..Default::default()
                },
            )?;
            return Err(PolicyError::VaultChanged);
        }

        let mut marked_dispatched = false;
        let apply_result = {
            let mut mark_dispatched = || -> PolicyResult<()> {
                if marked_dispatched {
                    return Ok(());
                }
                activity.dispatched(claim.event)?;
                activity.transition_edit_request(
                    &token_str,
                    &req_id_str,
                    "applying",
                    "dispatched",
                    None,
                )?;
                marked_dispatched = true;
                Ok(())
            };
            let res = apply_fn(&preview, workspace, grants, activity, &mut mark_dispatched);
            if res.is_ok() {
                mark_dispatched()?;
            }
            res
        };

        match apply_result {
            Ok(created_id) => {
                let result_id = if matches!(
                    preview.record.request.operation,
                    EditOperation::CreateEntry | EditOperation::CreateGroup
                ) {
                    created_id
                } else {
                    None
                };
                activity.transition_edit_request(
                    &token_str,
                    &req_id_str,
                    "dispatched",
                    "applied",
                    result_id.as_deref(),
                )?;
                let mut entry_title = None;
                let mut entry_id = None;
                let mut group_id = None;
                let mut folder = None;
                if preview.record.request.operation == EditOperation::CreateEntry {
                    entry_id = result_id.clone();
                    entry_title = preview
                        .record
                        .request
                        .fields
                        .get("title")
                        .map(|t| entry_label(t));
                } else if preview.record.request.operation == EditOperation::CreateGroup {
                    group_id = result_id.clone();
                    if let (Some(dest), Some(name)) = (
                        preview.destination_path.as_ref(),
                        preview.record.request.fields.get("name"),
                    ) {
                        let mut parts: Vec<&str> =
                            dest.iter().skip(1).map(String::as_str).collect();
                        parts.push(name.as_str());
                        folder = Some(folder_label(parts));
                    }
                }
                activity.finish(
                    claim.event,
                    FinishActivity {
                        outcome: "Succeeded",
                        entry: entry_id.as_deref(),
                        group_id: group_id.as_deref(),
                        folder: folder.as_deref(),
                        entry_title: entry_title.as_deref(),
                        ..Default::default()
                    },
                )?;
                grants.mark_used(claim.token.id, claim.token.generation, now)?;
                Ok(EditResponse {
                    id: preview.record.request.id,
                    status: "applied".to_owned(),
                    result: result_id,
                })
            }
            Err(err) => {
                let from_status = if marked_dispatched {
                    "dispatched"
                } else {
                    "applying"
                };
                let (status, outcome) = if matches!(err, PolicyError::VaultChanged) {
                    ("stale", "Stale")
                } else if marked_dispatched {
                    ("interrupted", "Interrupted · outcome unknown")
                } else {
                    ("failed", "Failed")
                };
                let _ = activity.transition_edit_request(
                    &token_str,
                    &req_id_str,
                    from_status,
                    status,
                    None,
                );
                let _ = activity.finish(
                    claim.event,
                    FinishActivity {
                        outcome,
                        ..Default::default()
                    },
                );
                if status == "interrupted" {
                    Err(PolicyError::Vault(
                        "Could not confirm the edit outcome. Reopen the vault to check it."
                            .to_owned(),
                    ))
                } else {
                    Err(err)
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_event(
        workspace: &Workspace,
        activity: &ActivityStore,
        token: &Grant,
        request: &EditRequest,
        label_prefix: &str,
        context: Option<&Attribution>,
        preview: Option<&EditPreview>,
        now: f64,
    ) -> PolicyResult<i64> {
        let req_id_str = uuid_text(request.id);
        let mut scope = vec![format!("Edit request {req_id_str}")];
        if let Some(gid) = request.group {
            scope.push(format!("Group {}", uuid_text(gid)));
        }
        if let Some(pid) = request.parent {
            scope.push(format!("Destination group {}", uuid_text(pid)));
        }
        if !request.fields.is_empty() {
            let names: Vec<&str> = request.fields.keys().map(String::as_str).collect();
            scope.push(format!("Fields {}", names.join(", ")));
        }
        if let Some(ps) = request.password_source {
            let ps_str = match ps {
                PasswordSource::Generate => "generate",
                PasswordSource::Owner => "owner",
            };
            scope.push(format!("Password source {ps_str}"));
        }
        let scope_str = scope.join(" · ");
        let vault_name = preview.map(|p| p.vault_name.clone()).or_else(|| {
            workspace
                .registry
                .get(request.vault)
                .map(|r| r.name.clone())
        });

        let mut folder = None;
        let mut title = None;
        let mut destination = None;
        let mut group_id = request.group.or(if request.entry.is_none() {
            request.parent
        } else {
            None
        });
        if let Some(prev) = preview {
            let (f, t, d) = reviewed_target(prev);
            folder = Some(f);
            title = t;
            destination = d;
            if let (Some(eid), Some(session)) =
                (request.entry, workspace.owner_session(request.vault))
            {
                if let Some(entry_row) = session.entries.iter().find(|e| e.id == eid) {
                    group_id = Some(entry_row.group);
                }
            }
        }

        let action_title = format!("{label_prefix} · {}", Self::edit_title(request.operation));
        let token_str = uuid_text(token.id);
        let vault_id_str = uuid_text(request.vault);
        let entry_str = request.entry.map(uuid_text);
        let group_str = group_id.map(uuid_text);

        activity.begin_at(
            BeginActivity {
                uid: token.uid,
                os_sid: token.os_sid.as_deref(),
                context: context.unwrap_or(&token.context),
                action: &action_title,
                destination: destination.as_deref(),
                entry: entry_str.as_deref(),
                vault: vault_name.as_deref(),
                vault_id: Some(&vault_id_str),
                token: Some(&token_str),
                agent: Some(&token.identity),
                project: Some(&token.project),
                scope: Some(&scope_str),
                folder: folder.as_deref(),
                entry_title: title.as_deref(),
                group_id: group_str.as_deref(),
                edit_request_id: Some(&req_id_str),
                workflow_id: None,
                workflow_step: None,
            },
            now,
        )
    }
}

struct ClaimedEdit {
    checked: EditPreview,
    token: Grant,
    event: i64,
}

fn reviewed_target(preview: &EditPreview) -> (String, Option<String>, Option<String>) {
    let req = &preview.record.request;
    let mut destination = None;
    let mut parts: Vec<&str> = Vec::new();
    if let Some(ref dest) = preview.destination_path {
        parts = dest.iter().skip(1).map(String::as_str).collect();
        if matches!(
            req.operation,
            EditOperation::RecycleEntry | EditOperation::RecycleGroup
        ) && parts.is_empty()
        {
            parts = dest.iter().map(String::as_str).collect();
        }
        destination = Some(folder_label(parts.iter().copied()));
    }
    if req.entry.is_some() {
        let len = preview.target_path.len();
        let folder_parts = if len > 2 {
            &preview.target_path[1..len - 1]
        } else {
            &[]
        };
        let title = preview
            .target_path
            .last()
            .map(|t| entry_label(t))
            .unwrap_or_else(|| entry_label(""));
        return (folder_label(folder_parts), Some(title), destination);
    }
    if req.group.is_some() {
        let folder_parts = if preview.target_path.len() > 1 {
            &preview.target_path[1..]
        } else {
            &[]
        };
        return (folder_label(folder_parts), None, destination);
    }
    (folder_label(parts), None, destination)
}

fn unique_group(groups: &[DiscoveryGroup], id: Uuid) -> PolicyResult<&DiscoveryGroup> {
    let matches: Vec<_> = groups.iter().filter(|g| g.id == id).collect();
    if matches.len() != 1 {
        return Err(PolicyError::Vault(
            "The exact entry or group is unavailable in this vault.".to_owned(),
        ));
    }
    Ok(matches[0])
}

fn group_path(
    groups: &[DiscoveryGroup],
    mut id: Option<Uuid>,
) -> PolicyResult<(Vec<String>, BTreeSet<Uuid>)> {
    let mut path = Vec::new();
    let mut visited = BTreeSet::new();
    while let Some(gid) = id {
        let row = unique_group(groups, gid)?;
        if !visited.insert(gid) {
            return Err(PolicyError::Vault(
                "The vault contains an invalid group hierarchy.".to_owned(),
            ));
        }
        path.push(row.name.clone());
        id = row.parent;
    }
    path.reverse();
    Ok((path, visited))
}

fn subtree_counts(session: &UnlockedVaultSnapshot, id: Uuid) -> PolicyResult<(usize, usize)> {
    let mut children: BTreeMap<Option<Uuid>, Vec<Uuid>> = BTreeMap::new();
    for g in &session.groups {
        children.entry(g.parent).or_default().push(g.id);
    }
    let mut stack = vec![id];
    let mut visited = BTreeSet::new();
    while let Some(curr) = stack.pop() {
        if !visited.insert(curr) {
            return Err(PolicyError::Vault(
                "The vault contains an invalid group hierarchy.".to_owned(),
            ));
        }
        if let Some(kids) = children.get(&Some(curr)) {
            stack.extend(kids);
        }
    }
    let entry_count = session
        .entries
        .iter()
        .filter(|e| visited.contains(&e.group))
        .count();
    Ok((visited.len(), entry_count))
}

fn build_preview(
    record: EditRecord,
    vault_name: &str,
    session: &UnlockedVaultSnapshot,
) -> PolicyResult<EditPreview> {
    let req = &record.request;
    if matches!(
        req.operation,
        EditOperation::CreateEntry | EditOperation::MoveEntry
    ) && req.parent.is_some_and(|pid| {
        session
            .groups
            .iter()
            .any(|g| g.id == pid && g.parent.is_none())
    }) {
        return Err(PolicyError::Vault(
            "Choose a named group for the entry. Agents cannot place entries at the vault root."
                .to_owned(),
        ));
    }

    let mut old = Vec::new();
    let mut target_path = Vec::new();
    let mut group_count = 0usize;
    let mut entry_count = 0usize;
    let mut destination_path = None;
    let mut ancestors = BTreeSet::new();

    if let Some(pid) = req.parent {
        let (dest, anc) = group_path(&session.groups, Some(pid))?;
        destination_path = Some(dest);
        ancestors = anc;
    }

    let matched_entry = if let Some(eid) = req.entry {
        let matches: Vec<_> = session.entries.iter().filter(|e| e.id == eid).collect();
        if matches.len() != 1 {
            return Err(PolicyError::Vault(
                "The exact entry or group is unavailable in this vault.".to_owned(),
            ));
        }
        let entry = matches[0];
        let (mut src, _) = group_path(&session.groups, Some(entry.group))?;
        src.push(entry.title.clone());
        target_path = src;
        entry_count = 1;
        for field in req.fields.keys() {
            let val = match field.as_str() {
                "title" => entry.title.clone(),
                "username" => entry.username.clone(),
                "url" => entry.url.clone(),
                _ => String::new(),
            };
            old.push((field.clone(), val));
        }
        Some(entry)
    } else {
        None
    };

    let matched_group = if let Some(gid) = req.group {
        let group = unique_group(&session.groups, gid)?;
        if group.parent.is_none() {
            return Err(PolicyError::Vault(
                "This operation cannot change the vault root group.".to_owned(),
            ));
        }
        let (path, _) = group_path(&session.groups, Some(gid))?;
        target_path = path;
        let (gc, ec) = subtree_counts(session, gid)?;
        group_count = gc;
        entry_count = ec;
        for field in req.fields.keys() {
            let val = if field == "name" {
                group.name.clone()
            } else {
                String::new()
            };
            old.push((field.clone(), val));
        }
        if ancestors.contains(&gid) {
            return Err(PolicyError::Vault(
                "The destination must be outside the group being moved.".to_owned(),
            ));
        }
        Some(group)
    } else {
        None
    };

    let mut new: Vec<(String, String)> = req
        .fields
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut values = BTreeMap::new();
    let change: String;

    match req.operation {
        EditOperation::CreateEntry => {
            new = ["title", "username", "url", "notes"]
                .into_iter()
                .map(|f| (f.to_owned(), req.fields.get(f).cloned().unwrap_or_default()))
                .collect();
            change = "put_entry".to_owned();
            values.insert(
                "parent".to_owned(),
                serde_json::json!(req.parent.map(uuid_text)),
            );
            values.insert("entry".to_owned(), serde_json::Value::Null);
            values.insert(
                "title".to_owned(),
                serde_json::json!(req.fields.get("title").cloned().unwrap_or_default()),
            );
            values.insert(
                "username".to_owned(),
                serde_json::json!(req.fields.get("username").cloned().unwrap_or_default()),
            );
            values.insert(
                "url".to_owned(),
                serde_json::json!(req.fields.get("url").cloned().unwrap_or_default()),
            );
            values.insert("password".to_owned(), serde_json::Value::Null);
            values.insert(
                "generate_password".to_owned(),
                serde_json::json!(req.password_source == Some(PasswordSource::Generate)),
            );
            values.insert("require_group".to_owned(), serde_json::json!(true));
            if let Some(notes) = req.fields.get("notes") {
                values.insert("notes".to_owned(), serde_json::json!(notes));
            }
        }
        EditOperation::CreateGroup => {
            change = "put_group".to_owned();
            values.insert(
                "parent".to_owned(),
                serde_json::json!(req.parent.map(uuid_text)),
            );
            values.insert("group".to_owned(), serde_json::Value::Null);
            values.insert(
                "name".to_owned(),
                serde_json::json!(req.fields.get("name").cloned().unwrap_or_default()),
            );
        }
        EditOperation::UpdateEntry | EditOperation::MoveEntry | EditOperation::ReplacePassword => {
            let entry = matched_entry.unwrap();
            change = "put_entry".to_owned();
            values.insert(
                "parent".to_owned(),
                serde_json::json!(uuid_text(req.parent.unwrap_or(entry.group))),
            );
            values.insert(
                "entry".to_owned(),
                serde_json::json!(req.entry.map(uuid_text)),
            );
            values.insert("password".to_owned(), serde_json::Value::Null);
            values.insert(
                "generate_password".to_owned(),
                serde_json::json!(req.password_source == Some(PasswordSource::Generate)),
            );
            values.insert(
                "title".to_owned(),
                serde_json::json!(req.fields.get("title").unwrap_or(&entry.title)),
            );
            values.insert(
                "username".to_owned(),
                serde_json::json!(req.fields.get("username").unwrap_or(&entry.username)),
            );
            values.insert(
                "url".to_owned(),
                serde_json::json!(req.fields.get("url").unwrap_or(&entry.url)),
            );
            if let Some(notes) = req.fields.get("notes") {
                values.insert("notes".to_owned(), serde_json::json!(notes));
            }
            if req.operation == EditOperation::MoveEntry {
                values.insert("require_group".to_owned(), serde_json::json!(true));
            }
        }
        EditOperation::RenameGroup | EditOperation::MoveGroup => {
            let group = matched_group.unwrap();
            change = "put_group".to_owned();
            values.insert(
                "parent".to_owned(),
                serde_json::json!(req.parent.or(group.parent).map(uuid_text)),
            );
            values.insert(
                "group".to_owned(),
                serde_json::json!(req.group.map(uuid_text)),
            );
            values.insert(
                "name".to_owned(),
                serde_json::json!(req.fields.get("name").unwrap_or(&group.name)),
            );
        }
        EditOperation::RecycleEntry | EditOperation::RecycleGroup => {
            if let Some(ref rb) = session.recycle_bin {
                if !rb.enabled {
                    return Err(PolicyError::Vault(
                        "Enable the vault’s recycle bin before approving removal.".to_owned(),
                    ));
                }
                destination_path = Some(rb.path.clone());
            } else {
                destination_path = Some(vec!["Recycle Bin".to_owned()]);
            }
            if let Some(eid) = req.entry {
                change = "remove_entry".to_owned();
                values.insert("entry".to_owned(), serde_json::json!(uuid_text(eid)));
            } else if let Some(gid) = req.group {
                change = "remove_group".to_owned();
                values.insert("group".to_owned(), serde_json::json!(uuid_text(gid)));
            } else {
                return Err(PolicyError::Vault("missing recycle target".to_owned()));
            }
        }
        EditOperation::MoveInto => {
            return Err(PolicyError::protocol(ErrorCode::InvalidRequest, None));
        }
    }

    Ok(EditPreview {
        record,
        vault_name: vault_name.to_owned(),
        target_path,
        destination_path,
        old,
        new,
        group_count,
        entry_count,
        session_seq: session.session_seq,
        change,
        values,
    })
}
