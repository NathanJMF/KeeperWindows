//! Persistent owner-approved grants (`tokens.json`), additive scope merging,
//! `revocation_generation` tracking, TOFU TLS/SSH pin preservation, expiration,
//! lifespan extension, entry release, and auto-approval evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::ErrorCode;
use keeper_core::usage::{
    validate_credential_permissions, CredentialUse, EditOperation, EditRequest, MAX_ORIGINS,
};
use keeper_core::ScopedAutoApprovalKey;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::activity::{
    entry_target_labels, folder_label, now_unix_secs, ActivityStore, Attribution, BeginActivity,
    EntryLabelRef, FinishActivity,
};
use crate::error::{PolicyError, PolicyResult};
use crate::settings::{
    read_strict_json_file, uuid_text, validate_action_id, validate_label, write_private_json,
    ActionType, MAX_TOKEN_LIFESPAN_DAYS, MIN_TOKEN_LIFESPAN_DAYS,
};
use crate::workspace::{group_location, Workspace};

/// Maximum number of permission items in a single grant (`grants.py:MAX_ITEMS`).
pub const MAX_ITEMS: usize = 32;
/// Maximum total pending enrollments, permission changes, and extension requests (`grants.py:MAX_PENDING`).
pub const MAX_PENDING: usize = 64;

/// All 9 credential use keys and owner labels (`grants.py:CREDENTIAL_USES`).
pub const CREDENTIAL_USES: [CredentialUse; 9] = CredentialUse::ALL;
/// Entry edit permissions (`grants.py:ENTRY_EDITS`).
pub const ENTRY_EDITS: [EditOperation; 4] = EditOperation::ENTRY_EDITS;
/// Group edit permissions (`grants.py:GROUP_EDITS`).
pub const GROUP_EDITS: [EditOperation; 6] = EditOperation::GROUP_EDITS;

/// Lifecycle state of a [`Grant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    #[default]
    Pending,
    Active,
    Disabled,
    Expired,
    Removed,
    Denied,
}

impl GrantStatus {
    /// Returns `true` for live states (`pending`, `active`, `disabled`).
    pub const fn is_live(&self) -> bool {
        matches!(self, Self::Pending | Self::Active | Self::Disabled)
    }

    /// Capitalized audit outcome string matching `grants.py:transition`.
    pub const fn audit_outcome(&self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Active => "Active",
            Self::Disabled => "Disabled",
            Self::Expired => "Expired",
            Self::Removed => "Removed",
            Self::Denied => "Denied",
        }
    }
}

/// Mode for permission change requests (`grants.py:_request_change`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeMode {
    #[default]
    Replace,
    Add,
}

/// Lifecycle state of a [`PermissionChange`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeStatus {
    #[default]
    Pending,
    Active,
    Denied,
}

/// Lifecycle state of an [`ExtensionRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionStatus {
    #[default]
    Pending,
    Active,
    Denied,
}

/// Computes the SHA-256 verifier digest for a 64-char lowercase hex token credential (`grants.py:verifier`).
pub fn verifier(credential: &str) -> PolicyResult<String> {
    if !is_lower_sha256_hex(credential) {
        return Err(PolicyError::protocol(
            ErrorCode::Ineligible,
            Some("Invalid token credential.".to_owned()),
        ));
    }
    let raw = hex::decode(credential).map_err(|_| {
        PolicyError::protocol(
            ErrorCode::Ineligible,
            Some("Invalid token credential.".to_owned()),
        )
    })?;
    Ok(hex::encode(Sha256::digest(&raw)))
}

fn is_lower_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Requested permission item inside a [`Grant`] or [`PermissionChange`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Item {
    #[serde(default)]
    pub vault: Option<Uuid>,
    #[serde(default)]
    pub entry: Option<Uuid>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub metadata: bool,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub username: bool,
    #[serde(default)]
    pub url: bool,
    #[serde(default)]
    pub notes: bool,
    #[serde(default)]
    pub group: Option<Uuid>,
    #[serde(default)]
    pub edits: Vec<EditOperation>,
    #[serde(default)]
    pub uses: Vec<CredentialUse>,
    #[serde(default)]
    pub origins: Vec<String>,
}

impl Item {
    /// Validates and canonicalizes an [`Item`] matching `grants.py:Item.parse` and `__post_init__`.
    pub fn validated(mut self) -> PolicyResult<Self> {
        let target_count = usize::from(self.entry.is_some())
            + usize::from(self.label.is_some())
            + usize::from(self.group.is_some());
        if target_count != 1 {
            return Err(PolicyError::Validation(
                "Grant item must target exactly one of entry, label, or group.".to_owned(),
            ));
        }
        if self.vault.is_none() && (self.entry.is_some() || self.group.is_some()) {
            return Err(PolicyError::Validation(
                "Entry or group target requires a vault UUID.".to_owned(),
            ));
        }
        if let Some(ref lbl) = self.label {
            validate_label(lbl, 160)?;
        }
        if let Some(ref act) = self.action {
            validate_action_id(act)?;
        }
        if (self.username || self.url || self.notes) && !self.metadata {
            return Err(PolicyError::Validation(
                "Optional entry metadata fields require metadata permission.".to_owned(),
            ));
        }
        if self.group.is_some() && (self.metadata || self.action.is_some()) {
            return Err(PolicyError::Validation(
                "Group items cannot hold entry metadata or action permissions.".to_owned(),
            ));
        }
        self.edits = validate_edit_list(&self.edits, self.group.is_some())?;
        let (uses, origins) =
            validate_credential_permissions(&self.uses, &self.origins, self.group.is_some())?;
        self.uses = uses;
        self.origins = origins;

        if !self.metadata && self.action.is_none() && self.edits.is_empty() && self.uses.is_empty()
        {
            return Err(PolicyError::Validation(
                "Grant item must request at least one permission.".to_owned(),
            ));
        }
        Ok(self)
    }

    /// Validates an incoming incremental `mode: "add"` item before merging with an existing grant's
    /// scope. Defers companion-use invariants (such as `https_body` requiring `https`/`https_results`
    /// and `ssh_sudo` requiring `ssh_exec`) and missing-origins checks until after merge so adding
    /// `https_body` or `ssh_sudo` onto an existing entry grant succeeds seamlessly.
    pub fn validated_for_add(mut self) -> PolicyResult<Self> {
        let target_count = usize::from(self.entry.is_some())
            + usize::from(self.label.is_some())
            + usize::from(self.group.is_some());
        if target_count != 1 {
            return Err(PolicyError::Validation(
                "Grant item must target exactly one of entry, label, or group.".to_owned(),
            ));
        }
        if self.vault.is_none() && (self.entry.is_some() || self.group.is_some()) {
            return Err(PolicyError::Validation(
                "Entry or group target requires a vault UUID.".to_owned(),
            ));
        }
        if let Some(ref lbl) = self.label {
            validate_label(lbl, 160)?;
        }
        if let Some(ref act) = self.action {
            validate_action_id(act)?;
        }
        if (self.username || self.url || self.notes) && !self.metadata {
            return Err(PolicyError::Validation(
                "Optional entry metadata fields require metadata permission.".to_owned(),
            ));
        }
        if self.group.is_some() && (self.metadata || self.action.is_some()) {
            return Err(PolicyError::Validation(
                "Group items cannot hold entry metadata or action permissions.".to_owned(),
            ));
        }
        self.edits = validate_edit_list(&self.edits, self.group.is_some())?;

        let mut use_set = BTreeSet::new();
        for u in &self.uses {
            if !use_set.insert(*u) {
                return Err(PolicyError::Validation(
                    "duplicate credential use in grant item".to_owned(),
                ));
            }
        }
        if self.group.is_some() && (!use_set.is_empty() || !self.origins.is_empty()) {
            return Err(PolicyError::Validation(
                "Credential use permissions belong to individual entries.".to_owned(),
            ));
        }
        if self.origins.len() > MAX_ORIGINS {
            return Err(PolicyError::Validation(
                "Choose at most 16 approved destinations.".to_owned(),
            ));
        }
        let mut normalized_origins = BTreeSet::new();
        for raw_origin in &self.origins {
            let dest =
                Destination::parse_origin(raw_origin, &[Scheme::Https, Scheme::Ssh, Scheme::Tcp])
                    .map_err(|_| {
                    PolicyError::Validation(format!("Invalid approved destination: {raw_origin}"))
                })?;
            if !normalized_origins.insert(dest.url()) {
                return Err(PolicyError::Validation(
                    "Approved destinations must be unique.".to_owned(),
                ));
            }
        }
        self.uses = use_set.into_iter().collect();
        self.origins = normalized_origins.into_iter().collect();

        if !self.metadata
            && self.action.is_none()
            && self.edits.is_empty()
            && self.uses.is_empty()
            && self.origins.is_empty()
        {
            return Err(PolicyError::Validation(
                "Grant item must request at least one permission.".to_owned(),
            ));
        }
        Ok(self)
    }
}

fn validate_edit_list(edits: &[EditOperation], is_group: bool) -> PolicyResult<Vec<EditOperation>> {
    let mut set = BTreeSet::new();
    for op in edits {
        let ok = if is_group {
            op.is_group_edit()
        } else {
            op.is_entry_edit()
        };
        if !ok {
            return Err(PolicyError::Validation(
                "Edit operation is incompatible with item target type.".to_owned(),
            ));
        }
        if !set.insert(*op) {
            return Err(PolicyError::Validation(
                "Duplicate edit operation in item.".to_owned(),
            ));
        }
    }
    Ok(set.into_iter().collect())
}

fn validate_origin_pins(
    pins: &[(String, String)],
    origins: &[String],
    uses: &[CredentialUse],
    use_revision: Option<&str>,
    required_uses: &[CredentialUse],
    required_scheme: Option<&str>,
    error_message: &str,
) -> PolicyResult<Vec<(String, String)>> {
    if pins.len() > MAX_ORIGINS {
        return Err(PolicyError::Validation(error_message.to_owned()));
    }
    if !pins.is_empty()
        && (!uses.iter().any(|u| required_uses.contains(u)) || use_revision.is_none())
    {
        return Err(PolicyError::Validation(error_message.to_owned()));
    }
    let mut seen_origins = BTreeSet::new();
    let mut normalized = Vec::with_capacity(pins.len());
    for (origin, fp) in pins {
        if !origins.iter().any(|o| o == origin)
            || required_scheme.is_some_and(|scheme| !origin.starts_with(&format!("{scheme}://")))
            || !is_lower_sha256_hex(fp)
            || !seen_origins.insert(origin.clone())
        {
            return Err(PolicyError::Validation(error_message.to_owned()));
        }
        normalized.push((origin.clone(), fp.clone()));
    }
    normalized.sort();
    Ok(normalized)
}

/// Concrete owner-approved permission scope inside an active [`Grant`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Scope {
    pub vault: Uuid,
    #[serde(default)]
    pub entry: Option<Uuid>,
    #[serde(default)]
    pub metadata: bool,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub username: bool,
    #[serde(default)]
    pub url: bool,
    #[serde(default)]
    pub notes: bool,
    #[serde(default)]
    pub group: Option<Uuid>,
    #[serde(default)]
    pub edits: Vec<EditOperation>,
    #[serde(default)]
    pub uses: Vec<CredentialUse>,
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(default)]
    pub use_revision: Option<String>,
    #[serde(default)]
    pub result_certificates: Vec<(String, String)>,
    #[serde(default)]
    pub ssh_host_keys: Vec<(String, String)>,
}

impl Scope {
    /// Validates all scope invariants, pins, and normalizations (`grants.py:Scope.__post_init__`).
    pub fn validated(mut self) -> PolicyResult<Self> {
        if let Some(ref rev) = self.use_revision {
            if !is_lower_sha256_hex(rev) || self.uses.is_empty() {
                return Err(PolicyError::Validation(
                    "Invalid credential-use approval revision.".to_owned(),
                ));
            }
        }
        if (self.username || self.url || self.notes) && !self.metadata {
            return Err(PolicyError::Validation(
                "Optional metadata fields require metadata permission.".to_owned(),
            ));
        }
        self.edits = validate_edit_list(&self.edits, self.group.is_some())?;
        let (uses, origins) =
            validate_credential_permissions(&self.uses, &self.origins, self.group.is_some())?;
        self.uses = uses;
        self.origins = origins;
        self.result_certificates = validate_origin_pins(
            &self.result_certificates,
            &self.origins,
            &self.uses,
            self.use_revision.as_deref(),
            &[CredentialUse::Https, CredentialUse::HttpsResults],
            None,
            "Invalid owner-approved result certificates.",
        )?;
        self.ssh_host_keys = validate_origin_pins(
            &self.ssh_host_keys,
            &self.origins,
            &self.uses,
            self.use_revision.as_deref(),
            &[CredentialUse::SshExec, CredentialUse::SshSftp],
            Some("ssh"),
            "Invalid owner-approved SSH host keys.",
        )?;
        Ok(self)
    }

    /// Human-readable audit description matching `grants.py:Scope.audit_summary`.
    pub fn audit_summary(&self) -> String {
        let mut ops = Vec::new();
        if self.metadata {
            ops.push("metadata".to_owned());
        }
        if self.username {
            ops.push("username".to_owned());
        }
        if self.url {
            ops.push("url".to_owned());
        }
        if self.notes {
            ops.push("Entry Notes".to_owned());
        }
        if let Some(ref act) = self.action {
            ops.push(format!("action {act}"));
        }
        for edit in &self.edits {
            ops.push(edit.as_str().to_owned());
        }
        for u in &self.uses {
            ops.push(u.owner_label().to_owned());
        }
        if !self.origins.is_empty() {
            ops.push(format!("approved destinations {}", self.origins.join("; ")));
        }
        let resource = match self.group {
            Some(gid) => format!("group {}", uuid_text(gid)),
            None => self
                .entry
                .map(uuid_text)
                .unwrap_or_else(|| "None".to_owned()),
        };
        format!(
            "{}/{} ({})",
            uuid_text(self.vault),
            resource,
            ops.join(", ")
        )
    }

    fn without_revision_key(&self) -> ScopeNoRevisionKey<'_> {
        ScopeNoRevisionKey {
            vault: self.vault,
            entry: self.entry,
            metadata: self.metadata,
            action: self.action.as_deref(),
            group: self.group,
            username: self.username,
            url: self.url,
            notes: self.notes,
            edits: &self.edits,
            uses: &self.uses,
            origins: &self.origins,
        }
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ScopeNoRevisionKey<'a> {
    vault: Uuid,
    entry: Option<Uuid>,
    metadata: bool,
    action: Option<&'a str>,
    group: Option<Uuid>,
    username: bool,
    url: bool,
    notes: bool,
    edits: &'a [EditOperation],
    uses: &'a [CredentialUse],
    origins: &'a [String],
}

/// Candidate vault match for an [`Item`] during owner review or auto-approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub scope: Scope,
    pub vault_name: String,
    pub path: Vec<String>,
    pub destination: Option<String>,
    pub kind: Option<ActionType>,
    pub username: Option<String>,
    pub url: Option<String>,
}

/// Pending or decided permission change on an active [`Grant`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PermissionChange {
    pub id: Uuid,
    pub requested: f64,
    pub context: Attribution,
    pub items: Vec<Item>,
    #[serde(default)]
    pub status: ChangeStatus,
    #[serde(default)]
    pub mode: ChangeMode,
    #[serde(default)]
    pub submitted_items: Option<Vec<Item>>,
}

/// Pending or decided lifespan extension request on an active [`Grant`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtensionRequest {
    pub id: Uuid,
    pub requested: f64,
    pub context: Attribution,
    pub days: u32,
    #[serde(default)]
    pub status: ExtensionStatus,
}

impl ExtensionRequest {
    /// Validates lifespan extension bounds (`1..=365`).
    pub fn validated(self) -> PolicyResult<Self> {
        if !(MIN_TOKEN_LIFESPAN_DAYS..=MAX_TOKEN_LIFESPAN_DAYS).contains(&self.days) {
            return Err(PolicyError::Validation(
                "Invalid extension duration.".to_owned(),
            ));
        }
        Ok(self)
    }
}

/// Persistent agent grant record stored in `tokens.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    pub id: Uuid,
    pub verifier: String,
    pub uid: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_sid: Option<String>,
    pub requested: f64,
    pub identity: String,
    pub project: String,
    pub context: Attribution,
    pub items: Vec<Item>,
    #[serde(default)]
    pub status: GrantStatus,
    #[serde(default)]
    pub scope: Vec<Scope>,
    #[serde(default)]
    pub last_used: Option<f64>,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub revocation_generation: u64,
    #[serde(default)]
    pub change: Option<PermissionChange>,
    #[serde(default)]
    pub superseded_changes: Vec<Uuid>,
    #[serde(default)]
    pub released_entries: Vec<(Uuid, Uuid)>,
    #[serde(default)]
    pub workflow: Option<(Uuid, String)>,
    #[serde(default)]
    pub expires_at: Option<f64>,
    #[serde(default)]
    pub extension: Option<ExtensionRequest>,
}

#[derive(Deserialize)]
struct RawGrantHelper {
    id: Uuid,
    verifier: String,
    uid: i64,
    #[serde(default)]
    os_sid: Option<String>,
    requested: f64,
    identity: String,
    project: String,
    context: Attribution,
    items: Vec<Item>,
    #[serde(default)]
    status: GrantStatus,
    #[serde(default)]
    scope: Vec<Scope>,
    #[serde(default)]
    last_used: Option<f64>,
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    revocation_generation: Option<u64>,
    #[serde(default)]
    change: Option<PermissionChange>,
    #[serde(default)]
    superseded_changes: Vec<Uuid>,
    #[serde(default)]
    released_entries: Vec<(Uuid, Uuid)>,
    #[serde(default)]
    workflow: Option<(Uuid, String)>,
    #[serde(default)]
    expires_at: Option<f64>,
    #[serde(default)]
    extension: Option<ExtensionRequest>,
}

fn deserialize_grants<'de, D>(deserializer: D) -> Result<Vec<Grant>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw_list = Vec::<RawGrantHelper>::deserialize(deserializer)?;
    Ok(raw_list
        .into_iter()
        .map(|r| Grant {
            id: r.id,
            verifier: r.verifier,
            uid: r.uid,
            os_sid: r.os_sid,
            requested: r.requested,
            identity: r.identity,
            project: r.project,
            context: r.context,
            items: r.items,
            status: r.status,
            scope: r.scope,
            last_used: r.last_used,
            generation: r.generation,
            revocation_generation: r.revocation_generation.unwrap_or(r.generation),
            change: r.change,
            superseded_changes: r.superseded_changes,
            released_entries: r.released_entries,
            workflow: r.workflow,
            expires_at: r.expires_at,
            extension: r.extension,
        })
        .collect())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokensFile {
    version: u32,
    #[serde(deserialize_with = "deserialize_grants")]
    grants: Vec<Grant>,
}

#[derive(Debug, Clone, Serialize)]
struct TokensFileOut<'a> {
    version: u32,
    grants: Vec<&'a Grant>,
}

impl Grant {
    /// Returns the active pending permission change, if any.
    pub fn pending_change(&self) -> Option<&PermissionChange> {
        self.change
            .as_ref()
            .filter(|c| c.status == ChangeStatus::Pending)
    }

    /// Returns the active pending extension request, if any.
    pub fn pending_extension(&self) -> Option<&ExtensionRequest> {
        self.extension
            .as_ref()
            .filter(|e| e.status == ExtensionStatus::Pending)
    }

    /// Validates grant expiration, workflow restriction, items, scopes, and extension bounds.
    pub fn validated(mut self) -> PolicyResult<Self> {
        if let Some(exp) = self.expires_at {
            if !exp.is_finite() {
                return Err(PolicyError::Validation(
                    "Invalid token expiration.".to_owned(),
                ));
            }
        }
        if let Some((_, ref digest)) = self.workflow {
            if !is_lower_sha256_hex(digest) {
                return Err(PolicyError::Validation(
                    "Invalid workflow token restriction.".to_owned(),
                ));
            }
        }
        let mut items = Vec::with_capacity(self.items.len());
        for item in self.items.drain(..) {
            items.push(item.validated()?);
        }
        self.items = items;

        let mut scope = Vec::with_capacity(self.scope.len());
        for sc in self.scope.drain(..) {
            scope.push(sc.validated()?);
        }
        self.scope = scope;

        if let Some(mut ch) = self.change.take() {
            let mut ch_items = Vec::with_capacity(ch.items.len());
            for item in ch.items.drain(..) {
                ch_items.push(item.validated()?);
            }
            ch.items = ch_items;
            if let Some(mut sub) = ch.submitted_items.take() {
                let mut valid_sub = Vec::with_capacity(sub.len());
                for item in sub.drain(..) {
                    valid_sub.push(item.validated()?);
                }
                ch.submitted_items = Some(valid_sub);
            }
            self.change = Some(ch);
        }
        if let Some(ext) = self.extension.take() {
            self.extension = Some(ext.validated()?);
        }
        Ok(self)
    }
}

/// Request payload for `request_access` (`grants.py:enroll`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub items: Vec<Item>,
    #[serde(default)]
    pub identity: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub change_id: Option<Uuid>,
    #[serde(default)]
    pub mode: ChangeMode,
}

/// Result returned by [`GrantStore::release_entry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseResult {
    pub status: String,
    pub cancelled_change: bool,
}

/// Result returned by [`GrantStore::request_extension`].
#[derive(Debug, Clone, PartialEq)]
pub struct ExtensionDecisionResult {
    pub status: ExtensionStatus,
    pub grant: Grant,
}

/// Policy target passed to [`GrantStore::is_auto_approvable`].
#[derive(Debug, Clone)]
pub enum AutoApprovalTarget<'a> {
    Enrollment {
        items: &'a [Item],
    },
    PermissionChange {
        token_id: Uuid,
        items: &'a [Item],
        mode: ChangeMode,
    },
    Extension {
        days: u32,
    },
    BrokerAction {
        operation: &'a str,
    },
    ScopedAction {
        operation: &'a str,
    },
    GuestAction {
        operation: &'a str,
    },
    Edit {
        token: &'a Grant,
        request: &'a EditRequest,
    },
    HttpsResultsWriteOnce {
        token: &'a Grant,
        vault: Uuid,
        entry: Uuid,
        use_revision: &'a str,
        origin: &'a str,
        certificate_sha256: Option<&'a str>,
    },
}

/// Persistent grant store managing `tokens.json`.
#[derive(Debug, Clone)]
pub struct GrantStore {
    path: PathBuf,
    records: BTreeMap<Uuid, Grant>,
    credentials: BTreeMap<String, Uuid>,
}

impl GrantStore {
    /// Loads `tokens.json` from `directory`, backfills missing `expires_at` on live grants,
    /// and prunes any already-expired grants (`grants.py:Grants.__init__`).
    pub fn open(
        directory: impl AsRef<Path>,
        workspace: &Workspace,
        activity: &ActivityStore,
    ) -> PolicyResult<Self> {
        Self::open_at(directory, workspace, activity, now_unix_secs())
    }

    /// Deterministic-timestamp variant of [`GrantStore::open`].
    pub fn open_at(
        directory: impl AsRef<Path>,
        workspace: &Workspace,
        activity: &ActivityStore,
        now: f64,
    ) -> PolicyResult<Self> {
        let path = directory.as_ref().join("tokens.json");
        let mut store = Self::load_only(&path)?;
        let default_expiry = now + (workspace.settings.token_lifespan_days as f64) * 86_400.0;
        let mut backfilled = false;
        for record in store.records.values_mut() {
            if record.status.is_live() && record.expires_at.is_none() {
                record.expires_at = Some(default_expiry);
                backfilled = true;
            }
        }
        if backfilled {
            store.save_all()?;
        }
        store.prune_expired(workspace, activity, now, None)?;
        Ok(store)
    }

    /// Loads `tokens.json` without running pruning (useful for unit inspection).
    pub fn load_only(path: impl Into<PathBuf>) -> PolicyResult<Self> {
        let path = path.into();
        let mut records = BTreeMap::new();
        let mut credentials = BTreeMap::new();
        if let Some(value) = read_strict_json_file(&path)? {
            let parsed: TokensFile = serde_json::from_value(value).map_err(|err| {
                PolicyError::Settings(format!("Access tokens could not be loaded: {err}"))
            })?;
            if parsed.version != 1 {
                return Err(PolicyError::Settings(
                    "Access tokens could not be loaded: invalid version".to_owned(),
                ));
            }
            for raw in parsed.grants {
                let record = raw.validated().map_err(|err| {
                    PolicyError::Settings(format!("Access tokens could not be loaded: {err}"))
                })?;
                if records.contains_key(&record.id) || credentials.contains_key(&record.verifier) {
                    return Err(PolicyError::Settings(
                        "Access tokens could not be loaded: duplicate grant or verifier".to_owned(),
                    ));
                }
                credentials.insert(record.verifier.clone(), record.id);
                records.insert(record.id, record);
            }
        }
        Ok(Self {
            path,
            records,
            credentials,
        })
    }

    /// Checks whether a drafted workflow-only token can be registered (`grants.py:can_issue_workflow`).
    pub fn can_issue_workflow(&self, draft: &Grant) -> PolicyResult<()> {
        if self.credentials.contains_key(&draft.verifier) {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("Token credential is already registered.".to_owned()),
            ));
        }
        let identity_key = draft.identity.trim().to_lowercase();
        if self
            .records
            .values()
            .any(|row| row.status.is_live() && row.identity.trim().to_lowercase() == identity_key)
        {
            return Err(PolicyError::protocol(ErrorCode::IdentityInUse, None));
        }
        Ok(())
    }

    /// Drafts a workflow-restricted active [`Grant`] candidate (`grants.py:workflow_candidate`).
    #[allow(clippy::too_many_arguments)]
    pub fn workflow_candidate(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        credential: &str,
        uid: i64,
        os_sid: Option<&str>,
        identity: &str,
        project: &str,
        context: Attribution,
        item: Item,
        workflow: (Uuid, String),
        now: f64,
    ) -> PolicyResult<Grant> {
        let ident = validate_label(identity, 160)?.trim().to_owned();
        if ident.is_empty() {
            return Err(PolicyError::Validation(
                "Provide a readable identity for the task.".to_owned(),
            ));
        }
        let proj = validate_label(project, 160)?;
        let item = item.validated()?;
        let choices = self.choices(workspace, &item);
        if choices.len() != 1 {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("Workflow target entry could not be uniquely resolved.".to_owned()),
            ));
        }
        self.prune_expired(workspace, activity, now, None)?;
        let draft = Grant {
            id: Uuid::new_v4(),
            verifier: verifier(credential)?,
            uid,
            os_sid: os_sid.map(ToOwned::to_owned),
            requested: now,
            identity: ident,
            project: proj,
            context: context.validated()?,
            items: vec![item],
            status: GrantStatus::Active,
            scope: vec![choices[0].scope.clone()],
            last_used: None,
            generation: 0,
            revocation_generation: 0,
            change: None,
            superseded_changes: Vec::new(),
            released_entries: Vec::new(),
            workflow: Some(workflow),
            expires_at: Some(now + (workspace.settings.token_lifespan_days as f64) * 86_400.0),
            extension: None,
        }
        .validated()?;
        self.can_issue_workflow(&draft)?;
        Ok(draft)
    }

    /// Registers and persists a drafted workflow token (`grants.py:issue_workflow`).
    pub fn issue_workflow(&mut self, draft: Grant) -> PolicyResult<()> {
        self.can_issue_workflow(&draft)?;
        self.put_record(draft)
    }

    /// Returns the `tokens.json` path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Looks up a grant by its UUID.
    pub fn get(&self, id: Uuid) -> Option<&Grant> {
        self.records.get(&id)
    }

    /// Returns a read-only map of all stored grants keyed by ID.
    pub fn records(&self) -> &BTreeMap<Uuid, Grant> {
        &self.records
    }

    /// Looks up a grant ID by hashed verifier digest.
    pub fn id_for_verifier(&self, digest: &str) -> Option<Uuid> {
        self.credentials.get(digest).copied()
    }

    fn save_all(&self) -> PolicyResult<()> {
        let out = TokensFileOut {
            version: 1,
            grants: self.records.values().collect(),
        };
        write_private_json(&self.path, &out)
    }

    fn put_record(&mut self, record: Grant) -> PolicyResult<()> {
        let mut next_records = self.records.clone();
        next_records.insert(record.id, record.clone());
        let out = TokensFileOut {
            version: 1,
            grants: next_records.values().collect(),
        };
        write_private_json(&self.path, &out)?;
        self.records = next_records;
        self.credentials.insert(record.verifier, record.id);
        Ok(())
    }

    /// Returns `true` when `record` has reached or passed its `expires_at` timestamp.
    pub fn is_expired(record: &Grant, now: f64) -> bool {
        record.expires_at.is_some_and(|exp| now >= exp)
    }

    /// Returns `true` when `record` is `Active` and not expired.
    pub fn is_active(record: Option<&Grant>, now: f64) -> bool {
        record.is_some_and(|r| r.status == GrantStatus::Active && !Self::is_expired(r, now))
    }

    /// Computes new expiration timestamp `max(expires_at || now, now + days * 86400)`.
    pub fn extension_target(record: &Grant, days: u32, now: f64) -> f64 {
        let candidate = now + (days as f64) * 86_400.0;
        record.expires_at.unwrap_or(now).max(candidate)
    }

    /// Transitions expired live grants to `Expired` (clearing scope/items/change/extension and
    /// bumping `generation` + `revocation_generation`), and optionally prunes terminal grants
    /// past `retention_days`.
    pub fn prune_expired(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        now: f64,
        retention_days: Option<u32>,
    ) -> PolicyResult<usize> {
        let mut affected = BTreeSet::new();
        let live_ids: Vec<Uuid> = self
            .records
            .values()
            .filter(|r| r.status.is_live() && Self::is_expired(r, now))
            .map(|r| r.id)
            .collect();

        for id in live_ids {
            let record = self.records[&id].clone();
            let decision = if record.status == GrantStatus::Pending {
                "Pending token expired"
            } else {
                "Token life span expired"
            };
            let old_scope = record.scope.clone();
            let updated = Grant {
                status: GrantStatus::Expired,
                generation: record.generation + 1,
                revocation_generation: record.revocation_generation + 1,
                scope: Vec::new(),
                items: Vec::new(),
                change: None,
                extension: None,
                superseded_changes: Vec::new(),
                released_entries: Vec::new(),
                ..record
            };
            self.record_change(
                workspace,
                activity,
                updated,
                "Expire token",
                "Expired",
                Some(&old_scope),
                None,
                Some(decision),
                now,
            )?;
            affected.insert(id);
        }

        if let Some(days) = retention_days {
            let cutoff = now - (days as f64) * 86_400.0;
            let mut pruned = false;
            let mut remaining = BTreeMap::new();
            for (id, record) in &self.records {
                let anchor = record.expires_at.unwrap_or(record.requested);
                let terminal = matches!(
                    record.status,
                    GrantStatus::Expired | GrantStatus::Removed | GrantStatus::Denied
                );
                if terminal && anchor <= cutoff && record.last_used.is_none_or(|lu| lu <= cutoff) {
                    affected.insert(*id);
                    pruned = true;
                } else {
                    remaining.insert(*id, record.clone());
                }
            }
            if pruned {
                self.records = remaining;
                self.credentials = self
                    .records
                    .values()
                    .map(|r| (r.verifier.clone(), r.id))
                    .collect();
                self.save_all()?;
            }
        }
        Ok(affected.len())
    }

    /// Authenticates a token credential for `(uid, os_sid)`, expiring stale live tokens if needed.
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        credential: &str,
        uid: i64,
        os_sid: Option<&str>,
        allow_workflow: bool,
        now: f64,
    ) -> PolicyResult<Grant> {
        let digest = verifier(credential)?;
        let Some(id) = self.credentials.get(&digest).copied() else {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("Token credential is unrecognized, belongs to another user, or is restricted to a workflow.".to_owned()),
            ));
        };
        let record = self.records.get(&id).cloned().ok_or_else(|| {
            PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("Token credential is unrecognized, belongs to another user, or is restricted to a workflow.".to_owned()),
            )
        })?;
        if record.uid != uid
            || record.os_sid.as_deref() != os_sid
            || (record.workflow.is_some() && !allow_workflow)
        {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("Token credential is unrecognized, belongs to another user, or is restricted to a workflow.".to_owned()),
            ));
        }
        if record.status.is_live() && Self::is_expired(&record, now) {
            self.prune_expired(workspace, activity, now, None)?;
            return self.records.get(&id).cloned().ok_or_else(|| {
                PolicyError::protocol(
                    ErrorCode::Ineligible,
                    Some("Token has expired and is no longer available.".to_owned()),
                )
            });
        }
        Ok(record)
    }

    /// Enrolls a new token or submits a permission change (`mode: replace | add`) when `change_id` is set.
    #[allow(clippy::too_many_arguments)]
    pub fn enroll(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        credential: &str,
        uid: i64,
        os_sid: Option<&str>,
        req: EnrollRequest,
        attribution: Attribution,
        now: f64,
    ) -> PolicyResult<GrantStatus> {
        let attribution = attribution.validated().map_err(|err| {
            PolicyError::protocol(ErrorCode::InvalidRequest, Some(err.to_string()))
        })?;
        if req.mode == ChangeMode::Add && req.change_id.is_none() {
            return Err(PolicyError::protocol(
                ErrorCode::InvalidRequest,
                Some("mode 'add' requires a change_id for an existing token.".to_owned()),
            ));
        }
        if req.change_id.is_none() && (req.identity.is_none() || req.project.is_none()) {
            return Err(PolicyError::protocol(
                ErrorCode::InvalidRequest,
                Some("New token enrollment requires both identity and project.".to_owned()),
            ));
        }
        let identity = req
            .identity
            .as_deref()
            .map(|id| validate_label(id, 160).map(|s| s.trim().to_owned()))
            .transpose()
            .map_err(|err| {
                PolicyError::protocol(ErrorCode::InvalidRequest, Some(err.to_string()))
            })?;
        if identity.as_deref().is_some_and(str::is_empty) {
            return Err(PolicyError::protocol(
                ErrorCode::InvalidRequest,
                Some("Token identity cannot be blank.".to_owned()),
            ));
        }
        let project = req
            .project
            .as_deref()
            .map(|p| validate_label(p, 160))
            .transpose()
            .map_err(|err| {
                PolicyError::protocol(ErrorCode::InvalidRequest, Some(err.to_string()))
            })?;

        if req.items.is_empty() || req.items.len() > MAX_ITEMS {
            return Err(PolicyError::protocol(
                ErrorCode::InvalidRequest,
                Some(format!(
                    "Provide between 1 and {MAX_ITEMS} permission items."
                )),
            ));
        }
        let mut items = Vec::with_capacity(req.items.len());
        let mut seen_items = BTreeSet::new();
        for raw_item in req.items {
            let item = if req.mode == ChangeMode::Add {
                raw_item.validated_for_add()
            } else {
                raw_item.validated()
            }
            .map_err(|err| {
                PolicyError::protocol(ErrorCode::InvalidRequest, Some(err.to_string()))
            })?;
            let serialized = serde_json::to_string(&item).unwrap_or_default();
            if !seen_items.insert(serialized) {
                return Err(PolicyError::protocol(
                    ErrorCode::InvalidRequest,
                    Some("Duplicate permission item in request.".to_owned()),
                ));
            }
            items.push(item);
        }

        let digest = verifier(credential)?;
        self.prune_expired(workspace, activity, now, None)?;

        let mut stale_record: Option<Grant> = None;
        if let Some(existing_id) = self.credentials.get(&digest).copied() {
            let record = self.records[&existing_id].clone();
            if matches!(
                record.status,
                GrantStatus::Denied | GrantStatus::Removed | GrantStatus::Expired
            ) {
                if record.workflow.is_some()
                    || record.uid != uid
                    || record.os_sid.as_deref() != os_sid
                    || req.change_id.is_some()
                {
                    return Err(PolicyError::protocol(
                        ErrorCode::Ineligible,
                        Some(
                            "This token is closed and cannot accept permission changes.".to_owned(),
                        ),
                    ));
                }
                stale_record = Some(record);
            } else {
                if record.workflow.is_some() {
                    return Err(PolicyError::protocol(
                        ErrorCode::Ineligible,
                        Some("Workflow tokens cannot be modified.".to_owned()),
                    ));
                }
                if record.uid != uid
                    || record.os_sid.as_deref() != os_sid
                    || identity
                        .as_deref()
                        .is_some_and(|i| record.identity.trim() != i)
                    || project.as_deref().is_some_and(|p| record.project != p)
                {
                    return Err(PolicyError::protocol(
                        ErrorCode::Ineligible,
                        Some("Token identity, project, or user does not match the existing registration.".to_owned()),
                    ));
                }
                if let Some(cid) = req.change_id {
                    return self.request_change(
                        workspace,
                        activity,
                        record,
                        cid,
                        items,
                        attribution,
                        req.mode,
                        now,
                    );
                }
                if record.items != items {
                    return Err(PolicyError::protocol(
                        ErrorCode::Ineligible,
                        Some("Use change_id to update an existing token's permissions.".to_owned()),
                    ));
                }
                return Ok(record.status);
            }
        }

        if req.change_id.is_some() {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some(
                    "No existing token matches this credential for a permission change.".to_owned(),
                ),
            ));
        }
        let ident =
            identity.ok_or_else(|| PolicyError::protocol(ErrorCode::InvalidRequest, None))?;
        let proj = project.ok_or_else(|| PolicyError::protocol(ErrorCode::InvalidRequest, None))?;
        let identity_key = ident.to_lowercase();
        if self
            .records
            .values()
            .any(|row| row.status.is_live() && row.identity.trim().to_lowercase() == identity_key)
        {
            return Err(PolicyError::protocol(ErrorCode::IdentityInUse, None));
        }

        self.check_request_capacity()?;
        if let Some(ref stale) = stale_record {
            self.records.remove(&stale.id);
            self.credentials.remove(&digest);
        }

        let record = Grant {
            id: Uuid::new_v4(),
            verifier: digest.clone(),
            uid,
            os_sid: os_sid.map(ToOwned::to_owned),
            requested: now,
            identity: ident,
            project: proj,
            context: attribution,
            items: items.clone(),
            status: GrantStatus::Pending,
            scope: Vec::new(),
            last_used: None,
            generation: 0,
            revocation_generation: 0,
            change: None,
            superseded_changes: Vec::new(),
            released_entries: Vec::new(),
            workflow: None,
            expires_at: Some(now + (workspace.settings.token_lifespan_days as f64) * 86_400.0),
            extension: None,
        };

        let record_id = record.id;
        if let Err(err) = self.record_change(
            workspace,
            activity,
            record.clone(),
            "Request token",
            "Pending approval",
            None,
            None,
            None,
            now,
        ) {
            if let Some(stale) = stale_record {
                self.records.insert(stale.id, stale.clone());
                self.credentials.insert(digest, stale.id);
            }
            return Err(err);
        }

        let choices =
            if !workspace.paused && workspace.token_auto_approval_enabled("auto_approve_tokens") {
                let allow_uses =
                    workspace.token_auto_approval_enabled("auto_approve_token_credential_uses");
                self.automatic_choices(workspace, &items, allow_uses)
            } else {
                None
            };

        if let Some(selected) = choices {
            let live_record = self.records[&record_id].clone();
            self.decide_internal(
                workspace,
                activity,
                live_record,
                Some(selected),
                None,
                true,
                now,
            )?;
            return Ok(GrantStatus::Active);
        }
        Ok(GrantStatus::Pending)
    }

    /// Merges `incoming_items` into `existing_scope` additively (`mode: "add"`),
    /// enforcing `MAX_ITEMS = 32` (`grants.py:_merge_add_items`).
    pub fn merge_add_items(
        existing_scope: &[Scope],
        incoming_items: &[Item],
    ) -> PolicyResult<Vec<Item>> {
        let mut merged: Vec<Item> = Vec::new();

        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        enum MergeKey<'a> {
            Target(Uuid, Option<Uuid>, Option<Uuid>, Option<&'a str>),
            Label(Uuid, Option<&'a str>, Option<&'a str>),
        }

        fn merge_pair(base: &Item, extra: &Item) -> PolicyResult<Item> {
            let edits: BTreeSet<EditOperation> = base
                .edits
                .iter()
                .chain(extra.edits.iter())
                .copied()
                .collect();
            let uses: BTreeSet<CredentialUse> =
                base.uses.iter().chain(extra.uses.iter()).copied().collect();
            let origins: BTreeSet<String> = base
                .origins
                .iter()
                .chain(extra.origins.iter())
                .cloned()
                .collect();
            Item {
                vault: base.vault,
                entry: base.entry,
                label: base.label.clone().or_else(|| extra.label.clone()),
                metadata: base.metadata || extra.metadata,
                action: base.action.clone().or_else(|| extra.action.clone()),
                username: base.username || extra.username,
                url: base.url || extra.url,
                notes: base.notes || extra.notes,
                group: base.group,
                edits: edits.into_iter().collect(),
                uses: uses.into_iter().collect(),
                origins: origins.into_iter().collect(),
            }
            .validated()
        }

        let mut add_item = |item: Item| -> PolicyResult<()> {
            let pos = merged.iter().position(|existing| {
                let k1 = if existing.entry.is_some() || existing.group.is_some() {
                    MergeKey::Target(
                        existing.vault.unwrap_or_default(),
                        existing.entry,
                        existing.group,
                        existing.action.as_deref(),
                    )
                } else {
                    MergeKey::Label(
                        existing.vault.unwrap_or_default(),
                        existing.label.as_deref(),
                        existing.action.as_deref(),
                    )
                };
                let k2 = if item.entry.is_some() || item.group.is_some() {
                    MergeKey::Target(
                        item.vault.unwrap_or_default(),
                        item.entry,
                        item.group,
                        item.action.as_deref(),
                    )
                } else {
                    MergeKey::Label(
                        item.vault.unwrap_or_default(),
                        item.label.as_deref(),
                        item.action.as_deref(),
                    )
                };
                k1 == k2
            });
            if let Some(idx) = pos {
                merged[idx] = merge_pair(&merged[idx], &item)?;
            } else {
                merged.push(item.validated()?);
            }
            Ok(())
        };

        for scope in existing_scope {
            let as_item = Item {
                vault: Some(scope.vault),
                entry: scope.entry,
                label: None,
                metadata: scope.metadata,
                action: scope.action.clone(),
                username: scope.username,
                url: scope.url,
                notes: scope.notes,
                group: scope.group,
                edits: scope.edits.clone(),
                uses: scope.uses.clone(),
                origins: scope.origins.clone(),
            }
            .validated()?;
            add_item(as_item)?;
        }
        for item in incoming_items {
            add_item(item.clone().validated_for_add()?)?;
        }
        if merged.len() > MAX_ITEMS {
            return Err(PolicyError::Validation(format!(
                "Combined scope exceeds maximum of {MAX_ITEMS} items."
            )));
        }
        Ok(merged)
    }

    #[allow(clippy::too_many_arguments)]
    fn request_change(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        record: Grant,
        change_id: Uuid,
        items: Vec<Item>,
        attribution: Attribution,
        mode: ChangeMode,
        now: f64,
    ) -> PolicyResult<GrantStatus> {
        if record.status != GrantStatus::Active {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some(format!(
                    "Token status is {:?}; an active token is required for permission changes.",
                    record.status
                )),
            ));
        }
        if let Some(ref previous) = record.change {
            if change_id == previous.id {
                let expected = previous.submitted_items.as_ref().unwrap_or(&previous.items);
                if previous.mode != mode || expected != &items {
                    return Err(PolicyError::protocol(ErrorCode::InvalidRequest, None));
                }
                return Ok(match previous.status {
                    ChangeStatus::Pending => GrantStatus::Pending,
                    ChangeStatus::Active => GrantStatus::Active,
                    ChangeStatus::Denied => GrantStatus::Denied,
                });
            }
        }
        if record.superseded_changes.contains(&change_id) {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }
        if record.pending_change().is_some() {
            return Err(PolicyError::protocol(ErrorCode::TokenChangePending, None));
        }

        let effective_items = if mode == ChangeMode::Add {
            Self::merge_add_items(&record.scope, &items).map_err(|err| {
                PolicyError::protocol(ErrorCode::InvalidRequest, Some(err.to_string()))
            })?
        } else {
            items.clone()
        };

        self.check_request_capacity()?;

        let change = PermissionChange {
            id: change_id,
            requested: now,
            context: attribution.clone(),
            items: effective_items.clone(),
            status: ChangeStatus::Pending,
            mode,
            submitted_items: Some(items),
        };
        let mut superseded = record.superseded_changes.clone();
        if let Some(ref prev) = record.change {
            superseded.push(prev.id);
        }
        let row = Grant {
            change: Some(change),
            superseded_changes: superseded,
            ..record.clone()
        };

        let mut choices = None;
        if !workspace.paused && workspace.token_auto_approval_enabled("auto_approve_token_changes")
        {
            let allow_uses =
                workspace.token_auto_approval_enabled("auto_approve_token_credential_uses");
            choices = self.automatic_choices(workspace, &effective_items, allow_uses);
        }
        if choices.is_none()
            && !workspace.paused
            && workspace.token_auto_approval_enabled("auto_approve_token_rotations")
        {
            if let Some(candidate) = self.automatic_choices(workspace, &effective_items, true) {
                let mut old_counts: BTreeMap<ScopeNoRevisionKey<'_>, usize> = BTreeMap::new();
                for s in &record.scope {
                    *old_counts.entry(s.without_revision_key()).or_insert(0) += 1;
                }
                let mut new_counts: BTreeMap<ScopeNoRevisionKey<'_>, usize> = BTreeMap::new();
                for c in &candidate {
                    *new_counts
                        .entry(c.scope.without_revision_key())
                        .or_insert(0) += 1;
                }
                if old_counts == new_counts {
                    choices = Some(candidate);
                }
            }
        }
        if let Some(ref candidate) = choices {
            let scopes: Vec<Scope> = candidate.iter().map(|c| c.scope.clone()).collect();
            if !workspace.token_auto_approval_enabled("auto_approve_released_entry_restores")
                && Self::restores_released_entry(&record, &scopes)
            {
                choices = None;
            }
        }

        let target_scope: Vec<Scope> = choices
            .as_ref()
            .map(|c| c.iter().map(|ch| ch.scope.clone()).collect())
            .unwrap_or_default();
        self.record_change(
            workspace,
            activity,
            row.clone(),
            "Request token permissions",
            "Pending approval",
            Some(&target_scope),
            Some(&attribution),
            None,
            now,
        )?;

        if let Some(selected) = choices {
            let current = self.records[&row.id].clone();
            self.decide_internal(
                workspace,
                activity,
                current,
                Some(selected),
                Some(change_id),
                true,
                now,
            )?;
            return Ok(GrantStatus::Active);
        }
        Ok(GrantStatus::Pending)
    }

    fn check_request_capacity(&self) -> PolicyResult<()> {
        let pending = self
            .records
            .values()
            .filter(|row| {
                row.status == GrantStatus::Pending
                    || row.pending_change().is_some()
                    || row.pending_extension().is_some()
            })
            .count();
        if pending >= MAX_PENDING {
            return Err(PolicyError::protocol(ErrorCode::Busy, None));
        }
        Ok(())
    }

    fn automatic_choices(
        &self,
        workspace: &Workspace,
        items: &[Item],
        allow_uses: bool,
    ) -> Option<Vec<Choice>> {
        if items.iter().any(|i| !i.uses.is_empty()) && !allow_uses {
            return None;
        }
        // Locked vault can hide another match for an unqualified label.
        for item in items {
            if item.vault.is_none()
                && workspace
                    .registry
                    .registrations()
                    .iter()
                    .any(|r| workspace.session(r.id).is_none())
            {
                return None;
            }
        }
        let mut selected = Vec::with_capacity(items.len());
        for item in items {
            let mut choices = self.choices(workspace, item);
            if choices.len() != 1 {
                return None;
            }
            selected.push(choices.remove(0));
        }
        Some(selected)
    }

    /// Resolves candidate scopes for `item` across unlocked registered vaults (`grants.py:choices`).
    pub fn choices(&self, workspace: &Workspace, item: &Item) -> Vec<Choice> {
        let mut result = Vec::new();
        for reg in workspace.registry.registrations() {
            if item.vault.is_some_and(|v| v != reg.id) {
                continue;
            }
            let Some(session) = workspace.session(reg.id) else {
                continue;
            };
            if let Some(group_id) = item.group {
                let matches: Vec<_> = session.groups.iter().filter(|g| g.id == group_id).collect();
                if matches.len() == 1
                    && !(matches[0].parent.is_none()
                        && item.edits.contains(&EditOperation::CreateEntry))
                {
                    if let Ok(scope) = (Scope {
                        vault: reg.id,
                        entry: None,
                        metadata: false,
                        action: None,
                        revision: None,
                        username: false,
                        url: false,
                        notes: false,
                        group: Some(group_id),
                        edits: item.edits.clone(),
                        uses: Vec::new(),
                        origins: Vec::new(),
                        use_revision: None,
                        result_certificates: Vec::new(),
                        ssh_host_keys: Vec::new(),
                    })
                    .validated()
                    {
                        let mut path = group_location(&session.groups, group_id);
                        if path.is_empty() {
                            let name = if matches[0].name.is_empty() {
                                "Root".to_owned()
                            } else {
                                matches[0].name.clone()
                            };
                            path = vec![name];
                        }
                        result.push(Choice {
                            scope,
                            vault_name: reg.name.clone(),
                            path,
                            destination: None,
                            kind: None,
                            username: None,
                            url: None,
                        });
                    }
                }
                continue;
            }

            for entry in &session.entries {
                if item.entry.is_some_and(|eid| entry.id != eid)
                    || item.label.as_deref().is_some_and(|lbl| entry.title != lbl)
                {
                    continue;
                }
                let binding = item
                    .action
                    .as_deref()
                    .and_then(|aid| reg.binding(entry.id, aid));
                if item.action.is_some() && binding.is_none_or(|b| !b.action.enabled) {
                    continue;
                }
                let use_revision = if item.uses.is_empty() {
                    None
                } else {
                    Some(reg.credential_revision(entry.id))
                };
                if let Ok(scope) = (Scope {
                    vault: reg.id,
                    entry: Some(entry.id),
                    metadata: item.metadata,
                    action: item.action.clone(),
                    revision: binding.map(|b| uuid_text(b.revision)),
                    username: item.username,
                    url: item.url,
                    notes: item.notes,
                    group: None,
                    edits: item.edits.clone(),
                    uses: item.uses.clone(),
                    origins: item.origins.clone(),
                    use_revision,
                    result_certificates: Vec::new(),
                    ssh_host_keys: Vec::new(),
                })
                .validated()
                {
                    let mut path = entry.group_path.clone();
                    path.push(entry.title.clone());
                    result.push(Choice {
                        scope,
                        vault_name: reg.name.clone(),
                        path,
                        destination: binding.map(|b| b.action.destination_summary()),
                        kind: binding.map(|b| b.action.kind),
                        username: if item.username {
                            Some(entry.username.clone())
                        } else {
                            None
                        },
                        url: if item.url {
                            Some(entry.url.clone())
                        } else {
                            None
                        },
                    });
                }
            }
        }
        result
    }

    /// Preserves previously pinned `result_certificates` and `ssh_host_keys` across matching
    /// `(vault, entry, origin)` scopes during permission changes (`grants.py:_preserve_trusted_pins`).
    pub fn preserve_trusted_pins(previous_scope: &[Scope], new_scopes: Vec<Scope>) -> Vec<Scope> {
        let mut known_certs: BTreeMap<(Uuid, Option<Uuid>, String), String> = BTreeMap::new();
        let mut known_ssh: BTreeMap<(Uuid, Option<Uuid>, String), String> = BTreeMap::new();
        for item in previous_scope {
            for (origin, pin) in &item.result_certificates {
                known_certs.insert((item.vault, item.entry, origin.clone()), pin.clone());
            }
            for (origin, pin) in &item.ssh_host_keys {
                known_ssh.insert((item.vault, item.entry, origin.clone()), pin.clone());
            }
        }
        if known_certs.is_empty() && known_ssh.is_empty() {
            return new_scopes;
        }

        new_scopes
            .into_iter()
            .map(|mut scope| {
                if scope
                    .uses
                    .iter()
                    .any(|u| matches!(u, CredentialUse::Https | CredentialUse::HttpsResults))
                    && scope.use_revision.is_some()
                    && scope.result_certificates.is_empty()
                {
                    let certs: Vec<(String, String)> = scope
                        .origins
                        .iter()
                        .filter_map(|origin| {
                            known_certs
                                .get(&(scope.vault, scope.entry, origin.clone()))
                                .map(|pin| (origin.clone(), pin.clone()))
                        })
                        .collect();
                    if !certs.is_empty() {
                        scope.result_certificates = certs;
                    }
                }
                if scope
                    .uses
                    .iter()
                    .any(|u| matches!(u, CredentialUse::SshExec | CredentialUse::SshSftp))
                    && scope.use_revision.is_some()
                    && scope.ssh_host_keys.is_empty()
                {
                    let keys: Vec<(String, String)> = scope
                        .origins
                        .iter()
                        .filter_map(|origin| {
                            known_ssh
                                .get(&(scope.vault, scope.entry, origin.clone()))
                                .map(|pin| (origin.clone(), pin.clone()))
                        })
                        .collect();
                    if !keys.is_empty() {
                        scope.ssh_host_keys = keys;
                    }
                }
                scope
            })
            .collect()
    }

    /// Returns `true` if every [`Scope`] in `old_scopes` is covered by at least one [`Scope`] in
    /// `new_scopes` without shrinking or changing revisions (`grants.py:_scope_covers`).
    ///
    /// When `true` on a permission change, `revocation_generation` is NOT incremented!
    pub fn scope_covers(old_scopes: &[Scope], new_scopes: &[Scope]) -> bool {
        fn covers(old: &Scope, new: &Scope) -> bool {
            let old_edits: BTreeSet<_> = old.edits.iter().collect();
            let new_edits: BTreeSet<_> = new.edits.iter().collect();
            let old_uses: BTreeSet<_> = old.uses.iter().collect();
            let new_uses: BTreeSet<_> = new.uses.iter().collect();
            let old_origins: BTreeSet<_> = old.origins.iter().collect();
            let new_origins: BTreeSet<_> = new.origins.iter().collect();
            let old_certs: BTreeSet<_> = old.result_certificates.iter().collect();
            let new_certs: BTreeSet<_> = new.result_certificates.iter().collect();
            let old_ssh: BTreeSet<_> = old.ssh_host_keys.iter().collect();
            let new_ssh: BTreeSet<_> = new.ssh_host_keys.iter().collect();

            new.vault == old.vault
                && new.entry == old.entry
                && new.group == old.group
                && new.action == old.action
                && (old.action.is_none() || new.revision == old.revision)
                && (!old.metadata || new.metadata)
                && (!old.username || new.username)
                && (!old.url || new.url)
                && (!old.notes || new.notes)
                && old_edits.is_subset(&new_edits)
                && old_uses.is_subset(&new_uses)
                && (old.uses.is_empty() || new.use_revision == old.use_revision)
                && old_origins.is_subset(&new_origins)
                && old_certs.is_subset(&new_certs)
                && old_ssh.is_subset(&new_ssh)
        }

        old_scopes
            .iter()
            .all(|old| new_scopes.iter().any(|new| covers(old, new)))
    }

    fn restores_released_entry(record: &Grant, scopes: &[Scope]) -> bool {
        let released: BTreeSet<(Uuid, Uuid)> = record.released_entries.iter().copied().collect();
        scopes.iter().any(|s| {
            s.entry
                .is_some_and(|eid| released.contains(&(s.vault, eid)))
        })
    }

    /// Owner or automatic decision for a pending grant or pending permission change (`grants.py:decide`).
    #[allow(clippy::too_many_arguments)]
    pub fn decide(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        grant_id: Uuid,
        choices: Option<Vec<Choice>>,
        change_id: Option<Uuid>,
        now: f64,
    ) -> PolicyResult<()> {
        let record = self
            .records
            .get(&grant_id)
            .cloned()
            .ok_or_else(|| PolicyError::protocol(ErrorCode::Revoked, None))?;
        self.decide_internal(workspace, activity, record, choices, change_id, false, now)
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_internal(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        record: Grant,
        choices: Option<Vec<Choice>>,
        change_id: Option<Uuid>,
        automatic: bool,
        now: f64,
    ) -> PolicyResult<()> {
        if record.status.is_live() && Self::is_expired(&record, now) {
            self.prune_expired(workspace, activity, now, None)?;
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }

        let (items, context) = if let Some(cid) = change_id {
            let Some(ref ch) = record.change else {
                return Err(PolicyError::protocol(ErrorCode::Revoked, None));
            };
            if record.status != GrantStatus::Active
                || ch.id != cid
                || ch.status != ChangeStatus::Pending
            {
                return Err(PolicyError::protocol(ErrorCode::Revoked, None));
            }
            (ch.items.clone(), ch.context.clone())
        } else {
            if record.status != GrantStatus::Pending {
                return Err(PolicyError::protocol(ErrorCode::Revoked, None));
            }
            (record.items.clone(), record.context.clone())
        };

        let Some(selected_choices) = choices else {
            if let Some(_cid) = change_id {
                let mut ch = record.change.clone().unwrap();
                ch.status = ChangeStatus::Denied;
                let updated = Grant {
                    change: Some(ch),
                    ..record
                };
                self.record_change(
                    workspace,
                    activity,
                    updated,
                    "Deny token permissions",
                    "Denied",
                    Some(&[]),
                    Some(&context),
                    None,
                    now,
                )?;
            } else {
                let updated = Grant {
                    status: GrantStatus::Denied,
                    items: Vec::new(),
                    expires_at: None,
                    ..record
                };
                self.record_change(
                    workspace,
                    activity,
                    updated,
                    "Deny token",
                    "Denied",
                    None,
                    None,
                    None,
                    now,
                )?;
            }
            return Ok(());
        };

        if selected_choices.len() != items.len()
            || items
                .iter()
                .zip(selected_choices.iter())
                .any(|(item, chosen)| !self.choices(workspace, item).contains(chosen))
        {
            return Err(PolicyError::Validation(
                "The requested scope changed. Reopen the request and review it again.".to_owned(),
            ));
        }

        let mut scope: Vec<Scope> = selected_choices.into_iter().map(|c| c.scope).collect();
        if automatic
            && !workspace.token_auto_approval_enabled("auto_approve_released_entry_restores")
            && Self::restores_released_entry(&record, &scope)
        {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }

        let granted: BTreeSet<(Uuid, Option<Uuid>)> =
            scope.iter().map(|s| (s.vault, s.entry)).collect();
        let released: Vec<(Uuid, Uuid)> = record
            .released_entries
            .iter()
            .copied()
            .filter(|(v, e)| !granted.contains(&(*v, Some(*e))))
            .collect();

        let action_label = if change_id.is_some() {
            "Approve token permissions"
        } else {
            "Approve token"
        };

        let updated = if let Some(_cid) = change_id {
            scope = Self::preserve_trusted_pins(&record.scope, scope);
            let additive = Self::scope_covers(&record.scope, &scope);
            let rev_gen = if additive {
                record.revocation_generation
            } else {
                record.revocation_generation + 1
            };
            let mut ch = record.change.clone().unwrap();
            ch.status = ChangeStatus::Active;
            Grant {
                status: GrantStatus::Active,
                scope,
                released_entries: released,
                change: Some(ch),
                generation: record.generation + 1,
                revocation_generation: rev_gen,
                ..record
            }
        } else {
            let lifespan = now + (workspace.settings.token_lifespan_days as f64) * 86_400.0;
            let expires_at = record.expires_at.unwrap_or(now).max(lifespan);
            Grant {
                status: GrantStatus::Active,
                scope,
                released_entries: released,
                expires_at: Some(expires_at),
                ..record
            }
        };

        let decision = if automatic {
            "Auto approved"
        } else {
            "Approved in Access"
        };
        self.record_change(
            workspace,
            activity,
            updated,
            action_label,
            "Approved",
            None,
            Some(&context),
            Some(decision),
            now,
        )
    }

    /// Immediately relinquishes one entry on `token` and cancels any pending permission change
    /// (`grants.py:release_entry`).
    #[allow(clippy::too_many_arguments)]
    pub fn release_entry(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        token: &Grant,
        vault: Uuid,
        entry: Uuid,
        context: Attribution,
        now: f64,
    ) -> PolicyResult<ReleaseResult> {
        let current = self.records.get(&token.id).cloned();
        if let Some(ref curr) = current {
            if curr.status.is_live() && Self::is_expired(curr, now) {
                self.prune_expired(workspace, activity, now, None)?;
                return Err(PolicyError::protocol(
                    ErrorCode::Ineligible,
                    Some("Token has expired.".to_owned()),
                ));
            }
        }
        let Some(current) = current else {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("An active, current token is required to release an entry.".to_owned()),
            ));
        };
        if !Self::is_active(Some(&current), now) || current.generation != token.generation {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("An active, current token is required to release an entry.".to_owned()),
            ));
        }

        let target = (vault, entry);
        let removed: Vec<Scope> = current
            .scope
            .iter()
            .filter(|s| (s.vault, s.entry) == (vault, Some(entry)))
            .cloned()
            .collect();
        let pending = current.pending_change().cloned();
        let may_restore = pending.as_ref().is_some_and(|p| {
            current.released_entries.contains(&target)
                && p.items.iter().any(|item| {
                    item.group.is_none()
                        && (item.vault.is_none() || item.vault == Some(vault))
                        && (item.entry.is_none() || item.entry == Some(entry))
                })
        });

        let vault_str = uuid_text(vault);
        let entry_str = uuid_text(entry);
        let token_str = uuid_text(token.id);
        if removed.is_empty()
            && !may_restore
            && (current.released_entries.contains(&target)
                || !activity.has_provision(&token_str, &vault_str, &entry_str)?)
        {
            return Ok(ReleaseResult {
                status: "released".to_owned(),
                cancelled_change: false,
            });
        }

        let remaining: Vec<Scope> = current
            .scope
            .iter()
            .filter(|s| (s.vault, s.entry) != (vault, Some(entry)))
            .cloned()
            .collect();
        let cancelled = pending.is_some();
        let change = match pending {
            Some(mut p) => {
                p.status = ChangeStatus::Denied;
                Some(p)
            }
            None => current.change.clone(),
        };
        let mut released_set: BTreeSet<(Uuid, Uuid)> =
            current.released_entries.iter().copied().collect();
        released_set.insert(target);

        let updated = Grant {
            scope: remaining,
            generation: current.generation + 1,
            revocation_generation: current.revocation_generation + 1,
            change,
            released_entries: released_set.into_iter().collect(),
            ..current
        };
        let decision = if cancelled {
            "Released by agent · Pending permission change canceled"
        } else {
            "Released by agent"
        };
        let audit_scope = if removed.is_empty() {
            vec![Scope {
                vault,
                entry: Some(entry),
                metadata: false,
                action: None,
                revision: None,
                username: false,
                url: false,
                notes: false,
                group: None,
                edits: Vec::new(),
                uses: Vec::new(),
                origins: Vec::new(),
                use_revision: None,
                result_certificates: Vec::new(),
                ssh_host_keys: Vec::new(),
            }]
        } else {
            removed
        };

        self.record_change(
            workspace,
            activity,
            updated,
            "Release entry access",
            "Released",
            Some(&audit_scope),
            Some(&context),
            Some(decision),
            now,
        )?;
        Ok(ReleaseResult {
            status: "released".to_owned(),
            cancelled_change: cancelled,
        })
    }

    /// Transitions an active/disabled token to `disabled`, `active`, or `removed` (`grants.py:transition`).
    pub fn transition(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        grant_id: Uuid,
        target_status: GrantStatus,
        now: f64,
    ) -> PolicyResult<()> {
        let Some(record) = self.records.get(&grant_id).cloned() else {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        };
        if record.status.is_live() && Self::is_expired(&record, now) {
            self.prune_expired(workspace, activity, now, None)?;
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }
        let action = match (record.status, target_status) {
            (GrantStatus::Active, GrantStatus::Disabled) => "Disable token",
            (GrantStatus::Disabled, GrantStatus::Active) => "Re-enable token",
            (GrantStatus::Active | GrantStatus::Disabled, GrantStatus::Removed) => "Remove token",
            _ => return Err(PolicyError::protocol(ErrorCode::Revoked, None)),
        };

        let old_scope = record.scope.clone();
        let mut updated = Grant {
            status: target_status,
            generation: record.generation + 1,
            revocation_generation: record.revocation_generation + 1,
            ..record
        };
        if let Some(ref mut ch) = updated.change {
            if ch.status == ChangeStatus::Pending {
                ch.status = ChangeStatus::Denied;
            }
        }
        if target_status == GrantStatus::Disabled {
            if let Some(ref mut ext) = updated.extension {
                if ext.status == ExtensionStatus::Pending {
                    ext.status = ExtensionStatus::Denied;
                }
            }
        }
        if target_status == GrantStatus::Removed {
            updated.scope.clear();
            updated.items.clear();
            updated.change = None;
            updated.extension = None;
            updated.expires_at = None;
            updated.superseded_changes.clear();
            updated.released_entries.clear();
        }
        self.record_change(
            workspace,
            activity,
            updated,
            action,
            target_status.audit_outcome(),
            Some(&old_scope),
            None,
            None,
            now,
        )
    }

    /// Directly resets a non-expired active/disabled token's lifespan for the owner (`grants.py:extend`).
    pub fn extend(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        grant_id: Uuid,
        days: Option<u32>,
        decision: &str,
        now: f64,
    ) -> PolicyResult<Grant> {
        if let Some(d) = days {
            if !(MIN_TOKEN_LIFESPAN_DAYS..=MAX_TOKEN_LIFESPAN_DAYS).contains(&d) {
                return Err(PolicyError::Validation(format!(
                    "Choose an extension between {MIN_TOKEN_LIFESPAN_DAYS} and {MAX_TOKEN_LIFESPAN_DAYS} days."
                )));
            }
        }
        let Some(record) = self.records.get(&grant_id).cloned() else {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        };
        if record.status.is_live() && Self::is_expired(&record, now) {
            self.prune_expired(workspace, activity, now, None)?;
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }
        if !matches!(record.status, GrantStatus::Active | GrantStatus::Disabled) {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }

        let target_days = days.unwrap_or(workspace.settings.token_lifespan_days);
        let new_exp = now + (target_days as f64) * 86_400.0;
        let ext = match record.extension.clone() {
            Some(mut e) if e.status == ExtensionStatus::Pending => {
                e.status = ExtensionStatus::Active;
                Some(e)
            }
            other => other,
        };
        let updated = Grant {
            expires_at: Some(new_exp),
            extension: ext,
            ..record
        };
        self.record_change(
            workspace,
            activity,
            updated.clone(),
            "Extend token",
            "Approved",
            None,
            None,
            Some(decision),
            now,
        )?;
        Ok(updated)
    }

    /// Records or auto-approves an agent lifespan extension request (`grants.py:request_extension`).
    #[allow(clippy::too_many_arguments)]
    pub fn request_extension(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        token_id: Uuid,
        days: Option<u32>,
        attribution: Attribution,
        extension_id: Option<Uuid>,
        now: f64,
    ) -> PolicyResult<ExtensionDecisionResult> {
        let requested_days = days.unwrap_or(workspace.settings.token_lifespan_days);
        if !(MIN_TOKEN_LIFESPAN_DAYS..=MAX_TOKEN_LIFESPAN_DAYS).contains(&requested_days) {
            return Err(PolicyError::protocol(ErrorCode::InvalidRequest, None));
        }
        let Some(record) = self.records.get(&token_id).cloned() else {
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("Token credential is unrecognized.".to_owned()),
            ));
        };
        if record.status.is_live() && Self::is_expired(&record, now) {
            self.prune_expired(workspace, activity, now, None)?;
            return Err(PolicyError::protocol(
                ErrorCode::Ineligible,
                Some("Token has expired.".to_owned()),
            ));
        }
        if record.workflow.is_some() || !Self::is_active(Some(&record), now) {
            let detail = if record.workflow.is_some() {
                "Workflow tokens cannot be extended.".to_owned()
            } else {
                format!("Cannot extend token with status {:?}.", record.status)
            };
            return Err(PolicyError::protocol(ErrorCode::Ineligible, Some(detail)));
        }

        if let Some(eid) = extension_id {
            if let Some(ref existing) = record.extension {
                if existing.id == eid {
                    if existing.days != requested_days {
                        return Err(PolicyError::protocol(ErrorCode::InvalidRequest, None));
                    }
                    return Ok(ExtensionDecisionResult {
                        status: existing.status,
                        grant: record,
                    });
                }
            }
            if record.pending_extension().is_some() {
                return Err(PolicyError::protocol(
                    ErrorCode::TokenExtensionPending,
                    None,
                ));
            }
        } else if let Some(pending) = record.pending_extension() {
            if pending.days == requested_days {
                return Ok(ExtensionDecisionResult {
                    status: ExtensionStatus::Pending,
                    grant: record,
                });
            }
            return Err(PolicyError::protocol(
                ErrorCode::TokenExtensionPending,
                None,
            ));
        }

        let ext_id = extension_id.unwrap_or_else(Uuid::new_v4);
        let auto = Self::is_extension_auto_approvable(workspace, requested_days);
        if auto {
            let new_exp = Self::extension_target(&record, requested_days, now);
            let ext = ExtensionRequest {
                id: ext_id,
                requested: now,
                context: attribution.clone(),
                days: requested_days,
                status: ExtensionStatus::Active,
            };
            let updated = Grant {
                expires_at: Some(new_exp),
                extension: Some(ext),
                ..record
            };
            let decision = format!("Auto approved ({requested_days}d)");
            self.record_change(
                workspace,
                activity,
                updated.clone(),
                "Extend token",
                "Approved",
                None,
                Some(&attribution),
                Some(&decision),
                now,
            )?;
            return Ok(ExtensionDecisionResult {
                status: ExtensionStatus::Active,
                grant: updated,
            });
        }

        self.check_request_capacity()?;
        let ext = ExtensionRequest {
            id: ext_id,
            requested: now,
            context: attribution.clone(),
            days: requested_days,
            status: ExtensionStatus::Pending,
        };
        let updated = Grant {
            extension: Some(ext),
            ..record
        };
        self.record_change(
            workspace,
            activity,
            updated.clone(),
            "Request token extension",
            "Pending approval",
            None,
            Some(&attribution),
            None,
            now,
        )?;
        Ok(ExtensionDecisionResult {
            status: ExtensionStatus::Pending,
            grant: updated,
        })
    }

    /// Approves or denies a pending extension request (`grants.py:decide_extension`).
    pub fn decide_extension(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        grant_id: Uuid,
        extension_id: Uuid,
        approved: bool,
        now: f64,
    ) -> PolicyResult<Grant> {
        let Some(record) = self.records.get(&grant_id).cloned() else {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        };
        if record.status.is_live() && Self::is_expired(&record, now) {
            self.prune_expired(workspace, activity, now, None)?;
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }
        let Some(mut ext) = record.pending_extension().cloned() else {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        };
        if !matches!(record.status, GrantStatus::Active | GrantStatus::Disabled)
            || ext.id != extension_id
        {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }

        let context = ext.context.clone();
        if !approved {
            ext.status = ExtensionStatus::Denied;
            let updated = Grant {
                extension: Some(ext),
                ..record
            };
            self.record_change(
                workspace,
                activity,
                updated.clone(),
                "Deny token extension",
                "Denied",
                None,
                Some(&context),
                None,
                now,
            )?;
            return Ok(updated);
        }

        let new_exp = Self::extension_target(&record, ext.days, now);
        let days = ext.days;
        ext.status = ExtensionStatus::Active;
        let updated = Grant {
            expires_at: Some(new_exp),
            extension: Some(ext),
            ..record
        };
        let decision = format!("Approved in Access ({days}d)");
        self.record_change(
            workspace,
            activity,
            updated.clone(),
            "Extend token",
            "Approved",
            None,
            Some(&context),
            Some(&decision),
            now,
        )?;
        Ok(updated)
    }

    /// Auto-updates stale `use_revision` values on `token_id` when `auto_approve_token_rotations`
    /// is enabled (`grants.py:refresh_rotated_credential`).
    #[allow(clippy::too_many_arguments)]
    pub fn refresh_rotated_credential(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        token_id: Uuid,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        now: f64,
    ) -> PolicyResult<Option<Grant>> {
        if workspace.paused
            || !workspace.token_auto_approval_enabled("auto_approve_token_rotations")
        {
            return Ok(None);
        }
        let Some(record) = self.records.get(&token_id).cloned() else {
            return Ok(None);
        };
        if !Self::is_active(Some(&record), now)
            || record.workflow.is_some()
            || record.released_entries.contains(&(vault, entry))
        {
            return Ok(None);
        }
        let needs_refresh = record.scope.iter().any(|s| {
            s.vault == vault
                && s.entry == Some(entry)
                && !s.uses.is_empty()
                && s.use_revision.as_deref().is_some_and(|r| r != revision)
        });
        if !needs_refresh {
            return Ok(None);
        }

        let updated_scope: Vec<Scope> = record
            .scope
            .iter()
            .cloned()
            .map(|mut s| {
                if s.vault == vault && s.entry == Some(entry) && !s.uses.is_empty() {
                    s.use_revision = Some(revision.to_owned());
                }
                s
            })
            .collect();
        let updated = Grant {
            scope: updated_scope,
            ..record
        };
        self.record_change(
            workspace,
            activity,
            updated.clone(),
            "Approve token permissions",
            "Approved",
            None,
            None,
            Some("Auto approved rotated password"),
            now,
        )?;
        Ok(Some(updated))
    }

    /// Returns `true` if any credential-use scope on an active/disabled grant is stale.
    pub fn is_stale(&self, workspace: &Workspace, record: &Grant, now: f64) -> bool {
        if !matches!(record.status, GrantStatus::Active | GrantStatus::Disabled)
            || Self::is_expired(record, now)
        {
            return false;
        }
        for scope in &record.scope {
            if scope.uses.is_empty() {
                continue;
            }
            let Some(entry_id) = scope.entry else {
                return true;
            };
            let current_rev = workspace.credential_revision(scope.vault, entry_id);
            if current_rev.as_deref() != scope.use_revision.as_deref() {
                return true;
            }
        }
        false
    }

    /// Re-approves current vault credential revisions for an active or disabled grant (`grants.py:reapprove_credentials`).
    pub fn reapprove_credentials(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        grant_id: Uuid,
        now: f64,
    ) -> PolicyResult<Grant> {
        let Some(record) = self.records.get(&grant_id).cloned() else {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        };
        if record.status.is_live() && Self::is_expired(&record, now) {
            self.prune_expired(workspace, activity, now, None)?;
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }
        if !matches!(record.status, GrantStatus::Active | GrantStatus::Disabled) {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }

        let mut updated_scope = Vec::with_capacity(record.scope.len());
        for mut scope in record.scope.clone() {
            if !scope.uses.is_empty() {
                if let Some(entry_id) = scope.entry {
                    if !record.released_entries.contains(&(scope.vault, entry_id)) {
                        let rev = workspace.credential_revision(scope.vault, entry_id);
                        let stale = rev.as_deref() != scope.use_revision.as_deref();
                        if workspace.registry.get(scope.vault).is_none()
                            || workspace.session(scope.vault).is_none()
                        {
                            if stale {
                                return Err(PolicyError::Validation(
                                    "Unlock all affected vaults before re-approving current credentials.".to_owned(),
                                ));
                            }
                        } else if let Some(curr_rev) = rev {
                            if Some(curr_rev.as_str()) != scope.use_revision.as_deref() {
                                scope.use_revision = Some(curr_rev);
                            }
                        }
                    }
                }
            }
            updated_scope.push(scope);
        }

        if updated_scope == record.scope {
            return Err(PolicyError::Validation(
                "All approved credentials are already current.".to_owned(),
            ));
        }

        let updated = Grant {
            scope: updated_scope,
            ..record
        };
        self.record_change(
            workspace,
            activity,
            updated.clone(),
            "Approve token permissions",
            "Approved",
            None,
            None,
            Some("Re-approved current credential in Access"),
            now,
        )?;
        Ok(updated)
    }

    fn origin_pins(
        record: &Grant,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        is_ssh: bool,
        required_uses: &[CredentialUse],
    ) -> Vec<Option<String>> {
        let mut pins = Vec::new();
        for scope in &record.scope {
            if scope.vault == vault
                && scope.entry == Some(entry)
                && scope.use_revision.as_deref() == Some(revision)
                && scope.uses.iter().any(|u| required_uses.contains(u))
                && scope.origins.iter().any(|o| o == origin)
            {
                let map = if is_ssh {
                    &scope.ssh_host_keys
                } else {
                    &scope.result_certificates
                };
                let found = map
                    .iter()
                    .find(|(o, _)| o == origin)
                    .map(|(_, fp)| fp.clone());
                pins.push(found);
            }
        }
        pins
    }

    #[allow(clippy::too_many_arguments)]
    fn pin_status(
        record: &Grant,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        fingerprint: &str,
        is_ssh: bool,
        required_uses: &[CredentialUse],
    ) -> (Vec<Option<String>>, bool, bool, bool) {
        let pins = Self::origin_pins(
            record,
            vault,
            entry,
            revision,
            origin,
            is_ssh,
            required_uses,
        );
        let trusted = !pins.is_empty() && pins.iter().all(|p| p.as_deref() == Some(fingerprint));
        let first_pin = !pins.is_empty() && pins.iter().all(Option::is_none);
        let changed_pin = !pins.is_empty() && pins.iter().any(Option::is_some) && !trusted;
        (pins, trusted, first_pin, changed_pin)
    }

    /// Returns TLS certificate pins on `record` matching `(vault, entry, revision, origin)`.
    pub fn result_certificate_pins(
        record: &Grant,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
    ) -> Vec<Option<String>> {
        Self::origin_pins(
            record,
            vault,
            entry,
            revision,
            origin,
            false,
            &[CredentialUse::Https, CredentialUse::HttpsResults],
        )
    }

    /// Returns `(pins, trusted, first_pin, changed_pin)` for a TLS certificate fingerprint.
    pub fn result_certificate_status(
        record: &Grant,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        fingerprint: &str,
    ) -> (Vec<Option<String>>, bool, bool, bool) {
        Self::pin_status(
            record,
            vault,
            entry,
            revision,
            origin,
            fingerprint,
            false,
            &[CredentialUse::Https, CredentialUse::HttpsResults],
        )
    }

    /// Returns `true` when every matching TLS pin equals `fingerprint`.
    pub fn result_certificate_trusted(
        record: &Grant,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        fingerprint: &str,
    ) -> bool {
        let (_, trusted, _, _) =
            Self::result_certificate_status(record, vault, entry, revision, origin, fingerprint);
        trusted
    }

    /// Evaluates TLS certificate pinning status and auto-pin policy for `(vault, entry, revision, origin)`.
    #[allow(clippy::too_many_arguments)]
    pub fn result_certificate_auto_pin(
        &self,
        workspace: &Workspace,
        record: &Grant,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        fingerprint: &str,
    ) -> (Vec<Option<String>>, bool, bool) {
        let required = [CredentialUse::Https, CredentialUse::HttpsResults];
        let (pins, trusted, first_pin, changed_pin) = Self::pin_status(
            record,
            vault,
            entry,
            revision,
            origin,
            fingerprint,
            false,
            &required,
        );
        let auto_pin = (first_pin
            && workspace.scoped_auto_approval_enabled(ScopedAutoApprovalKey::TlsFirstPin))
            || (changed_pin
                && workspace.scoped_auto_approval_enabled(ScopedAutoApprovalKey::TlsCertRepin));
        (pins, trusted, auto_pin)
    }

    /// Returns SSH host key pins on `record` matching `(vault, entry, revision, origin)`.
    pub fn ssh_host_key_pins(
        record: &Grant,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
    ) -> Vec<Option<String>> {
        Self::origin_pins(
            record,
            vault,
            entry,
            revision,
            origin,
            true,
            &[CredentialUse::SshExec, CredentialUse::SshSftp],
        )
    }

    /// Returns `(pins, trusted, first_pin, changed_pin)` for an SSH host key fingerprint.
    pub fn ssh_host_key_status(
        record: &Grant,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        fingerprint: &str,
    ) -> (Vec<Option<String>>, bool, bool, bool) {
        Self::pin_status(
            record,
            vault,
            entry,
            revision,
            origin,
            fingerprint,
            true,
            &[CredentialUse::SshExec, CredentialUse::SshSftp],
        )
    }

    /// Returns `true` when every matching SSH host key pin equals `fingerprint`.
    pub fn ssh_host_key_trusted(
        record: &Grant,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        fingerprint: &str,
    ) -> bool {
        let (_, trusted, _, _) =
            Self::ssh_host_key_status(record, vault, entry, revision, origin, fingerprint);
        trusted
    }

    /// Evaluates SSH host key pinning status and auto-pin policy for `(vault, entry, revision, origin)`.
    #[allow(clippy::too_many_arguments)]
    pub fn ssh_host_key_auto_pin(
        &self,
        workspace: &Workspace,
        record: &Grant,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        fingerprint: &str,
    ) -> (Vec<Option<String>>, bool, bool) {
        let required = [CredentialUse::SshExec, CredentialUse::SshSftp];
        let (pins, trusted, first_pin, changed_pin) = Self::pin_status(
            record,
            vault,
            entry,
            revision,
            origin,
            fingerprint,
            true,
            &required,
        );
        let auto_pin = (first_pin
            && workspace.scoped_auto_approval_enabled(ScopedAutoApprovalKey::SshFirstPin))
            || (changed_pin
                && workspace.scoped_auto_approval_enabled(ScopedAutoApprovalKey::SshKeyRepin));
        (pins, trusted, auto_pin)
    }

    /// Records an owner-approved or auto-pinned TLS certificate fingerprint onto matching scopes.
    #[allow(clippy::too_many_arguments)]
    pub fn trust_result_certificate(
        &mut self,
        grant_id: Uuid,
        generation: u64,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        fingerprint: &str,
        expected: &[Option<String>],
        now: f64,
    ) -> PolicyResult<()> {
        self.trust_origin_pin(
            grant_id,
            generation,
            vault,
            entry,
            revision,
            origin,
            fingerprint,
            expected,
            false,
            &[CredentialUse::Https, CredentialUse::HttpsResults],
            now,
        )
    }

    /// Records an owner-approved or auto-pinned SSH host key fingerprint onto matching scopes.
    #[allow(clippy::too_many_arguments)]
    pub fn trust_ssh_host_key(
        &mut self,
        grant_id: Uuid,
        generation: u64,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        fingerprint: &str,
        expected: &[Option<String>],
        now: f64,
    ) -> PolicyResult<()> {
        self.trust_origin_pin(
            grant_id,
            generation,
            vault,
            entry,
            revision,
            origin,
            fingerprint,
            expected,
            true,
            &[CredentialUse::SshExec, CredentialUse::SshSftp],
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn trust_origin_pin(
        &mut self,
        grant_id: Uuid,
        generation: u64,
        vault: Uuid,
        entry: Uuid,
        revision: &str,
        origin: &str,
        fingerprint: &str,
        expected: &[Option<String>],
        is_ssh: bool,
        required_uses: &[CredentialUse],
        now: f64,
    ) -> PolicyResult<()> {
        if !is_lower_sha256_hex(fingerprint) {
            return Err(PolicyError::Validation(
                "Pin fingerprint must be 64 lowercase hex characters.".to_owned(),
            ));
        }
        let Some(record) = self.records.get(&grant_id).cloned() else {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        };
        if !Self::is_active(Some(&record), now) || record.generation != generation {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }
        let pins = Self::origin_pins(
            &record,
            vault,
            entry,
            revision,
            origin,
            is_ssh,
            required_uses,
        );
        if pins.is_empty()
            || (pins.as_slice() != expected
                && pins.iter().any(|p| p.as_deref() != Some(fingerprint)))
        {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }
        let mut matched = false;
        let mut new_scopes = Vec::with_capacity(record.scope.len());
        for mut scope in record.scope.clone() {
            if scope.vault == vault
                && scope.entry == Some(entry)
                && scope.use_revision.as_deref() == Some(revision)
                && scope.uses.iter().any(|u| required_uses.contains(u))
                && scope.origins.iter().any(|o| o == origin)
            {
                let target_map = if is_ssh {
                    &mut scope.ssh_host_keys
                } else {
                    &mut scope.result_certificates
                };
                if let Some(pair) = target_map.iter_mut().find(|(o, _)| o == origin) {
                    pair.1 = fingerprint.to_owned();
                } else {
                    target_map.push((origin.to_owned(), fingerprint.to_owned()));
                    target_map.sort();
                }
                scope = scope.validated()?;
                matched = true;
            }
            new_scopes.push(scope);
        }
        if !matched {
            return Err(PolicyError::protocol(ErrorCode::Revoked, None));
        }
        self.put_record(Grant {
            scope: new_scopes,
            ..record
        })
    }

    /// Evaluates whether a token extension of `days` auto-approves under current policy.
    pub fn is_extension_auto_approvable(workspace: &Workspace, days: u32) -> bool {
        !workspace.paused
            && workspace.token_auto_approval_enabled("auto_approve_token_extensions")
            && (days <= workspace.settings.token_lifespan_days
                || workspace.token_auto_approval_enabled("auto_approve_extended_lifespans"))
    }

    /// Evaluates whether `target` can be auto-approved under `workspace` and `self` grant state.
    pub fn is_auto_approvable(
        &self,
        workspace: &Workspace,
        target: &AutoApprovalTarget<'_>,
        now: f64,
    ) -> bool {
        if workspace.paused {
            return false;
        }
        match target {
            AutoApprovalTarget::Enrollment { items } => {
                if !workspace.token_auto_approval_enabled("auto_approve_tokens") {
                    return false;
                }
                let allow_uses =
                    workspace.token_auto_approval_enabled("auto_approve_token_credential_uses");
                self.automatic_choices(workspace, items, allow_uses)
                    .is_some()
            }
            AutoApprovalTarget::PermissionChange {
                token_id,
                items,
                mode,
            } => {
                let Some(record) = self.records.get(token_id) else {
                    return false;
                };
                if !Self::is_active(Some(record), now) {
                    return false;
                }
                let effective_items = if *mode == ChangeMode::Add {
                    match Self::merge_add_items(&record.scope, items) {
                        Ok(m) => m,
                        Err(_) => return false,
                    }
                } else {
                    items.to_vec()
                };
                let mut choices = None;
                if workspace.token_auto_approval_enabled("auto_approve_token_changes") {
                    let allow_uses =
                        workspace.token_auto_approval_enabled("auto_approve_token_credential_uses");
                    choices = self.automatic_choices(workspace, &effective_items, allow_uses);
                }
                if choices.is_none()
                    && workspace.token_auto_approval_enabled("auto_approve_token_rotations")
                {
                    if let Some(candidate) =
                        self.automatic_choices(workspace, &effective_items, true)
                    {
                        let mut old_counts: BTreeMap<ScopeNoRevisionKey<'_>, usize> =
                            BTreeMap::new();
                        for s in &record.scope {
                            *old_counts.entry(s.without_revision_key()).or_insert(0) += 1;
                        }
                        let mut new_counts: BTreeMap<ScopeNoRevisionKey<'_>, usize> =
                            BTreeMap::new();
                        for c in &candidate {
                            *new_counts
                                .entry(c.scope.without_revision_key())
                                .or_insert(0) += 1;
                        }
                        if old_counts == new_counts {
                            choices = Some(candidate);
                        }
                    }
                }
                let Some(selected) = choices else {
                    return false;
                };
                let scopes: Vec<Scope> = selected.into_iter().map(|c| c.scope).collect();
                workspace.token_auto_approval_enabled("auto_approve_released_entry_restores")
                    || !Self::restores_released_entry(record, &scopes)
            }
            AutoApprovalTarget::Extension { days } => {
                Self::is_extension_auto_approvable(workspace, *days)
            }
            AutoApprovalTarget::BrokerAction { operation } => {
                if *operation == "read_results" {
                    !workspace.requires_review("read_results")
                        && !workspace.requires_review("use_https")
                } else {
                    !workspace.requires_review(operation)
                }
            }
            AutoApprovalTarget::ScopedAction { operation } => {
                workspace.scoped_auto_approval_enabled(operation)
            }
            AutoApprovalTarget::GuestAction { operation } => {
                workspace.guest_auto_approval_enabled(operation)
            }
            AutoApprovalTarget::Edit { token, request } => {
                crate::edits::EditPolicy::is_auto_approvable(workspace, token, request)
            }
            AutoApprovalTarget::HttpsResultsWriteOnce {
                token,
                vault,
                entry,
                use_revision,
                origin,
                certificate_sha256,
            } => {
                if !Self::is_active(Some(token), now)
                    || !workspace.scoped_auto_approval_enabled("https_write_once")
                {
                    return false;
                }
                let matching: Vec<&Scope> = token
                    .scope
                    .iter()
                    .filter(|s| {
                        s.vault == *vault
                            && s.entry == Some(*entry)
                            && s.uses.contains(&CredentialUse::HttpsResults)
                            && s.origins.iter().any(|o| o == origin)
                    })
                    .collect();
                let standing_write = workspace
                    .token_auto_approval_enabled("auto_approve_expanded_scoped_actions")
                    || matching.iter().any(|s| {
                        s.uses.contains(&CredentialUse::Https)
                            && s.use_revision.as_deref() == Some(*use_revision)
                    });
                if !standing_write {
                    return false;
                }
                if let Some(pin) = certificate_sha256 {
                    let (_, trusted, auto_pin) = self.result_certificate_auto_pin(
                        workspace,
                        token,
                        *vault,
                        *entry,
                        use_revision,
                        origin,
                        pin,
                    );
                    trusted || auto_pin
                } else {
                    true
                }
            }
        }
    }

    /// Updates `last_used` timestamp if `record` is still active at the same generation (`grants.py:used`).
    pub fn mark_used(&mut self, grant_id: Uuid, generation: u64, now: f64) -> PolicyResult<()> {
        if let Some(current) = self.records.get(&grant_id).cloned() {
            if current.generation == generation && Self::is_active(Some(&current), now) {
                let updated = Grant {
                    last_used: Some(now.max(current.last_used.unwrap_or(0.0))),
                    ..current
                };
                self.put_record(updated)?;
            }
        }
        Ok(())
    }

    /// Returns all live grants sorted pending-first, newest-first (`grants.py:rows`).
    pub fn rows(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        now: f64,
    ) -> PolicyResult<Vec<Grant>> {
        if self
            .records
            .values()
            .any(|row| row.status.is_live() && Self::is_expired(row, now))
        {
            self.prune_expired(workspace, activity, now, None)?;
        }
        let mut live: Vec<Grant> = self
            .records
            .values()
            .filter(|row| row.status.is_live())
            .cloned()
            .collect();
        live.sort_by(|a, b| {
            (a.status != GrantStatus::Pending)
                .cmp(&(b.status != GrantStatus::Pending))
                .then_with(|| {
                    b.requested
                        .partial_cmp(&a.requested)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(live)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_change(
        &mut self,
        workspace: &Workspace,
        activity: &ActivityStore,
        record: Grant,
        action: &str,
        outcome: &str,
        target_scope: Option<&[Scope]>,
        context: Option<&Attribution>,
        decision: Option<&str>,
        now: f64,
    ) -> PolicyResult<()> {
        let scope_items = target_scope.unwrap_or(&record.scope);
        let scope_text = scope_items
            .iter()
            .map(Scope::audit_summary)
            .collect::<Vec<_>>()
            .join(", ");

        let target = Self::audit_target(workspace, scope_items);
        let token_str = uuid_text(record.id);
        let ctx = context.unwrap_or(&record.context);
        let vault_id_str = target.vault_id.map(uuid_text);
        let entry_str = target.entry.map(uuid_text);
        let group_str = target.group_id.map(uuid_text);

        let event_id = activity.begin_at(
            BeginActivity {
                uid: record.uid,
                os_sid: record.os_sid.as_deref(),
                context: ctx,
                action,
                destination: None,
                entry: entry_str.as_deref(),
                vault: target.vault.as_deref(),
                vault_id: vault_id_str.as_deref(),
                token: Some(&token_str),
                agent: Some(&record.identity),
                project: Some(&record.project),
                scope: if scope_text.is_empty() {
                    None
                } else {
                    Some(&scope_text)
                },
                folder: target.folder.as_deref(),
                entry_title: target.entry_title.as_deref(),
                group_id: group_str.as_deref(),
                edit_request_id: None,
                workflow_id: None,
                workflow_step: None,
            },
            now,
        )?;
        if let Some(dec) = decision {
            activity.authorize(event_id, dec)?;
        }
        self.put_record(record)?;
        activity.finish(
            event_id,
            FinishActivity {
                outcome,
                ..Default::default()
            },
        )
    }

    fn audit_target(workspace: &Workspace, scope_items: &[Scope]) -> AuditTarget {
        let vault_ids: BTreeSet<Uuid> = scope_items.iter().map(|s| s.vault).collect();
        if vault_ids.is_empty() {
            return AuditTarget::default();
        }
        if vault_ids.len() > 1 {
            return AuditTarget {
                vault: Some("Multiple vaults".to_owned()),
                entry_title: Some("Multiple keys".to_owned()),
                ..Default::default()
            };
        }
        let vault_id = *vault_ids.iter().next().unwrap();
        let vault_name = workspace.registry.get(vault_id).map(|r| r.name.clone());
        let resources: BTreeSet<(Option<Uuid>, Option<Uuid>)> =
            scope_items.iter().map(|s| (s.entry, s.group)).collect();
        if resources.len() > 1 {
            let any_group = resources.iter().any(|(_, g)| g.is_some());
            return AuditTarget {
                vault_id: Some(vault_id),
                vault: vault_name,
                entry_title: Some(if any_group {
                    "Multiple resources".to_owned()
                } else {
                    "Multiple keys".to_owned()
                }),
                ..Default::default()
            };
        }
        let (entry_opt, group_opt) = *resources.iter().next().unwrap();
        let session = workspace.session(vault_id);
        if let Some(gid) = group_opt {
            AuditTarget {
                vault_id: Some(vault_id),
                vault: vault_name,
                group_id: Some(gid),
                folder: session.map(|s| folder_label(group_location(&s.groups, gid))),
                ..Default::default()
            }
        } else if let Some(eid) = entry_opt {
            let (folder, entry_title) = match session {
                Some(s) => entry_target_labels(
                    s.entries.iter().map(|e| EntryLabelRef {
                        id: e.id,
                        title: &e.title,
                        group_path: &e.group_path,
                    }),
                    eid,
                ),
                None => (None, None),
            };
            AuditTarget {
                vault_id: Some(vault_id),
                vault: vault_name,
                entry: Some(eid),
                folder,
                entry_title,
                ..Default::default()
            }
        } else {
            AuditTarget {
                vault_id: Some(vault_id),
                vault: vault_name,
                ..Default::default()
            }
        }
    }
}

#[derive(Default)]
struct AuditTarget {
    vault_id: Option<Uuid>,
    vault: Option<String>,
    entry: Option<Uuid>,
    group_id: Option<Uuid>,
    folder: Option<String>,
    entry_title: Option<String>,
}
