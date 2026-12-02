//! Core [`ScopedBroker`] orchestration: sliding-window rate limits, bounded command concurrency,
//! fail-closed envelope & parameter checks, discovery, enrollment, access projection, credential
//! execution, write receipts, and vault edit workflows.

use async_trait::async_trait;
use keeper_core::contracts::{BodyEncoding, ProvisionAccountFields, ProvisionAccountPayload};
use keeper_core::json_guard::{canonical_json_ascii, REQUEST_MAX_DEPTH};
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::{
    ErrorCode, ProtocolError, ENTRY_FIELDS, PROTOCOL_VERSION, UPLOAD_LIMIT,
};
use keeper_core::scrub::scrub_multiline_output;
use keeper_core::totp::entry_totp;
use keeper_core::usage::{
    CredentialUse, EditOperation, EditRequest, HttpMethod, HttpsAuth, PasswordSource,
    UsageDescriptor,
};
use keeper_policy::{
    now_unix_secs, ActionType, ActivityStore, Approval, ApprovalOutcome, ApprovalQueue,
    Attribution, AutoApprovalTarget, BeginActivity, ChangeMode, Choice, ClaimOutcome, EditPolicy,
    EditPreview, EnrollRequest, ExtensionStatus, FinishActivity, Grant, GrantStatus, GrantStore,
    Item, ReviewActionKey, Scope, ScopedAutoApprovalKey, UnlockedEntrySnapshot,
    UnlockedVaultSnapshot, Workspace,
};
use keeper_transports::contract::{
    AccountProvisionRequest, BrowserSignInSpec, HttpsActionRequest, HttpsResultRequest,
    SecretMaterial, TransportBackend, TransportError,
};
use keeper_vault::{
    EditCommitOutcome, OwnerSnapshot, SecretPayload, SecretPurpose, SecretText, VaultEditSpec,
};
use keeper_win_sandbox::appcontainer::{CommandSandboxSpec, NetworkTransportSpec};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{protocol_error_to_json, BrokerError, BrokerResult};
use crate::util::{
    decode_base64, opt_bool_field, opt_i64_field, opt_string_field, opt_uuid_field, proto_err,
    reject_token_echo_in_params, reject_unknown_keys, req_nonempty_str, req_u64_field,
    req_uuid_field, scrub_detail, sha256_hex, uuid_str, validate_params_safe,
};
use crate::vault_provider::VaultSecretProvider;

/// Sliding window size for broker rate limits (`60s`).
pub const RATE_LIMIT_WINDOW_SECS: u64 = 60;
/// Maximum requests allowed per token/caller within `RATE_LIMIT_WINDOW_SECS` (`48`).
pub const TOKEN_RATE_LIMIT: usize = 48;
/// Maximum requests allowed broker-wide per caller tier within `RATE_LIMIT_WINDOW_SECS` (`240`).
pub const BROKER_RATE_LIMIT: usize = 240;
/// Concurrent sandboxed command execution slots (`BoundedSemaphore(2)` parity).
pub const COMMAND_SEMAPHORE_LIMIT: usize = 2;

const RATE_LIMIT_ACTION: &str = "Broker request rate limit";

/// Verified OS caller identity bound to an incoming transport connection or in-process call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallerIdentity {
    /// UNIX user ID (or `0` on Windows named pipes).
    pub uid: i64,
    /// Optional Windows SID (`S-1-...`).
    pub os_sid: Option<String>,
}

/// Request execution context passed into broker dispatchers.
#[derive(Clone)]
pub struct BrokerRequestContext {
    /// OS caller identity (`uid` + optional Windows SID).
    pub caller: CallerIdentity,
    /// Optional binary payload read during the two-phase `{"upload":true}` handshake.
    pub upload: Option<Vec<u8>>,
    /// Client/peer connection liveness predicate checked by blocking approval waits.
    pub live: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Optional explicit rate-limit key for anonymous/unauthenticated callers.
    pub client_key: String,
}

impl Default for BrokerRequestContext {
    fn default() -> Self {
        Self {
            caller: CallerIdentity::default(),
            upload: None,
            live: Arc::new(|| true),
            client_key: "default".to_owned(),
        }
    }
}

/// Request delivered to a sandboxed [`CommandRunner`].
#[derive(Debug, Clone)]
pub struct CommandRequest {
    /// Validated command argv (`command[0]` is a Windows trusted-root executable path).
    pub command: Vec<String>,
    /// Optional stdin secret/input string (used by `local_command` / `ActionType::Stdin`).
    pub stdin: Option<Zeroizing<String>>,
    /// Optional binary input bytes streamed via two-phase upload (`networked_command` `input_base64`).
    pub input_bytes: Option<Zeroizing<Vec<u8>>>,
    /// Optional allowed outbound origin for `networked_command`.
    pub origin: Option<String>,
    /// Askpass environment variable name for `networked_command`.
    pub prompt_variable: Option<String>,
    /// Optional expected substring in the prompt.
    pub prompt_contains: Option<String>,
    /// Additional safe non-secret environment variables.
    pub environment: BTreeMap<String, String>,
    /// Secret material available inside the sandboxed process.
    pub secret: SecretMaterial,
    /// Windows AppContainer & Job Object sandbox specification.
    pub spec: CommandSandboxSpec,
    /// Whether command outcome details are masked (`"dispatched"` vs detailed status).
    pub opaque: bool,
}

/// Execution result returned by a [`CommandRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutcome {
    /// Wire outcome (`"dispatched"`, `"succeeded"`, `"failed"`, or `"uncertain"`).
    pub outcome: String,
}

/// Abstraction over sandboxed command execution (Windows AppContainer in production, mockable in tests).
#[async_trait]
pub trait CommandRunner: Send + Sync {
    /// Executes a validated command inside its sandbox specification.
    async fn run(&self, request: CommandRequest) -> BrokerResult<CommandOutcome>;
}

/// Production [`CommandRunner`] enforcing [`CommandSandboxSpec`] validation and Windows AppContainer
/// + Job Object isolation on Windows hosts (failing closed on non-Windows hosts).
#[derive(Debug, Default)]
pub struct SandboxCommandRunner;

#[async_trait]
impl CommandRunner for SandboxCommandRunner {
    async fn run(&self, request: CommandRequest) -> BrokerResult<CommandOutcome> {
        crate::sandbox::run_sandboxed_command(request).await
    }
}

/// Caller classification used to separate active-token and unapproved rate limit pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallerTier {
    Active,
    Unapproved,
}

/// Sliding-window rate limiter separating active token callers from unapproved callers.
#[derive(Debug)]
pub(crate) struct RateLimiter {
    window: Duration,
    per_caller_limit: usize,
    global_limit: usize,
    active_callers: HashMap<String, VecDeque<Instant>>,
    active_global: VecDeque<Instant>,
    unapproved_callers: HashMap<String, VecDeque<Instant>>,
    unapproved_global: VecDeque<Instant>,
    clock_offset: Duration,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(
            Duration::from_secs(RATE_LIMIT_WINDOW_SECS),
            TOKEN_RATE_LIMIT,
            BROKER_RATE_LIMIT,
        )
    }
}

impl RateLimiter {
    /// Creates a new sliding-window rate limiter with custom bounds.
    pub(crate) fn new(window: Duration, per_caller_limit: usize, global_limit: usize) -> Self {
        Self {
            window,
            per_caller_limit,
            global_limit,
            active_callers: HashMap::new(),
            active_global: VecDeque::new(),
            unapproved_callers: HashMap::new(),
            unapproved_global: VecDeque::new(),
            clock_offset: Duration::ZERO,
        }
    }

    /// Advances the internal monotonic clock offset (useful in fast deterministic tests).
    pub(crate) fn advance_by(&mut self, delta: Duration) {
        self.clock_offset += delta;
    }

    fn now(&self) -> Instant {
        Instant::now() + self.clock_offset
    }

    fn prune_queue(q: &mut VecDeque<Instant>, cutoff: Instant) {
        while let Some(&front) = q.front() {
            if front <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
    }

    /// Checks and records one request for `(tier, caller_key)` within the sliding window.
    pub(crate) fn check_and_record(
        &mut self,
        tier: CallerTier,
        caller_key: &str,
    ) -> Result<(), ()> {
        let now = self.now();
        let cutoff = now.checked_sub(self.window).unwrap_or(now);

        let (callers, global) = match tier {
            CallerTier::Active => (&mut self.active_callers, &mut self.active_global),
            CallerTier::Unapproved => (&mut self.unapproved_callers, &mut self.unapproved_global),
        };

        Self::prune_queue(global, cutoff);
        let entry = callers.entry(caller_key.to_owned()).or_default();
        Self::prune_queue(entry, cutoff);

        if entry.len() >= self.per_caller_limit || global.len() >= self.global_limit {
            return Err(());
        }

        entry.push_back(now);
        global.push_back(now);
        Ok(())
    }
}

/// Pending TLS certificate or SSH host-key pin approved for persistence strictly AFTER
/// the transport call connects and verifies the remote peer presented the exact fingerprint.
#[derive(Debug, Clone)]
pub(crate) struct PendingPinCommit {
    pub(crate) grant_id: Uuid,
    pub(crate) generation: u64,
    pub(crate) vault_id: Uuid,
    pub(crate) entry_id: Uuid,
    pub(crate) revision: String,
    pub(crate) origin: String,
    pub(crate) fingerprint: String,
    pub(crate) expected: Vec<Option<String>>,
}

/// Replaces any existing pin for `origin` in `pins` with `(origin, fingerprint)`.
pub(crate) fn replace_origin_pin(
    pins: &mut Vec<(String, String)>,
    origin: &str,
    fingerprint: &str,
) {
    pins.retain(|(o, _)| o != origin);
    pins.push((origin.to_owned(), fingerprint.to_owned()));
}

/// Synchronized persistent/in-memory policy state guarded by [`ScopedBroker`].
pub struct BrokerState {
    /// Policy workspace (`access.json`, `workspace.json`, `discovery.json`, unlocked snapshots).
    pub workspace: Workspace,
    /// Persistent grant store (`tokens.json`).
    pub grants: GrantStore,
    /// Persistent SQLite activity, edit request, write receipt, and workflow ledger.
    pub activity: ActivityStore,
}

struct ScopedBrokerInner {
    state: Mutex<BrokerState>,
    approvals: Arc<ApprovalQueue>,
    vault: Arc<dyn VaultSecretProvider>,
    transport: Arc<dyn TransportBackend>,
    command_runner: Arc<dyn CommandRunner>,
    command_slots: Arc<Semaphore>,
    rate_limiter: Mutex<RateLimiter>,
    next_approval_id: AtomicI64,
    change_tx: watch::Sender<u64>,
}

/// Thread-safe scoped credential broker coordinating policy, vault access, transport actions,
/// rate limiting, concurrency slots, and fail-closed SQLite audit logging.
#[derive(Clone)]
pub struct ScopedBroker {
    inner: Arc<ScopedBrokerInner>,
}

impl ScopedBroker {
    /// Constructs a new [`ScopedBroker`] around existing policy stores and backend providers.
    pub fn new(
        workspace: Workspace,
        grants: GrantStore,
        activity: ActivityStore,
        approvals: Arc<ApprovalQueue>,
        vault: Arc<dyn VaultSecretProvider>,
        transport: Arc<dyn TransportBackend>,
        command_runner: Arc<dyn CommandRunner>,
    ) -> Self {
        let (change_tx, _) = watch::channel(0u64);
        Self {
            inner: Arc::new(ScopedBrokerInner {
                state: Mutex::new(BrokerState {
                    workspace,
                    grants,
                    activity,
                }),
                approvals,
                vault,
                transport,
                command_runner,
                command_slots: Arc::new(Semaphore::new(COMMAND_SEMAPHORE_LIMIT)),
                rate_limiter: Mutex::new(RateLimiter::default()),
                next_approval_id: AtomicI64::new(1),
                change_tx,
            }),
        }
    }

    /// Returns a clone of the shared owner [`ApprovalQueue`].
    pub fn approvals(&self) -> Arc<ApprovalQueue> {
        Arc::clone(&self.inner.approvals)
    }

    /// Returns a clone of the shared [`VaultSecretProvider`].
    pub fn vault_provider(&self) -> Arc<dyn VaultSecretProvider> {
        Arc::clone(&self.inner.vault)
    }

    /// Returns a clone of the shared [`TransportBackend`].
    pub fn transport_backend(&self) -> Arc<dyn TransportBackend> {
        Arc::clone(&self.inner.transport)
    }

    /// Acquires the short critical-section mutex over [`BrokerState`].
    pub fn lock_state(&self) -> parking_lot::MutexGuard<'_, BrokerState> {
        self.inner.state.lock()
    }

    /// Acquires one non-blocking command slot (`BoundedSemaphore(2)`) or returns [`ErrorCode::Busy`].
    pub fn try_acquire_command_slot(&self) -> Result<OwnedSemaphorePermit, ProtocolError> {
        self.inner
            .command_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                proto_err(
                    ErrorCode::Busy,
                    "Maximum concurrent command executions reached; try again shortly.",
                )
            })
    }

    /// Advances the internal rate-limiter monotonic clock for deterministic tests.
    pub fn advance_rate_limit_clock(&self, delta: Duration) {
        self.inner.rate_limiter.lock().advance_by(delta);
    }

    /// Allocates the next monotonic owner-approval ticket identifier.
    pub(crate) fn next_approval_id(&self) -> i64 {
        self.inner.next_approval_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Returns the monotonic workspace/vault/grant/activity change revision.
    pub fn state_revision(&self) -> u64 {
        *self.inner.change_tx.borrow()
    }

    /// Subscribes to immediate broker state-change notifications (edits, vault syncs, grants,
    /// activity).
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.inner.change_tx.subscribe()
    }

    /// Advances the state-change revision and wakes all subscribers (such as the desktop UI).
    pub fn notify_state_changed(&self) {
        self.inner.change_tx.send_modify(|rev| {
            *rev = rev.wrapping_add(1);
        });
    }

    /// Syncs an unlocked vault's [`OwnerSnapshot`] into [`Workspace::sessions`].
    pub fn sync_unlocked_vault(&self, vault_id: Uuid, snapshot: OwnerSnapshot) {
        let converted = convert_owner_snapshot(snapshot);
        {
            let mut state = self.inner.state.lock();
            state.workspace.set_unlocked_session(vault_id, converted);
        }
        self.notify_state_changed();
    }

    /// Marks `vault_id` as locked in [`Workspace`] and inside the vault provider.
    pub async fn lock_vault(&self, vault_id: Uuid) -> BrokerResult<()> {
        self.inner.vault.lock_vault(vault_id).await?;
        {
            let mut state = self.inner.state.lock();
            state.workspace.lock(vault_id);
        }
        self.notify_state_changed();
        Ok(())
    }

    /// Pauses or resumes agent access across all vaults.
    pub fn set_paused(&self, paused: bool, persist: bool) -> BrokerResult<()> {
        {
            let mut state = self.inner.state.lock();
            state.workspace.pause(paused, persist)?;
        }
        self.notify_state_changed();
        Ok(())
    }

    /// Owner-side helper to approve a pending enrollment or permission-change grant.
    ///
    /// When `choices` is `None`, builds concrete [`Choice`] permissions for each requested item in
    /// the grant via [`GrantStore::choices`].
    pub fn approve_grant(
        &self,
        token_id: Uuid,
        choices: Option<Vec<Choice>>,
        change_id: Option<Uuid>,
    ) -> BrokerResult<Grant> {
        let now = now_unix_secs();
        let mut state = self.inner.state.lock();
        let resolved_choices = match choices {
            Some(c) => c,
            None => {
                let record = state
                    .grants
                    .get(token_id)
                    .cloned()
                    .ok_or_else(|| proto_err(ErrorCode::Revoked, "Grant not found."))?;
                let items = match change_id {
                    Some(cid) => record
                        .change
                        .as_ref()
                        .filter(|ch| ch.id == cid)
                        .map(|ch| ch.items.clone())
                        .unwrap_or(record.items.clone()),
                    None => record.items.clone(),
                };
                let mut built = Vec::new();
                for item in &items {
                    let candidates = state.grants.choices(&state.workspace, item);
                    if let Some(first) = candidates.into_iter().next() {
                        built.push(first);
                    }
                }
                built
            }
        };
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        grants.decide(
            workspace,
            activity,
            token_id,
            Some(resolved_choices),
            change_id,
            now,
        )?;
        let grant = grants
            .get(token_id)
            .cloned()
            .ok_or_else(|| proto_err(ErrorCode::Unavailable, "Grant missing after approval."))?;
        drop(state);
        self.notify_state_changed();
        Ok(grant)
    }

    /// Owner-side helper to deny a pending enrollment or permission-change grant.
    pub fn deny_grant(&self, token_id: Uuid, change_id: Option<Uuid>) -> BrokerResult<Grant> {
        let now = now_unix_secs();
        let mut state = self.inner.state.lock();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        grants.decide(workspace, activity, token_id, None, change_id, now)?;
        let grant = grants
            .get(token_id)
            .cloned()
            .ok_or_else(|| proto_err(ErrorCode::Unavailable, "Grant missing after denial."))?;
        drop(state);
        self.notify_state_changed();
        Ok(grant)
    }

    /// Owner-side helper to approve and apply a pending [`EditRequest`].
    pub async fn approve_edit(
        &self,
        token_id: Uuid,
        request_id: Uuid,
        owner_password: Option<String>,
    ) -> BrokerResult<keeper_policy::EditResponse> {
        let vault = Arc::clone(&self.inner.vault);
        let inner = Arc::clone(&self.inner);
        let handle = Handle::current();
        let pw_for_task = owner_password.clone();

        let (resp, post_vault_update) = tokio::task::spawn_blocking(move || -> BrokerResult<_> {
            let now = now_unix_secs();
            let mut state = inner.state.lock();
            let preview = {
                let BrokerState {
                    workspace,
                    activity,
                    ..
                } = &*state;
                EditPolicy::preview(workspace, activity, token_id, request_id)?
            };
            let vault_id = preview.record.request.vault;
            let old_username = preview
                .record
                .request
                .entry
                .and_then(|eid| {
                    state.workspace.session(vault_id).and_then(|sess| {
                        sess.entries
                            .iter()
                            .find(|e| e.id == eid)
                            .map(|e| e.username.clone())
                    })
                })
                .unwrap_or_default();
            let mut commit_outcome: Option<EditCommitOutcome> = None;

            let resp = {
                let BrokerState {
                    workspace,
                    grants,
                    activity,
                } = &mut *state;
                EditPolicy::approve_staged(
                    workspace,
                    grants,
                    activity,
                    &preview,
                    pw_for_task.as_deref(),
                    now,
                    |prev, ws, grants, activity, mark_dispatched| {
                        let spec = edit_preview_to_vault_spec(prev, pw_for_task.as_deref())?;
                        let req = &prev.record.request;
                        let mut pre_commit_err: Option<keeper_policy::PolicyError> = None;
                        let mut gate = || -> bool {
                            if let Err(err) = pre_commit_invalidate_and_dispatch(
                                ws,
                                grants,
                                activity,
                                req,
                                &old_username,
                                now,
                                mark_dispatched,
                            ) {
                                pre_commit_err = Some(err);
                                return false;
                            }
                            true
                        };
                        let outcome = handle
                            .block_on(vault.apply_edit_staged(req.vault, req.id, &spec, &mut gate))
                            .map_err(|e| {
                                if let Some(err) = pre_commit_err.take() {
                                    return err;
                                }
                                keeper_policy::PolicyError::Protocol(crate::error::map_vault_error(
                                    e,
                                    &[],
                                ))
                            })?;
                        let result_str = match req.operation {
                            EditOperation::CreateEntry | EditOperation::CreateGroup => {
                                Some(uuid_str(outcome.id))
                            }
                            _ => None,
                        };
                        commit_outcome = Some(outcome);
                        Ok(result_str)
                    },
                )?
            };

            Ok((
                resp,
                commit_outcome.map(|o| (vault_id, preview.record.request.clone(), o)),
            ))
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Unavailable, format!("Edit task failed: {e}")))??;

        if let Some((vault_id, _req, outcome)) = post_vault_update {
            self.apply_post_edit_workspace_sync(vault_id, outcome)?;
        }
        Ok(resp)
    }

    /// Owner-side helper to deny a pending [`EditRequest`].
    pub fn deny_edit(&self, token_id: Uuid, request_id: Uuid) -> BrokerResult<()> {
        let now = now_unix_secs();
        {
            let state = self.inner.state.lock();
            let BrokerState {
                workspace,
                grants,
                activity,
            } = &*state;
            EditPolicy::deny(workspace, grants, activity, token_id, request_id, None, now)?;
        }
        self.notify_state_changed();
        Ok(())
    }

    fn apply_post_edit_workspace_sync(
        &self,
        vault_id: Uuid,
        outcome: EditCommitOutcome,
    ) -> BrokerResult<()> {
        let converted = convert_owner_snapshot(outcome.snapshot);
        {
            let mut state = self.inner.state.lock();
            state.workspace.set_unlocked_session(vault_id, converted);
            if let Some(existing) = state.workspace.registry.get(vault_id).cloned() {
                if !outcome.fingerprint.is_empty()
                    && existing.fingerprint.as_deref() != Some(outcome.fingerprint.as_str())
                {
                    let mut updated = existing;
                    updated.fingerprint = Some(outcome.fingerprint);
                    let _ = state.workspace.registry.upsert(updated);
                }
            }
        }
        self.notify_state_changed();
        Ok(())
    }

    /// Validates the wire envelope (`version == 1`, non-empty `operation`, strict JSON, optional
    /// `context` -> [`Attribution`], bearer-token echo rejection).
    ///
    /// Security (P0-1): strictly structural only! Entry secrets are NEVER checked here prior to
    /// rate-limiting, token authentication, and scope authorization; callers must invoke
    /// [`ScopedBroker::check_params_against_secrets`] after loading authorized secrets.
    pub(crate) async fn parse_and_check_request<'a>(
        &self,
        req_val: &'a Value,
        ctx: &BrokerRequestContext,
    ) -> BrokerResult<ParsedEnvelope<'a>> {
        validate_params_safe(req_val, &[], REQUEST_MAX_DEPTH)?;
        let obj = req_val.as_object().ok_or_else(|| {
            proto_err(ErrorCode::InvalidRequest, "Request must be a JSON object.")
        })?;

        let Some(ver) = obj.get("version").and_then(Value::as_u64) else {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Protocol version must be integer 1.",
            )
            .into());
        };
        if ver != PROTOCOL_VERSION as u64 {
            return Err(
                proto_err(ErrorCode::InvalidRequest, "Unsupported protocol version.").into(),
            );
        }

        let operation = req_nonempty_str(obj, "operation")?;
        if !operation.is_ascii() {
            return Err(proto_err(ErrorCode::InvalidRequest, "Invalid operation name.").into());
        }

        let token = opt_string_field(obj, "token")?.map(str::to_owned);
        if let Some(ref tok) = token {
            if tok.trim().is_empty() || tok.len() > 512 {
                return Err(proto_err(ErrorCode::InvalidRequest, "Invalid token format.").into());
            }
            reject_token_echo_in_params(obj, tok)?;
        }

        let attribution = parse_attribution(obj.get("context"))?;
        let upload_bytes = validate_upload_decl(obj, operation, ctx.upload.as_deref())?;

        Ok(ParsedEnvelope {
            raw: req_val,
            obj,
            operation,
            token,
            attribution,
            upload_bytes,
        })
    }

    /// Rejects any request payload that echoes an authorized entry's loaded secrets.
    /// Must only be called AFTER rate-limiting, authentication, and scope authorization.
    pub(crate) fn check_params_against_secrets(
        &self,
        req_val: &Value,
        secrets: &[Zeroizing<String>],
    ) -> BrokerResult<()> {
        if secrets.is_empty() {
            return Ok(());
        }
        let borrowed: Vec<&str> = secrets
            .iter()
            .map(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .collect();
        if !borrowed.is_empty() {
            validate_params_safe(req_val, &borrowed, REQUEST_MAX_DEPTH)?;
        }
        Ok(())
    }

    /// Enforces sliding-window rate limits (`48`/caller, `240`/broker separated between active
    /// tokens and unapproved callers) and records `"Broker request rate limit"` in SQLite when blocked.
    pub(crate) fn charge_rate_limit(
        &self,
        caller: &CallerIdentity,
        context: &Attribution,
        token: Option<&str>,
        client_key: &str,
        allow_workflow: bool,
    ) -> BrokerResult<Option<Grant>> {
        let now = now_unix_secs();
        let (tier, bucket_key, maybe_grant) = {
            let mut state = self.inner.state.lock();
            let BrokerState {
                workspace,
                grants,
                activity,
            } = &mut *state;
            if let Some(cred) = token {
                match grants.authenticate(
                    workspace,
                    activity,
                    cred,
                    caller.uid,
                    caller.os_sid.as_deref(),
                    allow_workflow,
                    now,
                ) {
                    Ok(grant) if GrantStore::is_active(Some(&grant), now) => {
                        let key = format!("active:{}", grant.id);
                        (CallerTier::Active, key, Some(grant))
                    }
                    Ok(grant) => {
                        let key = format!("unapproved:{}", grant.id);
                        (CallerTier::Unapproved, key, Some(grant))
                    }
                    Err(err) => {
                        if err.error_code() == Some(ErrorCode::AuditUnavailable) {
                            return Err(BrokerError::Policy(err));
                        }
                        let key = format!("raw:{}", sha256_hex(cred.as_bytes()));
                        (CallerTier::Unapproved, key, None)
                    }
                }
            } else {
                let key = format!(
                    "anon:{}:{}:{}",
                    caller.uid,
                    caller.os_sid.as_deref().unwrap_or(""),
                    client_key
                );
                (CallerTier::Unapproved, key, None)
            }
        };

        let allowed = self
            .inner
            .rate_limiter
            .lock()
            .check_and_record(tier, &bucket_key)
            .is_ok();
        if !allowed {
            let token_id_str = maybe_grant.as_ref().map(|g| uuid_str(g.id));
            let agent_str = maybe_grant.as_ref().map(|g| g.identity.clone());
            let project_str = maybe_grant.as_ref().map(|g| g.project.clone());
            let state = self.inner.state.lock();
            let event_id = state.activity.begin(BeginActivity {
                uid: caller.uid,
                os_sid: caller.os_sid.as_deref(),
                context,
                action: RATE_LIMIT_ACTION,
                token: token_id_str.as_deref(),
                agent: agent_str.as_deref(),
                project: project_str.as_deref(),
                ..Default::default()
            })?;
            state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Blocked",
                    detail: Some("Rate limit exceeded."),
                    ..Default::default()
                },
            )?;
            return Err(
                proto_err(ErrorCode::Busy, "Rate limit exceeded. Try again shortly.").into(),
            );
        }

        Ok(maybe_grant)
    }

    /// Authenticates an active token, verifying global pause and caller UID/SID binding.
    pub(crate) fn require_active_grant(
        &self,
        caller: &CallerIdentity,
        token: Option<&str>,
        allow_workflow: bool,
        check_paused: bool,
    ) -> BrokerResult<Grant> {
        let cred = token
            .ok_or_else(|| proto_err(ErrorCode::TokenRequired, "A broker token is required."))?;
        let now = now_unix_secs();
        let mut state = self.inner.state.lock();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let record = grants.authenticate(
            workspace,
            activity,
            cred,
            caller.uid,
            caller.os_sid.as_deref(),
            allow_workflow,
            now,
        )?;
        grants.mark_used(record.id, record.generation, now)?;
        let latest = grants.get(record.id).cloned().unwrap_or(record);
        if !GrantStore::is_active(Some(&latest), now) {
            let msg = format!(
                "Token status is {}; an active token is required.",
                grant_status_str(latest.status)
            );
            return Err(proto_err(status_to_error_code(latest.status), msg).into());
        }
        if check_paused && workspace.paused {
            return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
        }
        Ok(latest)
    }

    /// Dispatches one JSON request across all core [`ScopedBroker`] operations and returns the
    /// exact serialized wire JSON response (success object or `{"error", "detail"?}`).
    pub async fn handle_request(&self, req_val: Value, ctx: BrokerRequestContext) -> Value {
        let mut secret_buf: Vec<Zeroizing<String>> = Vec::new();
        let result = self
            .handle_core_inner(&req_val, &ctx, &mut secret_buf)
            .await;
        let borrowed: Vec<&str> = secret_buf.iter().map(|s| s.as_str()).collect();
        match result {
            Ok(resp) => resp,
            Err(err) => {
                let proto = err.into_protocol_error(&borrowed);
                protocol_error_to_json(&proto, &borrowed)
            }
        }
    }

    async fn handle_core_inner(
        &self,
        req_val: &Value,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let env = self.parse_and_check_request(req_val, ctx).await?;

        let allow_workflow_token = env.operation == "access_status";
        let _charged = self.charge_rate_limit(
            &ctx.caller,
            &env.attribution,
            env.token.as_deref(),
            &ctx.client_key,
            allow_workflow_token,
        )?;

        match env.operation {
            "discover" => self.handle_discover(&env, &ctx.caller).await,
            "request_access" => self.handle_request_access(&env, &ctx.caller).await,
            "access_status" => self.handle_access_status(&env, &ctx.caller).await,
            "extend_access" => self.handle_extend_access(&env, &ctx.caller).await,
            "release_entry" => self.handle_release_entry(&env, &ctx.caller).await,
            "list_vaults" => self.handle_list_vaults(&env, ctx).await,
            "list_entries" => self.handle_list_entries(&env, ctx, secrets_out).await,
            "use_password" => self.handle_use_password(&env, ctx, secrets_out).await,
            "request_edit" => self.handle_request_edit(&env, &ctx.caller).await,
            "edit_status" => self.handle_edit_status(&env, &ctx.caller).await,
            "write_status" => self.handle_write_status(&env, &ctx.caller).await,
            other => Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("Unsupported broker operation: {other}."),
            )
            .into()),
        }
    }

    async fn handle_discover(
        &self,
        env: &ParsedEnvelope<'_>,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            env.obj,
            &[
                "version",
                "operation",
                "vault",
                "summary",
                "query",
                "context",
                "token",
            ],
        )?;
        let vault_filter = opt_uuid_field(env.obj, "vault")?;
        let summary = opt_bool_field(env.obj, "summary", false)?;
        let query = opt_string_field(env.obj, "query")?;
        if let Some(q) = query {
            if q.len() > 256 {
                return Err(proto_err(ErrorCode::InvalidRequest, "Query text is too long.").into());
            }
        }
        let state = self.inner.state.lock();
        let event_id = state.activity.begin(BeginActivity {
            uid: caller.uid,
            os_sid: caller.os_sid.as_deref(),
            context: &env.attribution,
            action: "Discover vaults",
            ..Default::default()
        })?;
        if state.workspace.paused {
            let _ = state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Blocked",
                    detail: Some("Agent access is paused."),
                    ..Default::default()
                },
            );
            return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
        }
        let resp = match state.workspace.discover(vault_filter, summary, query) {
            Ok(resp) => resp,
            Err(err) => {
                let detail = err.to_string();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some(&detail),
                        ..Default::default()
                    },
                );
                return Err(err.into());
            }
        };
        state.activity.authorize(event_id, "Discovery catalog")?;
        state.activity.finish(
            event_id,
            FinishActivity {
                outcome: "Succeeded",
                ..Default::default()
            },
        )?;
        Ok(serde_json::to_value(resp).map_err(|_| proto_err(ErrorCode::InvalidResponse, ""))?)
    }

    async fn handle_request_access(
        &self,
        env: &ParsedEnvelope<'_>,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            env.obj,
            &["version", "operation", "token", "request", "context"],
        )?;
        let cred = env.token.as_deref().ok_or_else(|| {
            proto_err(ErrorCode::TokenRequired, "A token credential is required.")
        })?;
        let req_obj = env
            .obj
            .get("request")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                proto_err(ErrorCode::InvalidRequest, "request must be a JSON object.")
            })?;
        reject_unknown_keys(
            req_obj,
            &["items", "identity", "project", "change_id", "mode"],
        )?;
        let items_val = req_obj
            .get("items")
            .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "request.items is required."))?;
        let items: Vec<Item> = serde_json::from_value(items_val.clone()).map_err(|e| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Invalid request items: {e}"),
            )
        })?;
        let identity = opt_string_field(req_obj, "identity")?.map(str::to_owned);
        let project = opt_string_field(req_obj, "project")?.map(str::to_owned);
        let change_id = opt_uuid_field(req_obj, "change_id")?;
        let mode = match opt_string_field(req_obj, "mode")? {
            Some("replace") | None => ChangeMode::Replace,
            Some("add") => ChangeMode::Add,
            Some(_) => {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "mode must be 'replace' or 'add'.",
                )
                .into())
            }
        };

        let enroll_req = EnrollRequest {
            items,
            identity,
            project,
            change_id,
            mode,
        };
        let now = now_unix_secs();
        let mut state = self.inner.state.lock();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        // Queueing pending access requests is permitted while paused (only auto-approval is blocked).
        let status = grants.enroll(
            workspace,
            activity,
            cred,
            caller.uid,
            caller.os_sid.as_deref(),
            enroll_req,
            env.attribution.clone(),
            now,
        )?;
        Ok(json!({ "status": grant_status_str(status) }))
    }

    async fn handle_access_status(
        &self,
        env: &ParsedEnvelope<'_>,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            env.obj,
            &["version", "operation", "token", "details", "context"],
        )?;
        let cred = env
            .token
            .as_deref()
            .ok_or_else(|| proto_err(ErrorCode::TokenRequired, "A broker token is required."))?;
        let details = opt_bool_field(env.obj, "details", false)?;
        let now = now_unix_secs();
        let mut state = self.inner.state.lock();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let record = grants.authenticate(
            workspace,
            activity,
            cred,
            caller.uid,
            caller.os_sid.as_deref(),
            true,
            now,
        )?;
        if !details {
            return Ok(json!({ "status": grant_status_str(record.status) }));
        }
        Ok(access_details(&record, grants, workspace, now))
    }

    async fn handle_extend_access(
        &self,
        env: &ParsedEnvelope<'_>,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            env.obj,
            &[
                "version",
                "operation",
                "token",
                "days",
                "extension_id",
                "context",
            ],
        )?;
        let days = match opt_i64_field(env.obj, "days")? {
            Some(d) if (1..=365).contains(&d) => Some(d as u32),
            Some(_) => {
                return Err(
                    proto_err(ErrorCode::InvalidRequest, "days must be between 1 and 365.").into(),
                )
            }
            None => None,
        };
        let extension_id = opt_uuid_field(env.obj, "extension_id")?;
        // Queueing an extension request is permitted while paused (only auto-approval is blocked).
        let grant = self.require_active_grant(caller, env.token.as_deref(), false, false)?;
        let now = now_unix_secs();
        let mut state = self.inner.state.lock();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let res = grants.request_extension(
            workspace,
            activity,
            grant.id,
            days,
            env.attribution.clone(),
            extension_id,
            now,
        )?;
        let exp_secs = res.grant.expires_at.map(|v| v as i64);
        let exp_in = res
            .grant
            .expires_at
            .map(|v| ((v - now).max(0.0)) as i64)
            .unwrap_or(0);
        let status_str = match res.status {
            ExtensionStatus::Pending => "pending",
            ExtensionStatus::Active => "active",
            ExtensionStatus::Denied => "denied",
        };
        Ok(json!({
            "status": status_str,
            "expires_at": exp_secs,
            "expires_in": exp_in,
        }))
    }

    async fn handle_release_entry(
        &self,
        env: &ParsedEnvelope<'_>,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            env.obj,
            &["version", "operation", "token", "vault", "entry", "context"],
        )?;
        let vault_id = req_uuid_field(env.obj, "vault")?;
        let entry_id = req_uuid_field(env.obj, "entry")?;
        let grant = self.require_active_grant(caller, env.token.as_deref(), false, false)?;
        let now = now_unix_secs();
        let mut state = self.inner.state.lock();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let res = grants.release_entry(
            workspace,
            activity,
            &grant,
            vault_id,
            entry_id,
            env.attribution.clone(),
            now,
        )?;
        Ok(json!({
            "status": res.status,
            "cancelled_change": res.cancelled_change,
        }))
    }

    async fn handle_list_vaults(
        &self,
        env: &ParsedEnvelope<'_>,
        ctx: &BrokerRequestContext,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(env.obj, &["version", "operation", "token", "context"])?;
        let grant = self.require_active_grant(&ctx.caller, env.token.as_deref(), false, true)?;
        let (vaults, vault_names, requires_review, event_id) = {
            let state = self.inner.state.lock();
            let allowed_vaults: HashSet<Uuid> = grant.scope.iter().map(|s| s.vault).collect();
            let mut vaults = Vec::new();
            let mut names = Vec::new();
            for reg in state.workspace.registry.registrations() {
                if allowed_vaults.contains(&reg.id) && state.workspace.session(reg.id).is_some() {
                    names.push(reg.name.clone());
                    vaults.push(json!({
                        "id": uuid_str(reg.id),
                        "name": reg.name,
                    }));
                }
            }
            let review = state.workspace.requires_review(ReviewActionKey::ListVaults);
            let tok_str = uuid_str(grant.id);
            let event_id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: &env.attribution,
                action: "List vaults",
                token: Some(&tok_str),
                agent: Some(&grant.identity),
                project: Some(&grant.project),
                ..Default::default()
            })?;
            (vaults, names, review, event_id)
        };

        if requires_review {
            let approved = self
                .request_owner_approval(
                    ctx,
                    &grant,
                    &env.attribution,
                    "List vaults".to_owned(),
                    vault_names,
                    None,
                    |_| {},
                )
                .await;
            if let Err(err) = approved {
                let err_detail = err.to_string();
                let state = self.inner.state.lock();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Declined",
                        detail: Some(&err_detail),
                        ..Default::default()
                    },
                );
                return Err(err);
            }
        }

        {
            let state = self.inner.state.lock();
            state.activity.authorize(
                event_id,
                if requires_review {
                    "Approved once"
                } else {
                    "Approved token"
                },
            )?;
            state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Succeeded",
                    ..Default::default()
                },
            )?;
        }

        Ok(json!({ "vaults": vaults }))
    }

    async fn handle_list_entries(
        &self,
        env: &ParsedEnvelope<'_>,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            env.obj,
            &[
                "version",
                "operation",
                "token",
                "vault",
                "fields",
                "include_reviewed",
                "context",
            ],
        )?;
        let requested_fields = parse_entry_fields(env.obj.get("fields"))?;
        let _include_reviewed = opt_bool_field(env.obj, "include_reviewed", false)?;
        let explicit_vault = opt_uuid_field(env.obj, "vault")?;
        let grant = self.require_active_grant(&ctx.caller, env.token.as_deref(), false, true)?;

        let (vault_id, entry_scopes, reg_name, requires_review, event_id) = {
            let state = self.inner.state.lock();
            let vault_id = resolve_target_vault(&state.workspace, &grant, explicit_vault)?;
            let Some(reg) = state.workspace.registry.get(vault_id) else {
                return Err(proto_err(
                    ErrorCode::Unavailable,
                    "Vault registration is unavailable.",
                )
                .into());
            };
            if state.workspace.session(vault_id).is_none() {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
            }
            let scopes: Vec<Scope> = grant
                .scope
                .iter()
                .filter(|s| s.vault == vault_id && s.metadata && s.entry.is_some())
                .cloned()
                .collect();
            if requested_fields.contains(&"notes") && !scopes.iter().any(|s| s.notes) {
                return Err(proto_err(
                    ErrorCode::Ineligible,
                    "Grant does not permit reading entry notes.",
                )
                .into());
            }
            let review = state
                .workspace
                .requires_review(ReviewActionKey::ListEntries);
            let vid_str = uuid_str(vault_id);
            let tok_str = uuid_str(grant.id);
            let event_id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: &env.attribution,
                action: "List entries",
                vault: Some(&reg.name),
                vault_id: Some(&vid_str),
                token: Some(&tok_str),
                agent: Some(&grant.identity),
                project: Some(&grant.project),
                ..Default::default()
            })?;
            (vault_id, scopes, reg.name.clone(), review, event_id)
        };

        if requires_review {
            let mut scope_lines = vec![reg_name.clone()];
            if !requested_fields.is_empty() {
                scope_lines.push(format!("Visible fields: {}", requested_fields.join(", ")));
            }
            let approved = self
                .request_owner_approval(
                    ctx,
                    &grant,
                    &env.attribution,
                    "List entries".to_owned(),
                    scope_lines,
                    None,
                    |_| {},
                )
                .await;
            if let Err(err) = approved {
                let err_detail = err.to_string();
                let state = self.inner.state.lock();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Declined",
                        detail: Some(&err_detail),
                        ..Default::default()
                    },
                );
                return Err(err);
            }
        }

        let entry_ids: Vec<Uuid> = {
            let mut set = BTreeSet::new();
            for s in &entry_scopes {
                if let Some(eid) = s.entry {
                    set.insert(eid);
                }
            }
            set.into_iter().collect()
        };

        let views = self
            .inner
            .vault
            .list_entry_views(vault_id, &entry_ids)
            .await?;
        let mut scope_by_entry: HashMap<Uuid, (bool, bool, bool)> = HashMap::new();
        for s in &entry_scopes {
            if let Some(eid) = s.entry {
                let entry_flags = scope_by_entry.entry(eid).or_insert((false, false, false));
                entry_flags.0 |= s.username;
                entry_flags.1 |= s.url;
                entry_flags.2 |= s.notes;
            }
        }

        let mut rows = Vec::with_capacity(views.len());
        for view in views {
            let (allow_user, allow_url, allow_notes) = scope_by_entry
                .get(&view.id)
                .copied()
                .unwrap_or((false, false, false));
            let mut entry_secrets: Vec<Zeroizing<String>> = Vec::new();
            if requested_fields.contains(&"notes") && allow_notes {
                if let Ok(SecretPayload::Password { password, .. }) = self
                    .inner
                    .vault
                    .get_secret(vault_id, view.id, SecretPurpose::Password)
                    .await
                {
                    let z = Zeroizing::new(password.as_str().to_owned());
                    if !z.is_empty() {
                        secrets_out.push(z.clone());
                        entry_secrets.push(z);
                    }
                }
                if view.has_totp {
                    if let Ok(SecretPayload::Totp { totp_secret, .. }) = self
                        .inner
                        .vault
                        .get_secret(vault_id, view.id, SecretPurpose::Totp)
                        .await
                    {
                        let z = Zeroizing::new(totp_secret.as_str().to_owned());
                        if !z.is_empty() {
                            secrets_out.push(z.clone());
                            entry_secrets.push(z);
                        }
                    }
                }
                for key in &view.custom_attribute_keys {
                    if let Ok(SecretPayload::CustomAttribute { value, .. }) = self
                        .inner
                        .vault
                        .get_secret(
                            vault_id,
                            view.id,
                            SecretPurpose::CustomAttribute { name: key.clone() },
                        )
                        .await
                    {
                        let z = Zeroizing::new(value.as_str().to_owned());
                        if !z.is_empty() {
                            secrets_out.push(z.clone());
                            entry_secrets.push(z);
                        }
                    }
                }
            }
            let mut item = Map::new();
            item.insert("id".to_owned(), Value::String(uuid_str(view.id)));
            item.insert("title".to_owned(), Value::String(view.title));
            item.insert(
                "group_path".to_owned(),
                Value::Array(view.group_path.into_iter().map(Value::String).collect()),
            );
            if requested_fields.contains(&"username") && allow_user {
                item.insert("username".to_owned(), Value::String(view.username));
            }
            if requested_fields.contains(&"url") && allow_url {
                item.insert("url".to_owned(), Value::String(view.url));
            }
            if requested_fields.contains(&"notes") && allow_notes {
                let secret_refs: Vec<&str> = entry_secrets.iter().map(|s| s.as_str()).collect();
                let (scrubbed_notes, _) = scrub_multiline_output(&view.notes, &secret_refs, 4096);
                item.insert("notes".to_owned(), Value::String(scrubbed_notes));
            }
            if requested_fields.contains(&"has_totp") {
                item.insert("has_totp".to_owned(), Value::Bool(view.has_totp));
            }
            if requested_fields.contains(&"custom_attribute_keys") {
                item.insert(
                    "custom_attribute_keys".to_owned(),
                    Value::Array(
                        view.custom_attribute_keys
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    ),
                );
            }
            if requested_fields.contains(&"attachments") {
                item.insert(
                    "attachments".to_owned(),
                    Value::Array(view.attachments.into_iter().map(Value::String).collect()),
                );
            }
            rows.push(Value::Object(item));
        }

        {
            let state = self.inner.state.lock();
            state.activity.authorize(
                event_id,
                if requires_review {
                    "Approved once"
                } else {
                    "Approved token"
                },
            )?;
            state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Succeeded",
                    ..Default::default()
                },
            )?;
        }

        Ok(json!({ "entries": rows }))
    }

    async fn handle_request_edit(
        &self,
        env: &ParsedEnvelope<'_>,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            env.obj,
            &["version", "operation", "token", "request", "context"],
        )?;
        // Queueing pending edits is permitted while paused/locked (only auto-execution is blocked).
        let grant = self.require_active_grant(caller, env.token.as_deref(), false, false)?;
        let req_val = env
            .obj
            .get("request")
            .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "request is required."))?;
        let raw_json = serde_json::to_string(req_val)
            .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid edit request JSON."))?;
        let edit_req = EditPolicy::parse_request_json(&raw_json)?;

        let inner = Arc::clone(&self.inner);
        let vault = Arc::clone(&self.inner.vault);
        let handle = Handle::current();
        let attribution = env.attribution.clone();

        let (resp, post_vault_update) = tokio::task::spawn_blocking(move || -> BrokerResult<_> {
            let now = now_unix_secs();
            let mut state = inner.state.lock();
            let vault_id = edit_req.vault;
            let live = !state.workspace.paused && state.workspace.session(vault_id).is_some();
            let old_username = edit_req
                .entry
                .and_then(|eid| {
                    state.workspace.session(vault_id).and_then(|sess| {
                        sess.entries
                            .iter()
                            .find(|e| e.id == eid)
                            .map(|e| e.username.clone())
                    })
                })
                .unwrap_or_default();
            let mut commit_outcome: Option<EditCommitOutcome> = None;
            let resp = {
                let BrokerState {
                    workspace,
                    grants,
                    activity,
                } = &mut *state;
                let mut apply_staged =
                    |prev: &EditPreview,
                     ws: &mut Workspace,
                     grants: &mut GrantStore,
                     activity: &ActivityStore,
                     mark_dispatched: &mut (dyn FnMut() -> keeper_policy::PolicyResult<()>
                               + Send)|
                     -> keeper_policy::PolicyResult<Option<String>> {
                        let spec = edit_preview_to_vault_spec(prev, None)?;
                        let req = &prev.record.request;
                        let mut pre_commit_err: Option<keeper_policy::PolicyError> = None;
                        let mut gate = || -> bool {
                            if let Err(err) = pre_commit_invalidate_and_dispatch(
                                ws,
                                grants,
                                activity,
                                req,
                                &old_username,
                                now,
                                mark_dispatched,
                            ) {
                                pre_commit_err = Some(err);
                                return false;
                            }
                            true
                        };
                        let outcome = handle
                            .block_on(vault.apply_edit_staged(req.vault, req.id, &spec, &mut gate))
                            .map_err(|e| {
                                if let Some(err) = pre_commit_err.take() {
                                    return err;
                                }
                                keeper_policy::PolicyError::Protocol(crate::error::map_vault_error(
                                    e,
                                    &[],
                                ))
                            })?;
                        let result_str = match req.operation {
                            EditOperation::CreateEntry | EditOperation::CreateGroup => {
                                Some(uuid_str(outcome.id))
                            }
                            _ => None,
                        };
                        commit_outcome = Some(outcome);
                        Ok(result_str)
                    };
                EditPolicy::submit_staged(
                    workspace,
                    grants,
                    activity,
                    &grant,
                    edit_req,
                    Some(attribution),
                    live,
                    now,
                    if live { Some(&mut apply_staged) } else { None },
                )?
            };
            Ok((resp, commit_outcome.map(|o| (vault_id, o))))
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Unavailable, format!("Edit task failed: {e}")))??;

        if let Some((vault_id, outcome)) = post_vault_update {
            self.apply_post_edit_workspace_sync(vault_id, outcome)?;
        }
        Ok(serde_json::to_value(resp).map_err(|_| proto_err(ErrorCode::InvalidResponse, ""))?)
    }

    async fn handle_edit_status(
        &self,
        env: &ParsedEnvelope<'_>,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(env.obj, &["version", "operation", "token", "id", "context"])?;
        let edit_id = req_uuid_field(env.obj, "id")?;
        let grant = self.require_active_grant(caller, env.token.as_deref(), false, false)?;
        let now = now_unix_secs();
        let mut state = self.inner.state.lock();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let resp = EditPolicy::status(workspace, grants, activity, &grant, edit_id, now)?;
        Ok(serde_json::to_value(resp).map_err(|_| proto_err(ErrorCode::InvalidResponse, ""))?)
    }

    async fn handle_write_status(
        &self,
        env: &ParsedEnvelope<'_>,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            env.obj,
            &["version", "operation", "token", "receipt", "context"],
        )?;
        let receipt = req_uuid_field(env.obj, "receipt")?;
        let grant = self.require_active_grant(caller, env.token.as_deref(), true, true)?;
        let state = self.inner.state.lock();
        let tok_str = uuid_str(grant.id);
        let rec_str = uuid_str(receipt);
        let row = state.activity.write_receipt(&tok_str, &rec_str)?;
        let Some(row) = row else {
            return Err(proto_err(
                ErrorCode::Ineligible,
                "This write receipt is unavailable for the current token or vault state.",
            )
            .into());
        };
        if row.generation != grant.generation {
            return Err(proto_err(
                ErrorCode::Ineligible,
                "This write receipt is unavailable for the current token or vault state.",
            )
            .into());
        }
        let Ok(vault_id) = Uuid::parse_str(&row.vault) else {
            return Err(proto_err(
                ErrorCode::Ineligible,
                "This write receipt is unavailable for the current token or vault state.",
            )
            .into());
        };
        let Ok(entry_id) = Uuid::parse_str(&row.entry) else {
            return Err(proto_err(
                ErrorCode::Ineligible,
                "This write receipt is unavailable for the current token or vault state.",
            )
            .into());
        };
        if state.workspace.session(vault_id).is_none() {
            return Err(proto_err(
                ErrorCode::Ineligible,
                "This write receipt is unavailable for the current token or vault state.",
            )
            .into());
        }
        if state
            .workspace
            .credential_revision(vault_id, entry_id)
            .as_deref()
            != Some(row.revision.as_str())
        {
            return Err(proto_err(
                ErrorCode::Ineligible,
                "This write receipt is unavailable for the current token or vault state.",
            )
            .into());
        }
        let mut map = Map::new();
        map.insert("id".to_owned(), Value::String(row.id));
        map.insert("status".to_owned(), Value::String(row.stage.clone()));
        if matches!(row.stage.as_str(), "succeeded" | "acknowledged" | "failed") {
            if let Some(status) = row.http_status {
                map.insert("http_status".to_owned(), Value::Number(status.into()));
            }
        }
        Ok(Value::Object(map))
    }

    async fn handle_use_password(
        &self,
        env: &ParsedEnvelope<'_>,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            env.obj,
            &[
                "version",
                "operation",
                "token",
                "vault",
                "entry",
                "action",
                "usage",
                "receipt",
                "provision",
                "upload",
                "context",
            ],
        )?;
        let grant = self.require_active_grant(&ctx.caller, env.token.as_deref(), false, true)?;
        let explicit_vault = opt_uuid_field(env.obj, "vault")?;
        let entry_id = req_uuid_field(env.obj, "entry")?;
        let action_id = opt_string_field(env.obj, "action")?.map(str::to_owned);
        let usage_val = env.obj.get("usage");
        let receipt_id = opt_uuid_field(env.obj, "receipt")?;
        let provision_val = env.obj.get("provision");

        if action_id.is_some() == usage_val.is_some() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Provide either action or usage, but not both.",
            )
            .into());
        }
        if action_id.is_some() && (provision_val.is_some() || env.upload_bytes.is_some()) {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Bound actions do not accept provision or binary uploads.",
            )
            .into());
        }

        let vault_id = {
            let state = self.inner.state.lock();
            resolve_target_vault(&state.workspace, &grant, explicit_vault)?
        };

        if let Some(act_id) = action_id {
            if receipt_id.is_some() {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "Bound actions do not accept write receipts.",
                )
                .into());
            }
            return self
                .execute_bound_action(
                    grant,
                    vault_id,
                    entry_id,
                    &act_id,
                    env.raw,
                    ctx,
                    &env.attribution,
                    secrets_out,
                )
                .await;
        }

        let raw_usage = usage_val.expect("checked above");
        let usage: UsageDescriptor = serde_json::from_value(raw_usage.clone()).map_err(|e| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Invalid usage descriptor: {e}"),
            )
        })?;
        usage.validate()?;

        self.execute_usage_descriptor(
            grant,
            vault_id,
            entry_id,
            usage,
            raw_usage,
            env.raw,
            receipt_id,
            provision_val,
            env.upload_bytes.clone(),
            ctx,
            &env.attribution,
            secrets_out,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_bound_action(
        &self,
        grant: Grant,
        vault_id: Uuid,
        entry_id: Uuid,
        action_id: &str,
        raw_req: &Value,
        ctx: &BrokerRequestContext,
        attribution: &Attribution,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let (binding_action, reg_name, requires_review, scope_summary) = {
            let state = self.inner.state.lock();
            if state.workspace.session(vault_id).is_none() {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
            }
            let Some(reg) = state.workspace.registry.get(vault_id) else {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is unavailable.").into());
            };
            let matching_scope = grant.scope.iter().find(|s| {
                s.vault == vault_id
                    && s.entry == Some(entry_id)
                    && s.action.as_deref() == Some(action_id)
            });
            let Some(scope) = matching_scope else {
                return Err(proto_err(
                    ErrorCode::Ineligible,
                    "Token does not grant access to that action.",
                )
                .into());
            };
            let Some(binding) = reg.binding(entry_id, action_id) else {
                return Err(
                    proto_err(ErrorCode::Revoked, "Bound action is no longer registered.").into(),
                );
            };
            if scope.revision.as_deref() != Some(uuid_str(binding.revision).as_str()) {
                return Err(proto_err(
                    ErrorCode::CredentialChanged,
                    "Credential or action binding changed since approval.",
                )
                .into());
            }
            if !binding.action.enabled {
                return Err(
                    proto_err(ErrorCode::Revoked, "Action is disabled by vault owner.").into(),
                );
            }
            let review = state
                .workspace
                .requires_review(binding.action.kind.review_action_key())
                || (binding.action.kind == ActionType::Results
                    && state.workspace.requires_review(ReviewActionKey::UseHttps));
            (
                binding.action.clone(),
                reg.name.clone(),
                review,
                vec![format!("Action: {}", binding.action.name)],
            )
        };

        let event_id = {
            let state = self.inner.state.lock();
            let vid_str = uuid_str(vault_id);
            let eid_str = uuid_str(entry_id);
            let tok_str = uuid_str(grant.id);
            state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "Use bound action",
                destination: if binding_action.url.is_empty() {
                    None
                } else {
                    Some(binding_action.url.as_str())
                },
                entry: Some(&eid_str),
                vault: Some(&reg_name),
                vault_id: Some(&vid_str),
                token: Some(&tok_str),
                agent: Some(&grant.identity),
                project: Some(&grant.project),
                scope: Some(action_id),
                ..Default::default()
            })?
        };

        if requires_review {
            let approved = self
                .request_owner_approval(
                    ctx,
                    &grant,
                    attribution,
                    format!("Run action {}", binding_action.name),
                    scope_summary,
                    if binding_action.url.is_empty() {
                        None
                    } else {
                        Some(binding_action.url.clone())
                    },
                    |_| {},
                )
                .await;
            if let Err(err) = approved {
                let err_detail = err.to_string();
                let state = self.inner.state.lock();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Declined",
                        detail: Some(&err_detail),
                        ..Default::default()
                    },
                );
                return Err(err);
            }
        }
        {
            let state = self.inner.state.lock();
            state.activity.authorize(event_id, "Approved")?;
        }

        let secret = self
            .load_secret_material(vault_id, entry_id, false, secrets_out)
            .await?;
        self.check_params_against_secrets(raw_req, secrets_out)?;
        let opaque = binding_action.opaque;
        let cert_pin = (!binding_action.certificate_sha256.is_empty())
            .then(|| binding_action.certificate_sha256.clone());

        match binding_action.kind {
            ActionType::Stdin => {
                let _slot = self.try_acquire_command_slot()?;
                {
                    let state = self.inner.state.lock();
                    state.activity.dispatched(event_id)?;
                }
                let mut spec = CommandSandboxSpec::local(binding_action.command.clone());
                if !binding_action.executable_sha256.is_empty() {
                    spec.expected_sha256_hex = Some(binding_action.executable_sha256.clone());
                }
                let env_map: BTreeMap<String, String> =
                    binding_action.environment.into_iter().collect();
                let req = CommandRequest {
                    command: binding_action.command,
                    stdin: Some(secret.password.clone()),
                    input_bytes: None,
                    origin: None,
                    prompt_variable: None,
                    prompt_contains: None,
                    environment: env_map,
                    secret,
                    spec,
                    opaque,
                };
                let outcome = self.inner.command_runner.run(req).await;
                self.finish_command_audit(event_id, &outcome, opaque)
            }
            ActionType::NetworkPrompt => {
                let _slot = self.try_acquire_command_slot()?;
                {
                    let state = self.inner.state.lock();
                    state.activity.dispatched(event_id)?;
                }
                let origin =
                    Destination::parse_origin(&binding_action.url, &[Scheme::Https, Scheme::Tcp])
                        .map(|d| d.url())
                        .unwrap_or_else(|_| binding_action.url.clone());
                let prompt_contains = (!binding_action.prompt_contains.is_empty())
                    .then(|| binding_action.prompt_contains.clone());
                let env_map: BTreeMap<String, String> =
                    binding_action.environment.into_iter().collect();
                let mut spec = CommandSandboxSpec::networked(
                    binding_action.command.clone(),
                    &origin,
                    networked_transport_for_origin(&origin),
                    &binding_action.prompt_variable,
                    prompt_contains.clone(),
                    env_map.clone(),
                );
                if !binding_action.executable_sha256.is_empty() {
                    spec.expected_sha256_hex = Some(binding_action.executable_sha256.clone());
                }
                let req = CommandRequest {
                    command: binding_action.command,
                    stdin: None,
                    input_bytes: None,
                    origin: Some(origin),
                    prompt_variable: Some(binding_action.prompt_variable),
                    prompt_contains,
                    environment: env_map,
                    secret,
                    spec,
                    opaque,
                };
                let outcome = self.inner.command_runner.run(req).await;
                self.finish_command_audit(event_id, &outcome, opaque)
            }
            ActionType::Basic | ActionType::Bearer | ActionType::Template | ActionType::Browser => {
                let usage_type = match binding_action.kind {
                    ActionType::Basic => "https_basic_get",
                    ActionType::Bearer => "https_bearer_get",
                    ActionType::Template => "https_credential_template",
                    ActionType::Browser => "browser",
                    _ => unreachable!(),
                };
                let browser_spec = if binding_action.kind == ActionType::Browser {
                    let b = binding_action.browser.ok_or_else(|| {
                        proto_err(
                            ErrorCode::InvalidRequest,
                            "Browser sign-in action is missing browser form settings.",
                        )
                    })?;
                    Some(BrowserSignInSpec {
                        submit_url: b.submit_url,
                        form_id: b.form_id,
                        username_field: b.username_field,
                        password_field: b.password_field,
                        success_id: b.success_id,
                        success_url: (!b.success_url.is_empty()).then_some(b.success_url),
                    })
                } else {
                    None
                };
                let json_body =
                    if browser_spec.is_some() || binding_action.request_json.trim().is_empty() {
                        None
                    } else {
                        serde_json::from_str(&binding_action.request_json).ok()
                    };
                let headers: BTreeMap<String, String> =
                    binding_action.headers.into_iter().collect();
                let query: BTreeMap<String, String> = binding_action.query.into_iter().collect();
                let pinned_certs = cert_pin
                    .as_ref()
                    .and_then(|pin| {
                        origin_from_https_url(&binding_action.url)
                            .ok()
                            .map(|o| vec![(o, pin.clone())])
                    })
                    .unwrap_or_default();
                {
                    let state = self.inner.state.lock();
                    state.activity.dispatched(event_id)?;
                }
                let resp = self
                    .inner
                    .transport
                    .https_action(HttpsActionRequest {
                        usage_type: usage_type.to_owned(),
                        url: binding_action.url,
                        method: if browser_spec.is_some() || binding_action.method.is_empty() {
                            "GET".to_owned()
                        } else {
                            binding_action.method
                        },
                        headers,
                        query,
                        json_body,
                        form_body: None,
                        raw_body: None,
                        multipart: None,
                        upload_bytes: None,
                        browser: browser_spec,
                        certificate_sha256: cert_pin,
                        pinned_certificates: pinned_certs,
                        timeout_secs: 30,
                        secret,
                    })
                    .await;
                self.finish_https_action_audit(event_id, resp, secrets_out)
            }
            ActionType::Results => {
                let raw_result = if !binding_action.result_request.trim().is_empty() {
                    binding_action.result_request.as_str()
                } else {
                    binding_action.request_json.as_str()
                };
                let mut desc: Value = if raw_result.trim().is_empty() {
                    json!({})
                } else {
                    serde_json::from_str(raw_result).map_err(|_| {
                        proto_err(
                            ErrorCode::InvalidRequest,
                            "Invalid saved result_request JSON.",
                        )
                    })?
                };
                let origin = origin_from_https_url(&binding_action.url)
                    .unwrap_or_else(|_| binding_action.url.clone());
                if let Some(obj) = desc.as_object_mut() {
                    obj.entry("type".to_owned())
                        .or_insert_with(|| Value::String("https_results".to_owned()));
                    obj.entry("origin".to_owned())
                        .or_insert_with(|| Value::String(origin.clone()));
                }
                let parsed_usage: UsageDescriptor =
                    serde_json::from_value(desc.clone()).map_err(|e| {
                        proto_err(
                            ErrorCode::InvalidRequest,
                            format!("Invalid saved https_results descriptor: {e}"),
                        )
                    })?;
                if !matches!(parsed_usage, UsageDescriptor::HttpsResults { .. }) {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "Saved results action must be an https_results descriptor.",
                    )
                    .into());
                }
                parsed_usage.validate()?;
                let cert_pin = cert_pin.or_else(|| {
                    desc.get("certificate_sha256")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                });
                let pinned_certs = cert_pin
                    .as_ref()
                    .map(|p| vec![(origin.clone(), p.clone())])
                    .unwrap_or_default();
                let allow_username = grant
                    .scope
                    .iter()
                    .any(|s| s.vault == vault_id && s.entry == Some(entry_id) && s.username);
                let bound_rev = {
                    let state = self.inner.state.lock();
                    state.activity.dispatched(event_id)?;
                    state.workspace.credential_revision(vault_id, entry_id)
                };
                if !allow_username && !secret.username.is_empty() {
                    secrets_out.push(Zeroizing::new(secret.username.clone()));
                }
                let resp = self
                    .inner
                    .transport
                    .https_results(HttpsResultRequest {
                        origin,
                        certificate_sha256: cert_pin,
                        pinned_certificates: pinned_certs,
                        descriptor: desc,
                        upload: None,
                        session_cache_key: None,
                        vault_id: Some(uuid_str(vault_id)),
                        entry_id: Some(uuid_str(entry_id)),
                        use_revision: bound_rev,
                        allow_username,
                        secret,
                    })
                    .await;
                self.finish_https_results_audit(event_id, resp, false, secrets_out)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_usage_descriptor(
        &self,
        mut grant: Grant,
        vault_id: Uuid,
        entry_id: Uuid,
        usage: UsageDescriptor,
        raw_usage: &Value,
        raw_req: &Value,
        receipt_id: Option<Uuid>,
        provision_val: Option<&Value>,
        upload_bytes: Option<Vec<u8>>,
        ctx: &BrokerRequestContext,
        attribution: &Attribution,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        if upload_bytes.is_some() && !usage.allows_upload_payload() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Binary upload is only valid with networked_command or a write https / https_results usage (without json or form).",
            )
            .into());
        }
        if usage.requires_upload_payload() && upload_bytes.is_none() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "raw_body and multipart uploads require input_path (up to 100 MiB) or input_base64 (up to 8 MiB).",
            )
            .into());
        }
        let req_use = usage.credential_use();
        let needs_https_body = usage_requests_https_body(&usage, upload_bytes.is_some());
        let usage_origin = usage_target_origin(&usage)?;
        let requested_cert_pin = usage_cert_pin(&usage).map(str::to_owned);
        let is_write_results = is_write_results_usage(&usage);
        let approve_write_once = matches!(
            usage,
            UsageDescriptor::HttpsResults {
                approve_write_once: Some(true),
                ..
            }
        );

        let parsed_provision: Option<ProvisionAccountPayload> = if let Some(pv) = provision_val {
            let rec_uuid = receipt_id.ok_or_else(|| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "provision requires receipt and a POST/PUT https_results with approve_write_once.",
                )
            })?;
            Some(parse_provision_payload(
                pv, vault_id, entry_id, rec_uuid, &usage,
            )?)
        } else {
            if !is_write_results && receipt_id.is_some() {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "receipt is only accepted on write https_results or account provision calls.",
                )
                .into());
            }
            None
        };

        let (
            reg_name,
            current_revision,
            pinned_certs,
            unpinned_cert_to_prompt,
            pending_pin_commit,
            needs_owner_approval,
        ) = {
            let mut state = self.inner.state.lock();
            if state.workspace.session(vault_id).is_none() {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
            }
            let Some(reg) = state.workspace.registry.get(vault_id) else {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is unavailable.").into());
            };
            let reg_name = reg.name.clone();
            let current_rev = state.workspace.credential_revision(vault_id, entry_id);

            // Evaluate (vault, entry, use, https_body?, origin?, revision?) on the SAME scope row
            // so a caller cannot combine https_body from row A with origin from row B.
            let has_use_row = grant.scope.iter().any(|s| {
                s.vault == vault_id
                    && s.entry == Some(entry_id)
                    && s.uses.contains(&req_use)
                    && (!needs_https_body || s.uses.contains(&CredentialUse::HttpsBody))
            });
            if !has_use_row {
                let entry_rows: Vec<&Scope> = grant
                    .scope
                    .iter()
                    .filter(|s| s.vault == vault_id && s.entry == Some(entry_id))
                    .collect();
                let detail = if entry_rows.is_empty() {
                    "Token does not grant access to this entry.".to_owned()
                } else {
                    let mut approved_uses: BTreeSet<&'static str> = BTreeSet::new();
                    for row in &entry_rows {
                        for u in &row.uses {
                            approved_uses.insert(u.as_str());
                        }
                    }
                    let mut missing_uses: Vec<&'static str> = Vec::new();
                    if !approved_uses.contains(req_use.as_str()) {
                        missing_uses.push(req_use.as_str());
                    }
                    if needs_https_body
                        && !approved_uses.contains(CredentialUse::HttpsBody.as_str())
                    {
                        missing_uses.push(CredentialUse::HttpsBody.as_str());
                    }
                    let approved_list: Vec<&str> = approved_uses.into_iter().collect();
                    if missing_uses.is_empty() {
                        format!(
                            "Token must approve required uses ({}) on the same scope row for this entry.",
                            if needs_https_body {
                                format!("{}, https_body", req_use.as_str())
                            } else {
                                req_use.as_str().to_owned()
                            }
                        )
                    } else {
                        format!(
                            "Token is missing required use(s) [{}] for this entry (approved uses: [{}]).",
                            missing_uses.join(", "),
                            approved_list.join(", ")
                        )
                    }
                };
                return Err(proto_err(ErrorCode::Ineligible, detail).into());
            }

            let row_matches_use_and_origin = |s: &Scope| -> bool {
                s.vault == vault_id
                    && s.entry == Some(entry_id)
                    && s.uses.contains(&req_use)
                    && (!needs_https_body || s.uses.contains(&CredentialUse::HttpsBody))
                    && usage_origin
                        .as_deref()
                        .is_none_or(|o| s.origins.iter().any(|so| so == o))
            };
            if !grant.scope.iter().any(row_matches_use_and_origin) {
                let mut approved_origins: BTreeSet<&str> = BTreeSet::new();
                for row in grant.scope.iter().filter(|s| {
                    s.vault == vault_id
                        && s.entry == Some(entry_id)
                        && s.uses.contains(&req_use)
                        && (!needs_https_body || s.uses.contains(&CredentialUse::HttpsBody))
                }) {
                    for o in &row.origins {
                        approved_origins.insert(o.as_str());
                    }
                }
                let approved_list: Vec<&str> = approved_origins.into_iter().take(6).collect();
                let req_origin = usage_origin.as_deref().unwrap_or("<none>");
                let detail = if approved_list.is_empty() {
                    format!(
                        "Destination origin '{req_origin}' is outside approved token scope (no origins approved for this use)."
                    )
                } else {
                    format!(
                        "Destination origin '{req_origin}' is outside approved token scope (approved origins: {}).",
                        approved_list.join(", ")
                    )
                };
                return Err(proto_err(ErrorCode::Ineligible, detail).into());
            }

            if let Some(ref rev) = current_rev {
                let row_matches_full = |g: &Grant| -> bool {
                    g.scope.iter().any(|s| {
                        row_matches_use_and_origin(s)
                            && s.use_revision.as_deref() == Some(rev.as_str())
                    })
                };
                if !row_matches_full(&grant) {
                    let BrokerState {
                        workspace,
                        grants,
                        activity,
                    } = &mut *state;
                    let refreshed = grants.refresh_rotated_credential(
                        workspace,
                        activity,
                        grant.id,
                        vault_id,
                        entry_id,
                        rev,
                        now_unix_secs(),
                    )?;
                    match refreshed {
                        Some(updated) if row_matches_full(&updated) => {
                            grant = updated;
                        }
                        _ => {
                            return Err(proto_err(
                                ErrorCode::CredentialChanged,
                                "Entry credentials changed since approval.",
                            )
                            .into());
                        }
                    }
                }
            }

            // For account provisioning, verify the target account entry exists in the unlocked
            // vault session and is not in `released_entries`. Do NOT reject with `Ineligible` just
            // because a newly generated account entry isn't yet in `grant.scope` — `account_permitted`
            // gates auto-approval only so one-time owner-reviewed provisioning works (matching Linux
            // `scoped_broker.py:333-339, 400-429`).
            let mut account_permitted = false;
            if let Some(ref prov) = parsed_provision {
                let acct_id = prov.account;
                let origin = usage_origin.as_deref().unwrap_or("");
                let acct_exists = state
                    .workspace
                    .session(vault_id)
                    .is_some_and(|sess| sess.entries.iter().any(|e| e.id == acct_id));
                if !acct_exists || grant.released_entries.contains(&(vault_id, acct_id)) {
                    return Err(proto_err(
                        ErrorCode::Ineligible,
                        "The target account entry is unavailable or released.",
                    )
                    .into());
                }
                let acct_rev = state.workspace.credential_revision(vault_id, acct_id);
                let acct_row_matches_rev = |g: &Grant| -> bool {
                    g.scope.iter().any(|s| {
                        s.vault == vault_id
                            && s.entry == Some(acct_id)
                            && s.uses.contains(&CredentialUse::HttpsBody)
                            && s.origins.iter().any(|o| o == origin)
                            && acct_rev
                                .as_deref()
                                .is_some_and(|rev| s.use_revision.as_deref() == Some(rev))
                    })
                };
                if !acct_row_matches_rev(&grant) {
                    if let Some(ref rev) = acct_rev {
                        let BrokerState {
                            workspace,
                            grants,
                            activity,
                        } = &mut *state;
                        if let Some(updated) = grants.refresh_rotated_credential(
                            workspace,
                            activity,
                            grant.id,
                            vault_id,
                            acct_id,
                            rev,
                            now_unix_secs(),
                        )? {
                            grant = updated;
                        }
                    }
                }
                let expanded_for_acct = state
                    .workspace
                    .token_auto_approval_enabled("auto_approve_expanded_scoped_actions");
                account_permitted = expanded_for_acct || acct_row_matches_rev(&grant);
            }

            // For non-provision https_results writes without standing `https` write permission on
            // the same matching scope row, require `approve_write_once: true` even when
            // `auto_approve_expanded_scoped_actions` is enabled (matching Linux `scoped_broker.py:384`).
            let has_standing_https_write = grant.scope.iter().any(|s| {
                row_matches_use_and_origin(s)
                    && s.uses.contains(&CredentialUse::Https)
                    && current_rev
                        .as_deref()
                        .is_none_or(|rev| s.use_revision.as_deref() == Some(rev))
            });
            let expanded_scoped = state
                .workspace
                .token_auto_approval_enabled("auto_approve_expanded_scoped_actions");
            if is_write_results
                && parsed_provision.is_none()
                && !has_standing_https_write
                && !approve_write_once
            {
                return Err(proto_err(
                    ErrorCode::WriteApprovalRequired,
                    "This token allows reads here. Set approve_write_once to true on the protected HTTPS write to request approval for just that operation.",
                )
                .into());
            }

            let mut cert_pins = Vec::new();
            let mut prompt_cert: Option<(String, String, bool)> = None;
            let mut pending_pin: Option<PendingPinCommit> = None;
            if let (Some(origin), Some(cert_fp)) =
                (usage_origin.as_deref(), requested_cert_pin.as_deref())
            {
                let curr_rev_str = current_rev.as_deref().unwrap_or("");
                let (pins, trusted, _first, changed) = GrantStore::result_certificate_status(
                    &grant,
                    vault_id,
                    entry_id,
                    curr_rev_str,
                    origin,
                    cert_fp,
                );
                cert_pins = pins
                    .iter()
                    .flatten()
                    .map(|p| (origin.to_owned(), p.clone()))
                    .collect();
                if !trusted {
                    let (auto_pins, _trusted2, auto_pin) =
                        state.grants.result_certificate_auto_pin(
                            &state.workspace,
                            &grant,
                            vault_id,
                            entry_id,
                            curr_rev_str,
                            origin,
                            cert_fp,
                        );
                    let expected = if auto_pins.is_empty() {
                        pins
                    } else {
                        auto_pins
                    };
                    // Replace (do not keep stale pin alongside candidate) and defer GrantStore
                    // persistence strictly until AFTER the remote TLS peer verifies this pin.
                    replace_origin_pin(&mut cert_pins, origin, cert_fp);
                    pending_pin = Some(PendingPinCommit {
                        grant_id: grant.id,
                        generation: grant.generation,
                        vault_id,
                        entry_id,
                        revision: curr_rev_str.to_owned(),
                        origin: origin.to_owned(),
                        fingerprint: cert_fp.to_owned(),
                        expected,
                    });
                    if !auto_pin {
                        prompt_cert = Some((origin.to_owned(), cert_fp.to_owned(), changed));
                    }
                }
            }

            let base_review = match &usage {
                UsageDescriptor::LocalCommand { .. } => state
                    .workspace
                    .requires_review(ReviewActionKey::UseLocalCommand),
                UsageDescriptor::NetworkedCommand { .. } => state
                    .workspace
                    .requires_review(ReviewActionKey::UseNetworkedCommand),
                UsageDescriptor::Https { .. } => {
                    state.workspace.requires_review(ReviewActionKey::UseHttps)
                }
                UsageDescriptor::HttpsResults { .. } => {
                    state
                        .workspace
                        .requires_review(ReviewActionKey::ReadResults)
                        || state.workspace.requires_review(ReviewActionKey::UseHttps)
                }
                UsageDescriptor::Browser { .. } => {
                    state.workspace.requires_review(ReviewActionKey::UseBrowser)
                }
            };
            let cert_auto_ok = prompt_cert.is_none();
            let auto_approved_write = if parsed_provision.is_some() {
                (has_standing_https_write || expanded_scoped)
                    && account_permitted
                    && cert_auto_ok
                    && !base_review
                    && state
                        .workspace
                        .scoped_auto_approval_enabled(ScopedAutoApprovalKey::ProvisionAccount)
            } else if is_write_results {
                if !approve_write_once && has_standing_https_write {
                    !base_review
                } else {
                    cert_auto_ok
                        && !base_review
                        && state.grants.is_auto_approvable(
                            &state.workspace,
                            &AutoApprovalTarget::HttpsResultsWriteOnce {
                                token: &grant,
                                vault: vault_id,
                                entry: entry_id,
                                use_revision: current_rev.as_deref().unwrap_or(""),
                                origin: usage_origin.as_deref().unwrap_or(""),
                                certificate_sha256: requested_cert_pin.as_deref(),
                            },
                            now_unix_secs(),
                        )
                }
            } else {
                false
            };
            let needs_approval = base_review || (is_write_results && !auto_approved_write);
            (
                reg_name,
                current_rev,
                cert_pins,
                prompt_cert,
                pending_pin,
                needs_approval,
            )
        };

        let active_pins = pinned_certs;
        if let Some((origin, cert_fp, is_repin)) = unpinned_cert_to_prompt {
            let (title, summary) = if is_repin {
                (
                    "Replace trusted certificate".to_owned(),
                    format!("Replace trusted TLS certificate with {cert_fp} for {origin}"),
                )
            } else {
                (
                    "Trust certificate".to_owned(),
                    format!("Trust TLS certificate {cert_fp} for {origin}"),
                )
            };
            self.request_owner_approval(
                ctx,
                &grant,
                attribution,
                title,
                vec![summary],
                Some(origin.clone()),
                |t| t.trusts_certificate = true,
            )
            .await?;
        }

        let tok_str = uuid_str(grant.id);
        let eid_str = uuid_str(entry_id);
        let vid_str = uuid_str(vault_id);
        let claimed_receipt = if let Some(rec_uuid) = receipt_id {
            let rec_str = uuid_str(rec_uuid);
            let digest_input = serde_json::json!({
                "vault": vid_str,
                "entry": eid_str,
                "usage": raw_usage,
                "provision": provision_val,
            });
            let canonical = canonical_json_ascii(&digest_input)?;
            let digest = sha256_hex(canonical.as_bytes());
            let secondary_entry = parsed_provision.as_ref().map(|p| uuid_str(p.account));
            let state = self.inner.state.lock();
            if let Some(ref acct) = secondary_entry {
                if *acct == eid_str {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "provision.entry must be distinct from the primary credential entry.",
                    )
                    .into());
                }
                if state.activity.has_provision(&tok_str, &vid_str, acct)? {
                    return Err(proto_err(
                        ErrorCode::ReceiptExists,
                        "Account has already been provisioned.",
                    )
                    .into());
                }
            }
            match state.activity.claim_write(
                &tok_str,
                &rec_str,
                grant.generation,
                &vid_str,
                &eid_str,
                current_revision.as_deref().unwrap_or(""),
                &digest,
                secondary_entry.as_deref(),
            )? {
                ClaimOutcome::Claimed => Some(rec_str),
                ClaimOutcome::Rejected(code) => return Err(proto_err(code, "").into()),
            }
        } else {
            None
        };

        let event_id = {
            let state = self.inner.state.lock();
            state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: match &usage {
                    UsageDescriptor::LocalCommand { .. } => "Local command",
                    UsageDescriptor::NetworkedCommand { .. } => "Networked command",
                    UsageDescriptor::Https { .. } => "HTTPS request",
                    UsageDescriptor::HttpsResults { .. } => {
                        if parsed_provision.is_some() {
                            "Provision account"
                        } else {
                            "HTTPS results"
                        }
                    }
                    UsageDescriptor::Browser { .. } => "Browser login",
                },
                destination: usage_origin.as_deref(),
                entry: Some(&eid_str),
                vault: Some(&reg_name),
                vault_id: Some(&vid_str),
                token: Some(&tok_str),
                agent: Some(&grant.identity),
                project: Some(&grant.project),
                ..Default::default()
            })?
        };

        if needs_owner_approval {
            let res = self
                .request_owner_approval(
                    ctx,
                    &grant,
                    attribution,
                    if parsed_provision.is_some() {
                        "Approve account provisioning".to_owned()
                    } else if is_write_results {
                        "Approve write request".to_owned()
                    } else {
                        "Approve credential use".to_owned()
                    },
                    vec![usage_origin
                        .clone()
                        .unwrap_or_else(|| "local_command".to_owned())],
                    usage_origin.clone(),
                    |t| {
                        if is_write_results {
                            t.write_once = true;
                        }
                        if parsed_provision.is_some() {
                            t.provision_account = true;
                        }
                    },
                )
                .await;
            if let Err(err) = res {
                let err_detail = err.to_string();
                let state = self.inner.state.lock();
                if let Some(ref rec_str) = claimed_receipt {
                    let _ = state
                        .activity
                        .advance_write(&tok_str, rec_str, "pending", "not_sent", None, None);
                }
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Declined",
                        detail: Some(&err_detail),
                        ..Default::default()
                    },
                );
                return Err(err);
            }
        }

        {
            let state = self.inner.state.lock();
            state.activity.authorize(event_id, "Approved")?;
        }

        let secret = self
            .load_secret_material(vault_id, entry_id, false, secrets_out)
            .await?;
        self.check_params_against_secrets(raw_req, secrets_out)?;

        let allow_username = grant
            .scope
            .iter()
            .any(|s| s.vault == vault_id && s.entry == Some(entry_id) && s.username);

        if let Some(prov) = parsed_provision {
            let rec_str = claimed_receipt.expect("checked above");
            return self
                .execute_account_provision(
                    vault_id,
                    usage_origin.unwrap_or_default(),
                    requested_cert_pin,
                    active_pins,
                    pending_pin_commit,
                    raw_usage,
                    raw_req,
                    provision_val.expect("checked above"),
                    prov,
                    allow_username,
                    secret,
                    event_id,
                    &tok_str,
                    &rec_str,
                    secrets_out,
                )
                .await;
        }

        match usage {
            UsageDescriptor::LocalCommand { command } => {
                let _slot = self.try_acquire_command_slot()?;
                {
                    let state = self.inner.state.lock();
                    state.activity.dispatched(event_id)?;
                }
                let spec = CommandSandboxSpec::local(command.clone());
                let req = CommandRequest {
                    command,
                    stdin: Some(secret.password.clone()),
                    input_bytes: None,
                    origin: None,
                    prompt_variable: None,
                    prompt_contains: None,
                    environment: BTreeMap::new(),
                    secret,
                    spec,
                    opaque: true,
                };
                let outcome = self.inner.command_runner.run(req).await;
                self.finish_command_audit(event_id, &outcome, true)
            }
            UsageDescriptor::NetworkedCommand {
                command,
                origin,
                prompt_variable,
                prompt_contains,
                environment,
            } => {
                let _slot = self.try_acquire_command_slot()?;
                {
                    let state = self.inner.state.lock();
                    state.activity.dispatched(event_id)?;
                }
                let spec = CommandSandboxSpec::networked(
                    command.clone(),
                    &origin,
                    networked_transport_for_origin(&origin),
                    &prompt_variable,
                    prompt_contains.clone(),
                    environment.clone(),
                );
                let req = CommandRequest {
                    command,
                    stdin: None,
                    input_bytes: upload_bytes.map(Zeroizing::new),
                    origin: Some(origin.clone()),
                    prompt_variable: Some(prompt_variable),
                    prompt_contains,
                    environment,
                    secret,
                    spec,
                    opaque: true,
                };
                let outcome = self.inner.command_runner.run(req).await;
                self.finish_command_audit(event_id, &outcome, true)
            }
            UsageDescriptor::Https {
                url,
                auth,
                method,
                json,
                raw_body,
                multipart,
                headers,
                query,
                certificate_sha256,
            } => {
                let usage_type = match auth {
                    HttpsAuth::Basic => "https_basic_get",
                    HttpsAuth::Bearer => "https_bearer_get",
                    HttpsAuth::Template => "https_credential_template",
                    HttpsAuth::Session => "https",
                };
                {
                    let state = self.inner.state.lock();
                    state.activity.dispatched(event_id)?;
                }
                let timeout_secs = if upload_bytes.is_some() { 90 } else { 30 };
                let resp = self
                    .inner
                    .transport
                    .https_action(HttpsActionRequest {
                        usage_type: usage_type.to_owned(),
                        url,
                        method: method
                            .map(|m| http_method_str(m).to_owned())
                            .unwrap_or_else(|| "GET".to_owned()),
                        headers,
                        query,
                        json_body: json,
                        form_body: None,
                        raw_body,
                        multipart,
                        upload_bytes,
                        browser: None,
                        certificate_sha256,
                        pinned_certificates: active_pins,
                        timeout_secs,
                        secret,
                    })
                    .await;
                if let Ok(ref ok_resp) = resp {
                    self.commit_verified_tls_pin(
                        pending_pin_commit.as_ref(),
                        ok_resp.certificate_fingerprint.as_deref(),
                    );
                }
                self.finish_https_action_audit(event_id, resp, secrets_out)
            }
            UsageDescriptor::Browser {
                url,
                submit_url,
                form_id,
                username_field,
                password_field,
                success_id,
                success_url,
            } => {
                {
                    let state = self.inner.state.lock();
                    state.activity.dispatched(event_id)?;
                }
                let resp = self
                    .inner
                    .transport
                    .https_action(HttpsActionRequest {
                        usage_type: "browser".to_owned(),
                        url,
                        method: "GET".to_owned(),
                        headers: BTreeMap::new(),
                        query: BTreeMap::new(),
                        json_body: None,
                        form_body: None,
                        raw_body: None,
                        multipart: None,
                        upload_bytes: None,
                        browser: Some(BrowserSignInSpec {
                            submit_url,
                            form_id,
                            username_field,
                            password_field,
                            success_id,
                            success_url,
                        }),
                        certificate_sha256: None,
                        pinned_certificates: active_pins,
                        timeout_secs: 30,
                        secret,
                    })
                    .await;
                self.finish_https_action_audit(event_id, resp, secrets_out)
            }
            UsageDescriptor::HttpsResults {
                origin,
                certificate_sha256,
                ..
            } => {
                if let Some(ref rec_str) = claimed_receipt {
                    let state = self.inner.state.lock();
                    let _ = state.activity.advance_write(
                        &tok_str,
                        rec_str,
                        "pending",
                        "dispatching",
                        None,
                        None,
                    );
                }
                {
                    let state = self.inner.state.lock();
                    state.activity.dispatched(event_id)?;
                }
                if !allow_username && !secret.username.is_empty() {
                    secrets_out.push(Zeroizing::new(secret.username.clone()));
                }
                let resp = self
                    .inner
                    .transport
                    .https_results(HttpsResultRequest {
                        origin,
                        certificate_sha256,
                        pinned_certificates: active_pins,
                        descriptor: raw_usage.clone(),
                        upload: upload_bytes,
                        session_cache_key: Some(tok_str.clone()),
                        vault_id: Some(vid_str.clone()),
                        entry_id: Some(eid_str.clone()),
                        use_revision: current_revision.clone(),
                        allow_username,
                        secret,
                    })
                    .await;
                if let Ok(ref ok_resp) = resp {
                    self.commit_verified_tls_pin(
                        pending_pin_commit.as_ref(),
                        ok_resp.certificate_fingerprint.as_deref(),
                    );
                }
                if let Some(ref rec_str) = claimed_receipt {
                    let state = self.inner.state.lock();
                    match &resp {
                        Ok(r) if (200..300).contains(&r.status) => {
                            let captured_val = r
                                .payload
                                .get("captured_id")
                                .or_else(|| r.payload.get("captured_value"));
                            let is_ack = r.payload.get("acknowledged").and_then(Value::as_bool)
                                == Some(true);
                            let _ = state.activity.advance_write(
                                &tok_str,
                                rec_str,
                                "dispatching",
                                if is_ack { "acknowledged" } else { "succeeded" },
                                Some(r.status as i64),
                                captured_val,
                            );
                        }
                        Ok(r) => {
                            let _ = state.activity.advance_write(
                                &tok_str,
                                rec_str,
                                "dispatching",
                                "failed",
                                Some(r.status as i64),
                                None,
                            );
                        }
                        Err(TransportError::HttpStatus { status, .. }) => {
                            let _ = state.activity.advance_write(
                                &tok_str,
                                rec_str,
                                "dispatching",
                                "failed",
                                Some(*status as i64),
                                None,
                            );
                        }
                        Err(_) => {
                            let _ = state.activity.advance_write(
                                &tok_str,
                                rec_str,
                                "dispatching",
                                "uncertain",
                                None,
                                None,
                            );
                        }
                    }
                }
                self.finish_https_results_audit(event_id, resp, true, secrets_out)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_account_provision(
        &self,
        vault_id: Uuid,
        origin: String,
        certificate_sha256: Option<String>,
        pinned_certificates: Vec<(String, String)>,
        pending_pin_commit: Option<PendingPinCommit>,
        raw_usage: &Value,
        raw_req: &Value,
        provision_val: &Value,
        parsed: ProvisionAccountPayload,
        allow_username: bool,
        secret: SecretMaterial,
        event_id: i64,
        tok_str: &str,
        rec_str: &str,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let acct_entry_id = parsed.account;
        // Linux-parity non-destructive semantics: read the EXISTING account entry's stored
        // username/password; NEVER overwrite the vault entry with a random password.
        let account_secret = self
            .load_secret_material(vault_id, acct_entry_id, false, secrets_out)
            .await?;
        self.check_params_against_secrets(raw_req, secrets_out)?;
        if !allow_username && !secret.username.is_empty() {
            secrets_out.push(Zeroizing::new(secret.username.clone()));
        }

        {
            let state = self.inner.state.lock();
            state
                .activity
                .advance_write(tok_str, rec_str, "pending", "dispatching", None, None)?;
            state.activity.dispatched(event_id)?;
        }

        let resp = self
            .inner
            .transport
            .provision_account(AccountProvisionRequest {
                origin,
                certificate_sha256,
                pinned_certificates,
                descriptor: raw_usage.clone(),
                provision: provision_val.clone(),
                allow_username,
                secret,
                account_secret: Some(account_secret),
            })
            .await;

        let borrowed: Vec<&str> = secrets_out.iter().map(|s| s.as_str()).collect();
        match resp {
            Ok(outcome) => {
                self.commit_verified_tls_pin(pending_pin_commit.as_ref(), None);
                if !outcome.generated_password.is_empty() {
                    secrets_out.push(outcome.generated_password.clone());
                }
                let status_code = outcome
                    .payload
                    .get("http_status")
                    .and_then(Value::as_u64)
                    .unwrap_or(200) as i64;
                let is_ack =
                    outcome.payload.get("acknowledged").and_then(Value::as_bool) == Some(true);
                let stage = if is_ack { "acknowledged" } else { "succeeded" };
                {
                    let state = self.inner.state.lock();
                    state.activity.advance_write(
                        tok_str,
                        rec_str,
                        "dispatching",
                        stage,
                        Some(status_code),
                        None,
                    )?;
                    state.activity.finish(
                        event_id,
                        FinishActivity {
                            outcome: if is_ack { "Acknowledged" } else { "Succeeded" },
                            status: Some(status_code),
                            ..Default::default()
                        },
                    )?;
                }
                let mut result_obj = match outcome.payload {
                    Value::Object(map) => map,
                    _ => Map::new(),
                };
                result_obj
                    .entry("outcome".to_owned())
                    .or_insert_with(|| Value::String(stage.to_owned()));
                result_obj
                    .entry("http_status".to_owned())
                    .or_insert_with(|| Value::Number(status_code.into()));
                if !is_ack {
                    result_obj
                        .entry("data".to_owned())
                        .or_insert_with(|| Value::Array(Vec::new()));
                }
                Ok(Value::Object(result_obj))
            }
            Err(TransportError::HttpStatus { status, body }) => {
                let raw_detail = body
                    .filter(|b| !b.is_empty())
                    .unwrap_or_else(|| format!("HTTP request failed with status {status}."));
                let clean = scrub_detail(&raw_detail, &borrowed);
                {
                    let state = self.inner.state.lock();
                    let _ = state.activity.advance_write(
                        tok_str,
                        rec_str,
                        "dispatching",
                        "failed",
                        Some(status as i64),
                        None,
                    );
                    let _ = state.activity.finish(
                        event_id,
                        FinishActivity {
                            outcome: "Failed",
                            status: Some(status as i64),
                            detail: Some(&clean),
                            ..Default::default()
                        },
                    );
                }
                Ok(json!({
                    "outcome": "failed",
                    "http_status": status,
                    "error_detail": clean,
                }))
            }
            Err(err) => {
                let clean = scrub_detail(&err.to_string(), &borrowed);
                let state = self.inner.state.lock();
                let _ = state.activity.advance_write(
                    tok_str,
                    rec_str,
                    "dispatching",
                    "uncertain",
                    None,
                    None,
                );
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Uncertain",
                        detail: Some(&clean),
                        ..Default::default()
                    },
                );
                Err(err.into())
            }
        }
    }

    /// Loads targeted secrets from `vault` into a [`SecretMaterial`] bundle, registering all secret
    /// values in `secrets_out` so every downstream response/error is guaranteed to be scrubbed.
    pub(crate) async fn load_secret_material(
        &self,
        vault_id: Uuid,
        entry_id: Uuid,
        include_totp: bool,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<SecretMaterial> {
        let view = self.inner.vault.read_entry_view(vault_id, entry_id).await?;
        let pw_payload = self
            .inner
            .vault
            .get_secret(vault_id, entry_id, SecretPurpose::Password)
            .await?;
        let (username, password) = match pw_payload {
            SecretPayload::Password { username, password } => {
                let z = Zeroizing::new(password.as_str().to_owned());
                (username, z)
            }
            _ => (view.username.clone(), Zeroizing::new(String::new())),
        };
        if !password.is_empty() {
            secrets_out.push(password.clone());
        }

        let mut totp_code: Option<Zeroizing<String>> = None;
        if include_totp || view.has_totp {
            if let Ok(SecretPayload::Totp {
                totp_secret,
                settings,
            }) = self
                .inner
                .vault
                .get_secret(vault_id, entry_id, SecretPurpose::Totp)
                .await
            {
                let seed = Zeroizing::new(totp_secret.as_str().to_owned());
                if !seed.is_empty() {
                    secrets_out.push(seed.clone());
                }
                let totp_res = if seed.trim().to_ascii_lowercase().starts_with("otpauth://") {
                    entry_totp(Some(seed.as_str()), None, None, None, None)
                } else {
                    let raw_settings = settings
                        .as_ref()
                        .map(|s| format!("{};{}", s.period, s.digits));
                    entry_totp(
                        None,
                        None,
                        Some(seed.as_str()),
                        raw_settings.as_deref(),
                        None,
                    )
                };
                if let Ok((code, _)) = totp_res {
                    secrets_out.push(code.clone());
                    totp_code = Some(code);
                }
            }
        }

        let mut custom_attributes = BTreeMap::new();
        for attr_name in &view.custom_attribute_keys {
            if let Ok(SecretPayload::CustomAttribute { name, value }) = self
                .inner
                .vault
                .get_secret(
                    vault_id,
                    entry_id,
                    SecretPurpose::CustomAttribute {
                        name: attr_name.clone(),
                    },
                )
                .await
            {
                let val_z = Zeroizing::new(value.as_str().to_owned());
                if !val_z.is_empty() {
                    secrets_out.push(val_z.clone());
                    custom_attributes.insert(name, val_z);
                }
            }
        }

        let mut forbidden = Vec::new();
        for s in secrets_out.iter() {
            if !s.is_empty() {
                forbidden.push(s.as_str().to_owned());
            }
        }

        Ok(SecretMaterial {
            username,
            password,
            url: view.url,
            totp_code,
            custom_attributes,
            ssh_private_key: None,
            ssh_passphrase: None,
            forbidden_variants: forbidden,
        })
    }

    /// Submits an [`Approval`] ticket on [`ApprovalQueue::wait_async`] and maps outcomes to
    /// [`ProtocolError`] (`Declined`, `Expired`, `Revoked`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn request_owner_approval(
        &self,
        ctx: &BrokerRequestContext,
        grant: &Grant,
        attribution: &Attribution,
        action: String,
        scope: Vec<String>,
        destination: Option<String>,
        configure: impl FnOnce(&mut Approval),
    ) -> BrokerResult<()> {
        let mut ticket = Approval::new(
            self.next_approval_id(),
            ctx.caller.uid,
            attribution.clone(),
            action,
            scope,
            destination,
            Duration::from_secs(keeper_core::protocol::APPROVAL_TIMEOUT),
        );
        ticket.os_sid = ctx.caller.os_sid.clone();
        ticket.identity = grant.identity.clone();
        ticket.project = grant.project.clone();
        ticket.requested = now_unix_secs();
        configure(&mut ticket);

        let is_workflow_enrollment = ticket.workflow_enrollment;
        let allow_paused = ticket.resume_access;
        let live = Arc::clone(&ctx.live);
        let inner = Arc::clone(&self.inner);
        let grant_id = grant.id;
        let grant_gen = grant.generation;
        let grant_rev_gen = grant.revocation_generation;
        let outcome = self
            .inner
            .approvals
            .wait_async(ticket, move || {
                if !(live)() {
                    return false;
                }
                let state = inner.state.lock();
                if state.workspace.paused && !allow_paused {
                    return false;
                }
                if is_workflow_enrollment {
                    return true;
                }
                let Some(current) = state.grants.get(grant_id) else {
                    return false;
                };
                GrantStore::is_active(Some(current), now_unix_secs())
                    && current.generation == grant_gen
                    && current.revocation_generation == grant_rev_gen
            })
            .await?;

        match outcome {
            ApprovalOutcome::Approved => Ok(()),
            ApprovalOutcome::Declined => {
                Err(proto_err(ErrorCode::Declined, "Owner declined this request.").into())
            }
            ApprovalOutcome::Expired => {
                Err(proto_err(ErrorCode::Expired, "Owner approval request timed out.").into())
            }
            ApprovalOutcome::Revoked => Err(proto_err(
                ErrorCode::Revoked,
                "Access or connection was revoked during approval.",
            )
            .into()),
        }
    }

    /// Persists an approved/auto-pinned TLS certificate fingerprint to [`GrantStore`] strictly
    /// AFTER the transport has connected and verified that the remote peer presented that exact
    /// certificate.
    pub(crate) fn commit_verified_tls_pin(
        &self,
        pending: Option<&PendingPinCommit>,
        presented_fingerprint: Option<&str>,
    ) {
        let Some(pin) = pending else {
            return;
        };
        if let Some(presented) = presented_fingerprint {
            if !presented.eq_ignore_ascii_case(&pin.fingerprint) {
                return;
            }
        }
        let mut state = self.inner.state.lock();
        let _ = state.grants.trust_result_certificate(
            pin.grant_id,
            pin.generation,
            pin.vault_id,
            pin.entry_id,
            &pin.revision,
            &pin.origin,
            &pin.fingerprint,
            &pin.expected,
            now_unix_secs(),
        );
    }

    fn finish_command_audit(
        &self,
        event_id: i64,
        result: &BrokerResult<CommandOutcome>,
        opaque: bool,
    ) -> BrokerResult<Value> {
        let state = self.inner.state.lock();
        match result {
            Ok(outcome) => {
                let wire_outcome = if opaque {
                    "dispatched".to_owned()
                } else {
                    outcome.outcome.clone()
                };
                let (activity_outcome, activity_detail) = match outcome.outcome.as_str() {
                    "succeeded" | "Succeeded" => ("Succeeded", None),
                    "failed" | "Failed" => ("Failed", None),
                    "timed_out" | "Timed out" => {
                        ("Timed out", Some("Sandboxed command execution timed out."))
                    }
                    "dispatched" | "Dispatched" => ("Dispatched", None),
                    other => (other, None),
                };
                state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: activity_outcome,
                        detail: activity_detail,
                        ..Default::default()
                    },
                )?;
                Ok(json!({ "outcome": wire_outcome }))
            }
            Err(err) => {
                let err_detail = err.to_string();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some(&err_detail),
                        ..Default::default()
                    },
                );
                let proto = match err {
                    BrokerError::Protocol(p) => p.clone(),
                    _ => proto_err(ErrorCode::Unavailable, err_detail),
                };
                Err(proto.into())
            }
        }
    }

    fn finish_https_action_audit(
        &self,
        event_id: i64,
        result: Result<keeper_transports::contract::HttpsActionResponse, TransportError>,
        secrets: &[Zeroizing<String>],
    ) -> BrokerResult<Value> {
        let borrowed: Vec<&str> = secrets.iter().map(|s| s.as_str()).collect();
        let state = self.inner.state.lock();
        match result {
            Ok(resp) if (200..300).contains(&resp.status) => {
                state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Succeeded",
                        status: Some(resp.status as i64),
                        ..Default::default()
                    },
                )?;
                Ok(json!({
                    "outcome": "succeeded",
                    "http_status": resp.status,
                }))
            }
            Ok(resp) => {
                state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        status: Some(resp.status as i64),
                        ..Default::default()
                    },
                )?;
                Ok(json!({
                    "outcome": "failed",
                    "http_status": resp.status,
                }))
            }
            Err(TransportError::HttpStatus { status, body }) => {
                let raw_detail = body
                    .filter(|b| !b.is_empty())
                    .unwrap_or_else(|| format!("HTTP request failed with status {status}."));
                let clean = scrub_detail(&raw_detail, &borrowed);
                state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        status: Some(status as i64),
                        detail: Some(&clean),
                        ..Default::default()
                    },
                )?;
                Ok(json!({
                    "outcome": "failed",
                    "http_status": status,
                    "error_detail": clean,
                }))
            }
            Err(err) => {
                let clean = scrub_detail(&err.to_string(), &borrowed);
                let outcome = match err {
                    TransportError::Timeout => "Uncertain",
                    _ => "Failed",
                };
                state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome,
                        detail: Some(&clean),
                        ..Default::default()
                    },
                )?;
                Ok(json!({
                    "outcome": outcome.to_ascii_lowercase(),
                    "error_detail": clean,
                }))
            }
        }
    }

    fn finish_https_results_audit(
        &self,
        event_id: i64,
        result: Result<keeper_transports::contract::HttpsResultResponse, TransportError>,
        allow_acknowledged: bool,
        secrets: &[Zeroizing<String>],
    ) -> BrokerResult<Value> {
        let borrowed: Vec<&str> = secrets.iter().map(|s| s.as_str()).collect();
        let state = self.inner.state.lock();
        match result {
            Ok(resp) if (200..300).contains(&resp.status) => {
                if resp.payload.get("acknowledged").and_then(Value::as_bool) == Some(true) {
                    let wire_outcome = if allow_acknowledged {
                        "acknowledged"
                    } else {
                        "uncertain"
                    };
                    state.activity.finish(
                        event_id,
                        FinishActivity {
                            outcome: wire_outcome,
                            status: Some(resp.status as i64),
                            ..Default::default()
                        },
                    )?;
                    return Ok(json!({
                        "outcome": wire_outcome,
                        "http_status": resp.status,
                    }));
                }
                let data = resp
                    .payload
                    .get("data")
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new()));
                state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Succeeded",
                        status: Some(resp.status as i64),
                        ..Default::default()
                    },
                )?;
                let mut map = Map::new();
                map.insert("outcome".to_owned(), Value::String("succeeded".to_owned()));
                map.insert("http_status".to_owned(), Value::Number(resp.status.into()));
                map.insert("data".to_owned(), data);
                if let Some(headers) = resp.payload.get("headers").filter(|v| v.is_object()) {
                    map.insert("headers".to_owned(), headers.clone());
                }
                Ok(Value::Object(map))
            }
            Ok(resp) => {
                state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        status: Some(resp.status as i64),
                        ..Default::default()
                    },
                )?;
                Ok(json!({
                    "outcome": "failed",
                    "http_status": resp.status,
                }))
            }
            Err(TransportError::HttpStatus { status, body }) => {
                let raw_detail = body
                    .filter(|b| !b.is_empty())
                    .unwrap_or_else(|| format!("HTTP request failed with status {status}."));
                let clean = scrub_detail(&raw_detail, &borrowed);
                state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        status: Some(status as i64),
                        detail: Some(&clean),
                        ..Default::default()
                    },
                )?;
                Ok(json!({
                    "outcome": "failed",
                    "http_status": status,
                    "error_detail": clean,
                }))
            }
            Err(err) => {
                let clean = scrub_detail(&err.to_string(), &borrowed);
                let outcome = match err {
                    TransportError::Timeout => "Uncertain",
                    _ => "Failed",
                };
                state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome,
                        detail: Some(&clean),
                        ..Default::default()
                    },
                )?;
                Ok(json!({
                    "outcome": outcome.to_ascii_lowercase(),
                    "error_detail": clean,
                }))
            }
        }
    }
}

/// Validated inbound broker envelope before operation dispatch.
pub(crate) struct ParsedEnvelope<'a> {
    pub raw: &'a Value,
    pub obj: &'a Map<String, Value>,
    pub operation: &'a str,
    pub token: Option<String>,
    pub attribution: Attribution,
    pub upload_bytes: Option<Vec<u8>>,
}

/// Pre-commit gate invoked after KDBX staging succeeds and before atomic commit:
/// 1. Rotates entry credential revision if password or username is changing (including clearing
///    username to `""`) and refreshes grants for generated rotations.
/// 2. Transitions `edit_requests.status` from `"applying"` to `"dispatched"`.
fn pre_commit_invalidate_and_dispatch(
    workspace: &mut Workspace,
    grants: &mut GrantStore,
    activity: &ActivityStore,
    req: &EditRequest,
    old_username: &str,
    now: f64,
    mark_dispatched: &mut (dyn FnMut() -> keeper_policy::PolicyResult<()> + Send),
) -> keeper_policy::PolicyResult<()> {
    if let Some(entry_id) = req.entry {
        let password_changed = req.operation == EditOperation::ReplacePassword;
        let username_field = req.fields.get("username").map(String::as_str);
        let username_changed = username_field.is_some_and(|u| u != old_username);
        if password_changed || username_changed {
            let new_username = username_field.unwrap_or(old_username);
            let generated = req.password_source == Some(PasswordSource::Generate);
            workspace.registry.invalidate_entry_credentials(
                req.vault,
                entry_id,
                old_username,
                new_username,
                password_changed,
                generated,
            )?;
            if let Some(rev) = workspace.credential_revision(req.vault, entry_id) {
                let grant_ids: Vec<Uuid> = grants.records().keys().copied().collect();
                for gid in grant_ids {
                    let _ = grants.refresh_rotated_credential(
                        workspace, activity, gid, req.vault, entry_id, &rev, now,
                    );
                }
            }
        }
    }
    mark_dispatched()
}

/// Selects the appropriate sandbox network relay transport for `origin` (`Socks5HttpsProxy` for
/// `https://` destinations like `git.exe`/`curl.exe`, `ProxyCommandNamedPipe` for `tcp://`).
fn networked_transport_for_origin(origin: &str) -> NetworkTransportSpec {
    if origin.starts_with("https://") {
        NetworkTransportSpec::Socks5HttpsProxy {
            relay_port: 1,
            socks_username: format!("keeper-{}", uuid_str(Uuid::new_v4())),
        }
    } else {
        NetworkTransportSpec::ProxyCommandNamedPipe {
            pipe_endpoint: format!(r"\\.\pipe\keeper-prompt-{}", uuid_str(Uuid::new_v4())),
        }
    }
}

/// Parses and validates an inbound `use_password` `provision` block against `ProvisionAccountPayload`.
fn parse_provision_payload(
    provision_val: &Value,
    vault: Uuid,
    entry: Uuid,
    receipt: Uuid,
    usage: &UsageDescriptor,
) -> BrokerResult<ProvisionAccountPayload> {
    let prov_obj = provision_val.as_object().ok_or_else(|| {
        proto_err(
            ErrorCode::InvalidRequest,
            "Provide an account entry and destination body fields.",
        )
    })?;
    reject_unknown_keys(prov_obj, &["entry", "body_type", "fields"])?;
    let account = req_uuid_field(prov_obj, "entry")?;
    let body_type: BodyEncoding = serde_json::from_value(
        prov_obj.get("body_type").cloned().unwrap_or(Value::Null),
    )
    .map_err(|_| {
        proto_err(
            ErrorCode::InvalidRequest,
            "provision.body_type must be 'json' or 'form'.",
        )
    })?;
    let fields: ProvisionAccountFields = serde_json::from_value(
        prov_obj.get("fields").cloned().unwrap_or(Value::Null),
    )
    .map_err(|_| {
        proto_err(
            ErrorCode::InvalidRequest,
            "Bind the account password and optional username to named fields.",
        )
    })?;
    let payload = ProvisionAccountPayload {
        vault,
        entry,
        account,
        receipt,
        workflow: usage.clone(),
        body_type,
        fields,
    };
    payload
        .validate()
        .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;
    Ok(payload)
}

/// Converts a [`keeper_vault::OwnerSnapshot`] into a [`keeper_policy::UnlockedVaultSnapshot`].
pub fn convert_owner_snapshot(snap: OwnerSnapshot) -> UnlockedVaultSnapshot {
    let groups = snap
        .groups
        .into_iter()
        .map(|g| keeper_policy::DiscoveryGroup {
            id: g.id,
            name: g.name,
            parent: g.parent,
        })
        .collect();
    let entries = snap
        .entries
        .into_iter()
        .map(|e| UnlockedEntrySnapshot {
            id: e.id,
            title: e.title,
            group: e.group_id,
            group_path: e.group_path,
            username: e.username,
            url: e.url,
            has_totp: e.has_totp,
            custom_attribute_keys: e.custom_attribute_keys,
            attachments: e.attachments.into_iter().map(|a| a.name).collect(),
            created: e.created,
            modified: e.modified,
        })
        .collect();
    let recycle = keeper_policy::RecycleBinInfo {
        enabled: snap.recycle_bin.enabled,
        path: snap.recycle_bin.path,
    };
    UnlockedVaultSnapshot::new(groups, entries, Some(recycle))
}

/// Maps a [`GrantStatus`] enum variant to its wire lowercase string.
pub(crate) const fn grant_status_str(status: GrantStatus) -> &'static str {
    match status {
        GrantStatus::Pending => "pending",
        GrantStatus::Active => "active",
        GrantStatus::Disabled => "disabled",
        GrantStatus::Expired => "expired",
        GrantStatus::Removed => "removed",
        GrantStatus::Denied => "denied",
    }
}

/// Projects full non-secret grant metadata (`access_status(details=true)` parity).
pub fn access_details(
    token: &Grant,
    grants: &GrantStore,
    workspace: &Workspace,
    now: f64,
) -> Value {
    let mut map = Map::new();
    map.insert(
        "status".to_owned(),
        Value::String(grant_status_str(token.status).to_owned()),
    );
    map.insert("identity".to_owned(), Value::String(token.identity.clone()));
    map.insert("project".to_owned(), Value::String(token.project.clone()));
    map.insert(
        "model".to_owned(),
        token
            .context
            .model
            .as_ref()
            .map(|s| Value::String(s.clone()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "chat".to_owned(),
        token
            .context
            .chat
            .as_ref()
            .map(|s| Value::String(s.clone()))
            .unwrap_or(Value::Null),
    );
    map.insert(
        "chat_id".to_owned(),
        token
            .context
            .chat_id
            .as_ref()
            .map(|s| Value::String(s.clone()))
            .unwrap_or(Value::Null),
    );

    let scope_arr: Vec<Value> = token
        .scope
        .iter()
        .map(|s| project_scope_item(s, workspace))
        .collect();
    map.insert("scope".to_owned(), Value::Array(scope_arr));

    let req_items: Vec<Value> = token
        .items
        .iter()
        .map(|it| project_requested_item(it, workspace))
        .collect();
    map.insert("requested_items".to_owned(), Value::Array(req_items));

    let pending_change = match token
        .change
        .as_ref()
        .filter(|c| c.status == keeper_policy::ChangeStatus::Pending)
    {
        Some(ch) => json!({
            "id": uuid_str(ch.id),
            "mode": match ch.mode {
                ChangeMode::Replace => "replace",
                ChangeMode::Add => "add",
            },
            "items": ch.items.iter().map(|it| project_requested_item(it, workspace)).collect::<Vec<_>>(),
        }),
        None => Value::Null,
    };
    map.insert("pending_change".to_owned(), pending_change);

    if let Some((wf_id, _)) = token.workflow {
        map.insert("workflow".to_owned(), Value::String(uuid_str(wf_id)));
    }
    map.insert("paused".to_owned(), Value::Bool(workspace.paused));

    if let Some(ch) = token
        .change
        .as_ref()
        .filter(|c| c.status == keeper_policy::ChangeStatus::Denied)
    {
        map.insert(
            "last_change".to_owned(),
            json!({ "id": uuid_str(ch.id), "status": "denied" }),
        );
    }

    if token.status.is_live() {
        if let Some(exp) = token.expires_at {
            let exp_i = exp as i64;
            let rem_i = ((exp - now).max(0.0)) as i64;
            map.insert("expires_at".to_owned(), Value::Number(exp_i.into()));
            map.insert("expires_in".to_owned(), Value::Number(rem_i.into()));
        }
    }

    match token.extension.as_ref() {
        Some(ext) if ext.status == ExtensionStatus::Pending => {
            map.insert(
                "pending_extension".to_owned(),
                json!({ "id": uuid_str(ext.id), "days": ext.days }),
            );
        }
        Some(ext) if ext.status == ExtensionStatus::Denied => {
            map.insert("pending_extension".to_owned(), Value::Null);
            map.insert(
                "last_extension".to_owned(),
                json!({ "id": uuid_str(ext.id), "status": "denied" }),
            );
        }
        _ => {
            map.insert("pending_extension".to_owned(), Value::Null);
        }
    }

    let _ = grants;
    Value::Object(map)
}

fn project_scope_item(scope: &Scope, workspace: &Workspace) -> Value {
    let mut obj = Map::new();
    obj.insert("vault".to_owned(), Value::String(uuid_str(scope.vault)));
    obj.insert(
        "entry".to_owned(),
        scope
            .entry
            .map(|e| Value::String(uuid_str(e)))
            .unwrap_or(Value::Null),
    );
    obj.insert(
        "group".to_owned(),
        scope
            .group
            .map(|g| Value::String(uuid_str(g)))
            .unwrap_or(Value::Null),
    );
    obj.insert("metadata".to_owned(), Value::Bool(scope.metadata));
    obj.insert("username".to_owned(), Value::Bool(scope.username));
    obj.insert("url".to_owned(), Value::Bool(scope.url));
    if scope.notes {
        obj.insert("notes".to_owned(), Value::Bool(true));
    }
    obj.insert(
        "action".to_owned(),
        scope
            .action
            .as_ref()
            .map(|a| Value::String(a.clone()))
            .unwrap_or(Value::Null),
    );
    obj.insert(
        "edits".to_owned(),
        Value::Array(
            scope
                .edits
                .iter()
                .map(|e| Value::String(e.as_str().to_owned()))
                .collect(),
        ),
    );
    if !scope.uses.is_empty() {
        obj.insert(
            "uses".to_owned(),
            Value::Array(
                scope
                    .uses
                    .iter()
                    .map(|u| Value::String(u.as_str().to_owned()))
                    .collect(),
            ),
        );
        obj.insert(
            "origins".to_owned(),
            Value::Array(
                scope
                    .origins
                    .iter()
                    .map(|o| Value::String(o.clone()))
                    .collect(),
            ),
        );
    }
    let vault_locked = workspace.owner_session(scope.vault).is_none();
    obj.insert("vault_locked".to_owned(), Value::Bool(vault_locked));

    let mut is_stale = false;
    if let Some(entry_id) = scope.entry {
        if let Some(ref act_id) = scope.action {
            let expected = workspace
                .registry
                .get(scope.vault)
                .and_then(|r| r.binding(entry_id, act_id))
                .map(|b| uuid_str(b.revision));
            if expected.as_deref() != scope.revision.as_deref() {
                is_stale = true;
            }
        }
        if !scope.uses.is_empty() {
            let expected = workspace.credential_revision(scope.vault, entry_id);
            if expected.as_deref() != scope.use_revision.as_deref() {
                is_stale = true;
            }
        }
    }
    obj.insert("stale".to_owned(), Value::Bool(is_stale));

    if !scope.result_certificates.is_empty() {
        obj.insert(
            "pinned_origins".to_owned(),
            Value::Array(
                scope
                    .result_certificates
                    .iter()
                    .map(|(o, _)| Value::String(o.clone()))
                    .collect(),
            ),
        );
    }
    if !scope.ssh_host_keys.is_empty() {
        obj.insert(
            "pinned_ssh_hosts".to_owned(),
            Value::Array(
                scope
                    .ssh_host_keys
                    .iter()
                    .map(|(o, _)| Value::String(o.clone()))
                    .collect(),
            ),
        );
    }
    Value::Object(obj)
}

fn project_requested_item(item: &Item, workspace: &Workspace) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "vault".to_owned(),
        item.vault
            .map(|v| Value::String(uuid_str(v)))
            .unwrap_or(Value::Null),
    );
    obj.insert(
        "entry".to_owned(),
        item.entry
            .map(|e| Value::String(uuid_str(e)))
            .unwrap_or(Value::Null),
    );
    obj.insert(
        "group".to_owned(),
        item.group
            .map(|g| Value::String(uuid_str(g)))
            .unwrap_or(Value::Null),
    );
    let derived_label = item.label.clone().or_else(|| {
        item.vault.and_then(|v| {
            let session = workspace.owner_session(v)?;
            if let Some(eid) = item.entry {
                session
                    .entries
                    .iter()
                    .find(|e| e.id == eid)
                    .map(|e| e.title.clone())
            } else if let Some(gid) = item.group {
                session
                    .groups
                    .iter()
                    .find(|g| g.id == gid)
                    .map(|g| g.name.clone())
            } else {
                None
            }
        })
    });
    obj.insert(
        "label".to_owned(),
        derived_label.map(Value::String).unwrap_or(Value::Null),
    );
    obj.insert("metadata".to_owned(), Value::Bool(item.metadata));
    obj.insert("username".to_owned(), Value::Bool(item.username));
    obj.insert("url".to_owned(), Value::Bool(item.url));
    if item.notes {
        obj.insert("notes".to_owned(), Value::Bool(true));
    }
    obj.insert(
        "action".to_owned(),
        item.action
            .as_ref()
            .map(|a| Value::String(a.clone()))
            .unwrap_or(Value::Null),
    );
    obj.insert(
        "edits".to_owned(),
        Value::Array(
            item.edits
                .iter()
                .map(|e| Value::String(e.as_str().to_owned()))
                .collect(),
        ),
    );
    if !item.uses.is_empty() {
        obj.insert(
            "uses".to_owned(),
            Value::Array(
                item.uses
                    .iter()
                    .map(|u| Value::String(u.as_str().to_owned()))
                    .collect(),
            ),
        );
        obj.insert(
            "origins".to_owned(),
            Value::Array(
                item.origins
                    .iter()
                    .map(|o| Value::String(o.clone()))
                    .collect(),
            ),
        );
    }
    Value::Object(obj)
}

pub(crate) fn status_to_error_code(status: GrantStatus) -> ErrorCode {
    match status {
        GrantStatus::Pending => ErrorCode::Ineligible,
        GrantStatus::Denied => ErrorCode::Declined,
        GrantStatus::Expired => ErrorCode::Expired,
        GrantStatus::Removed | GrantStatus::Disabled => ErrorCode::Revoked,
        GrantStatus::Active => ErrorCode::Unavailable,
    }
}

pub(crate) fn resolve_target_vault(
    workspace: &Workspace,
    grant: &Grant,
    explicit_vault: Option<Uuid>,
) -> BrokerResult<Uuid> {
    if let Some(v) = explicit_vault {
        return Ok(v);
    }
    let regs = workspace.registry.registrations();
    if regs.is_empty() {
        return Err(proto_err(ErrorCode::Unavailable, "No vault is registered.").into());
    }
    if regs.len() == 1 {
        return Ok(regs[0].id);
    }
    let distinct_grant_vaults: BTreeSet<Uuid> = grant.scope.iter().map(|s| s.vault).collect();
    if distinct_grant_vaults.len() == 1 {
        return Ok(*distinct_grant_vaults.iter().next().unwrap());
    }
    Err(proto_err(ErrorCode::SelectVault, "Specify which vault UUID to use.").into())
}

fn parse_attribution(val: Option<&Value>) -> BrokerResult<Attribution> {
    let Some(val) = val else {
        return Ok(Attribution::default());
    };
    if val.is_null() {
        return Ok(Attribution::default());
    }
    let obj = val
        .as_object()
        .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "context must be a JSON object."))?;
    reject_unknown_keys(obj, &["model", "chat", "chat_id", "note"])?;
    let attr = Attribution {
        model: opt_string_field(obj, "model")?.map(str::to_owned),
        chat: opt_string_field(obj, "chat")?.map(str::to_owned),
        chat_id: opt_string_field(obj, "chat_id")?.map(str::to_owned),
        note: opt_string_field(obj, "note")?.map(str::to_owned),
    };
    Ok(attr.validated()?)
}

fn parse_entry_fields(val: Option<&Value>) -> BrokerResult<Vec<&'static str>> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "fields must be a JSON array."))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(name) = item.as_str() else {
            return Err(
                proto_err(ErrorCode::InvalidRequest, "fields items must be strings.").into(),
            );
        };
        let Some(&canonical) = ENTRY_FIELDS.iter().find(|&&f| f == name) else {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("Unsupported entry metadata field: {name}."),
            )
            .into());
        };
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    Ok(out)
}

fn validate_upload_decl(
    obj: &Map<String, Value>,
    operation: &str,
    supplied_bytes: Option<&[u8]>,
) -> BrokerResult<Option<Vec<u8>>> {
    let Some(upload_val) = obj.get("upload") else {
        if supplied_bytes.is_some() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Unexpected binary upload without upload declaration.",
            )
            .into());
        }
        return Ok(None);
    };
    if upload_val.is_null() {
        return Ok(None);
    }
    if operation != "use_password" && operation != "ssh_upload" {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "Binary upload is not supported for this operation.",
        )
        .into());
    }
    let meta = upload_val
        .as_object()
        .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "upload must be an object."))?;
    reject_unknown_keys(meta, &["size", "sha256"])?;
    let size = req_u64_field(meta, "size")?;
    if size == 0 || size as usize > UPLOAD_LIMIT {
        return Err(proto_err(
            ErrorCode::TooLarge,
            format!("upload.size must be between 1 and {UPLOAD_LIMIT} bytes."),
        )
        .into());
    }
    let expected_sha = req_nonempty_str(meta, "sha256")?;
    if expected_sha.len() != 64
        || !expected_sha
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "upload.sha256 must be 64 lowercase hexadecimal characters.",
        )
        .into());
    }
    let bytes = supplied_bytes.ok_or_else(|| {
        proto_err(
            ErrorCode::InvalidRequest,
            "Declared upload payload was not received.",
        )
    })?;
    if bytes.len() != size as usize {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "Uploaded byte count did not match declared upload.size.",
        )
        .into());
    }
    if sha256_hex(bytes) != expected_sha {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "Uploaded content SHA-256 digest did not match upload.sha256.",
        )
        .into());
    }
    Ok(Some(bytes.to_vec()))
}

fn edit_preview_to_vault_spec(
    preview: &EditPreview,
    owner_password: Option<&str>,
) -> keeper_policy::PolicyResult<VaultEditSpec> {
    let req = &preview.record.request;
    let field = |k: &str| req.fields.get(k).cloned();
    match req.operation {
        EditOperation::CreateGroup => Ok(VaultEditSpec::CreateGroup {
            parent_id: req.parent,
            name: field("name").unwrap_or_default(),
        }),
        EditOperation::RenameGroup => Ok(VaultEditSpec::RenameGroup {
            group_id: req
                .group
                .ok_or_else(|| keeper_policy::PolicyError::Validation("Missing group.".into()))?,
            name: field("name").unwrap_or_default(),
        }),
        EditOperation::MoveGroup => Ok(VaultEditSpec::MoveGroup {
            group_id: req
                .group
                .ok_or_else(|| keeper_policy::PolicyError::Validation("Missing group.".into()))?,
            parent_id: req.parent,
        }),
        EditOperation::RecycleGroup => Ok(VaultEditSpec::RecycleGroup {
            group_id: req
                .group
                .ok_or_else(|| keeper_policy::PolicyError::Validation("Missing group.".into()))?,
        }),
        EditOperation::CreateEntry => {
            let (pw, generate) = match req.password_source {
                Some(PasswordSource::Generate) => (None, true),
                Some(PasswordSource::Owner) => (owner_password.map(SecretText::new), false),
                None => (None, false),
            };
            Ok(VaultEditSpec::CreateEntry {
                parent_id: req.parent.ok_or_else(|| {
                    keeper_policy::PolicyError::Validation("Missing parent group.".into())
                })?,
                title: field("title").unwrap_or_default(),
                username: field("username").unwrap_or_default(),
                url: field("url").unwrap_or_default(),
                notes: field("notes"),
                password: pw,
                generate_password: generate,
            })
        }
        EditOperation::UpdateEntry => Ok(VaultEditSpec::UpdateEntry {
            entry_id: req
                .entry
                .ok_or_else(|| keeper_policy::PolicyError::Validation("Missing entry.".into()))?,
            title: field("title"),
            username: field("username"),
            url: field("url"),
            notes: field("notes"),
            password: None,
            generate_password: false,
        }),
        EditOperation::MoveEntry => Ok(VaultEditSpec::MoveEntry {
            entry_id: req
                .entry
                .ok_or_else(|| keeper_policy::PolicyError::Validation("Missing entry.".into()))?,
            parent_id: req.parent.ok_or_else(|| {
                keeper_policy::PolicyError::Validation("Missing destination group.".into())
            })?,
        }),
        EditOperation::RecycleEntry => Ok(VaultEditSpec::RecycleEntry {
            entry_id: req
                .entry
                .ok_or_else(|| keeper_policy::PolicyError::Validation("Missing entry.".into()))?,
        }),
        EditOperation::ReplacePassword => {
            let (pw, generate) = match req.password_source {
                Some(PasswordSource::Owner) => (owner_password.map(SecretText::new), false),
                _ => (None, true),
            };
            Ok(VaultEditSpec::ReplacePassword {
                entry_id: req.entry.ok_or_else(|| {
                    keeper_policy::PolicyError::Validation("Missing entry.".into())
                })?,
                password: pw,
                generate_password: generate,
            })
        }
        EditOperation::MoveInto => Err(keeper_policy::PolicyError::Validation(
            "move_into is a group capability, not an edit operation.".into(),
        )),
    }
}

pub(crate) fn str_uses_secret_template(s: &str) -> bool {
    s.contains("{{password}}")
        || s.contains("{{username}}")
        || s.contains("{{totp}}")
        || s.contains("{{attr.")
}

pub(crate) fn value_uses_secret_template(val: &Value) -> bool {
    match val {
        Value::String(s) => str_uses_secret_template(s),
        Value::Array(items) => items.iter().any(value_uses_secret_template),
        Value::Object(map) => map.values().any(value_uses_secret_template),
        _ => false,
    }
}

/// Returns `true` when the request carries credentials inside a request body, private login
/// exchange, or URL query parameter (which require the `https_body` permission).
///
/// Header-only API-key authentication (such as `X-API-Key: {{password}}`) and nonsecret binary
/// uploads (`raw_body` / `multipart`) do NOT require `https_body`; the standard `https` /
/// `https_results` permission on the approved entry and origin is sufficient.
pub(crate) fn usage_requests_https_body(usage: &UsageDescriptor, _has_upload: bool) -> bool {
    match usage {
        UsageDescriptor::Https { json, query, .. } => {
            json.as_ref().is_some_and(value_uses_secret_template)
                || query.values().any(|v| str_uses_secret_template(v))
        }
        UsageDescriptor::HttpsResults { login, request, .. } => {
            login.is_some()
                || request
                    .json
                    .as_ref()
                    .is_some_and(value_uses_secret_template)
                || request.query.values().any(|v| str_uses_secret_template(v))
        }
        _ => false,
    }
}

fn origin_from_https_url(url: &str) -> BrokerResult<String> {
    let parsed = Destination::parse(url, &[Scheme::Https])?;
    let full = parsed.url();
    let authority_end = full[8..].find('/').map(|idx| 8 + idx).unwrap_or(full.len());
    Ok(Destination::parse_https_origin(&full[..authority_end])?.url())
}

fn usage_target_origin(usage: &UsageDescriptor) -> BrokerResult<Option<String>> {
    match usage {
        UsageDescriptor::LocalCommand { .. } => Ok(None),
        UsageDescriptor::NetworkedCommand { origin, .. } => {
            let parsed = Destination::parse_origin(origin, &[Scheme::Https, Scheme::Tcp])?;
            Ok(Some(parsed.url()))
        }
        UsageDescriptor::Https { url, .. } => Ok(Some(origin_from_https_url(url)?)),
        UsageDescriptor::HttpsResults { origin, .. } => {
            let parsed = Destination::parse_https_origin(origin)?;
            Ok(Some(parsed.url()))
        }
        UsageDescriptor::Browser { url, .. } => Ok(Some(origin_from_https_url(url)?)),
    }
}

fn usage_cert_pin(usage: &UsageDescriptor) -> Option<&str> {
    match usage {
        UsageDescriptor::Https {
            certificate_sha256, ..
        }
        | UsageDescriptor::HttpsResults {
            certificate_sha256, ..
        } => certificate_sha256.as_deref(),
        _ => None,
    }
}

fn is_write_results_usage(usage: &UsageDescriptor) -> bool {
    match usage {
        UsageDescriptor::HttpsResults { request, .. } => {
            !matches!(request.method, None | Some(HttpMethod::Get))
        }
        _ => false,
    }
}

fn http_method_str(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Get => "GET",
        HttpMethod::Head => "HEAD",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Delete => "DELETE",
        HttpMethod::Options => "OPTIONS",
    }
}

/// Decodes a validated base64 string for attachments/SSH content using our internal decoder.
#[allow(dead_code)]
pub(crate) fn decode_validated_base64(input: &str) -> BrokerResult<Vec<u8>> {
    decode_base64(input).map_err(|msg| proto_err(ErrorCode::InvalidRequest, msg).into())
}
