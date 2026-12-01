//! Scoped SSH execution and SFTP coordinator (`ssh_exec`, `ssh_upload`, `ssh_download`) enforcing
//! the `ssh_sudo` + `ssh_exec` capability invariant, TOFU host-key pinning (`HostKeyMismatch`),
//! reuse permits (`MAX_SSH_PERMITS = 64`), and secret-scrubbed output truncation.

use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::{ErrorCode, MAX_SSH_REUSE_MINUTES, MAX_SSH_TIMEOUT, UPLOAD_LIMIT};
use keeper_core::scrub::scrub_multiline_output;
use keeper_core::usage::CredentialUse;
use keeper_policy::{
    now_unix_secs, Attribution, BeginActivity, FinishActivity, Grant, GrantStore, ReviewActionKey,
    ScopedAutoApprovalKey,
};
use keeper_transports::contract::{
    SecretMaterial, SshDownloadRequest, SshExecRequest, SshResultResponse, SshUploadRequest,
    TransportError,
};
use keeper_transports::ssh::{contains_forbidden_bytes, normalize_ssh_fingerprint_hex};
use keeper_vault::{SecretPayload, SecretPurpose};
use parking_lot::Mutex;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{protocol_error_to_json, BrokerResult};
use crate::scoped::{
    replace_origin_pin, resolve_target_vault, BrokerRequestContext, BrokerState, PendingPinCommit,
    ScopedBroker,
};
use crate::util::{
    decode_base64, encode_base64, opt_bool_field, opt_string_field, opt_u64_field, opt_uuid_field,
    proto_err, reject_unknown_keys, req_nonempty_str, req_uuid_field, scrub_detail, uuid_str,
};

/// Maximum cached SSH execution/SFTP reuse permits (`MAX_SSH_PERMITS = 64`).
pub const MAX_SSH_PERMITS: usize = 64;
/// Maximum SSH download byte limit (`1 MiB`, staying inside protocol `RESPONSE_LIMIT`).
pub const MAX_SSH_DOWNLOAD_BYTES: usize = 1_048_576;
/// Default `ssh_download` byte cap for `encoding: "text"` matching Linux (`256 KiB`).
pub const DEFAULT_SSH_DOWNLOAD_TEXT_BYTES: usize = 262_144;
/// Default `ssh_download` byte cap for `encoding: "base64"` matching Linux (`512 KiB`).
pub const DEFAULT_SSH_DOWNLOAD_BASE64_BYTES: usize = 524_288;
/// Maximum text output characters returned from `ssh_exec` stdout/stderr.
const MAX_SSH_TEXT_OUTPUT: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SshPermitKey {
    token_id: Uuid,
    revocation_generation: u64,
    uid: i64,
    os_sid: Option<String>,
    vault_id: Uuid,
    entry_id: Uuid,
    origin: String,
    action_kind: String,
}

#[derive(Debug, Clone)]
struct SshPermit {
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct SshPermitStore {
    permits: HashMap<SshPermitKey, SshPermit>,
    clock_offset: Duration,
}

impl SshPermitStore {
    fn now(&self) -> Instant {
        Instant::now() + self.clock_offset
    }

    fn prune(&mut self) {
        let now = self.now();
        self.permits.retain(|_, p| p.expires_at > now);
    }
}

/// SSH & SFTP broker coordinator backed by [`ScopedBroker`].
#[derive(Clone)]
pub struct SshAccess {
    scoped: ScopedBroker,
    permits: Arc<Mutex<SshPermitStore>>,
}

impl SshAccess {
    /// Creates an [`SshAccess`] coordinator sharing `scoped`'s policy, vault, and transport state.
    pub fn new(scoped: ScopedBroker) -> Self {
        Self {
            scoped,
            permits: Arc::new(Mutex::new(SshPermitStore::default())),
        }
    }

    /// Advances the internal SSH permit clock for deterministic expiry tests.
    pub fn advance_clock(&self, delta: Duration) {
        self.permits.lock().clock_offset += delta;
    }

    /// Dispatches `ssh_exec`, `ssh_upload`, or `ssh_download` and returns serialized wire JSON.
    pub async fn handle_request(&self, req_val: Value, ctx: BrokerRequestContext) -> Value {
        let mut secrets = Vec::new();
        let res = self.handle_inner(&req_val, &ctx, &mut secrets).await;
        let borrowed: Vec<&str> = secrets.iter().map(|s| s.as_str()).collect();
        match res {
            Ok(val) => val,
            Err(err) => protocol_error_to_json(&err.into_protocol_error(&borrowed), &borrowed),
        }
    }

    async fn handle_inner(
        &self,
        req_val: &Value,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        let env = self.scoped.parse_and_check_request(req_val, ctx).await?;

        let _ = self.scoped.charge_rate_limit(
            &ctx.caller,
            &env.attribution,
            env.token.as_deref(),
            &ctx.client_key,
            false,
        )?;

        let mut grant =
            self.scoped
                .require_active_grant(&ctx.caller, env.token.as_deref(), false, true)?;
        let explicit_vault = opt_uuid_field(env.obj, "vault")?;
        let vault_id = {
            let st = self.scoped.lock_state();
            resolve_target_vault(&st.workspace, &grant, explicit_vault)?
        };
        let entry_id = req_uuid_field(env.obj, "entry")?;
        let raw_origin = req_nonempty_str(env.obj, "origin")?;
        let dest = Destination::parse_origin(raw_origin, &[Scheme::Ssh])?;
        let origin_url = dest.url();
        let (host, port) = parse_ssh_host_port(&origin_url)?;

        let attachment_name = opt_string_field(env.obj, "attachment")?.map(str::to_owned);
        let requested_host_key = match opt_string_field(env.obj, "host_key_sha256")? {
            Some(fp) => Some(normalize_ssh_fingerprint_hex(fp).map_err(|_| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "host_key_sha256 must be 64 lowercase hex characters or OpenSSH SHA256:<base64>.",
                )
            })?),
            None => None,
        };
        let timeout_secs = match opt_u64_field(env.obj, "timeout")? {
            Some(t) if (1..=MAX_SSH_TIMEOUT).contains(&t) => t,
            Some(_) => {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "timeout must be between 1 and 120 seconds.",
                )
                .into())
            }
            None => 30,
        };
        let has_reuse = env.obj.contains_key("reuse_minutes");
        let reuse_minutes = match opt_u64_field(env.obj, "reuse_minutes")? {
            Some(m) if m <= MAX_SSH_REUSE_MINUTES => {
                if has_reuse {
                    Some(m)
                } else {
                    None
                }
            }
            Some(_) => {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "reuse_minutes exceeds maximum SSH reuse limit.",
                )
                .into())
            }
            None => None,
        };

        let (op_kind, sudo_requested, sudo_entry_id) = match env.operation {
            "ssh_exec" => {
                reject_unknown_keys(
                    env.obj,
                    &[
                        "version",
                        "operation",
                        "token",
                        "vault",
                        "entry",
                        "origin",
                        "attachment",
                        "host_key_sha256",
                        "timeout",
                        "reuse_minutes",
                        "command",
                        "sudo",
                        "sudo_entry",
                        "context",
                    ],
                )?;
                let command = req_nonempty_str(env.obj, "command")?.to_owned();
                if command.contains('\0') {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "SSH command cannot contain null bytes.",
                    )
                    .into());
                }
                let sudo = opt_bool_field(env.obj, "sudo", false)?;
                let sudo_entry = opt_uuid_field(env.obj, "sudo_entry")?;
                if sudo_entry.is_some() && !sudo {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "sudo_entry requires sudo: true.",
                    )
                    .into());
                }
                (SshOpKind::Exec { command }, sudo, sudo_entry)
            }
            "ssh_upload" => {
                reject_unknown_keys(
                    env.obj,
                    &[
                        "version",
                        "operation",
                        "token",
                        "vault",
                        "entry",
                        "origin",
                        "attachment",
                        "host_key_sha256",
                        "timeout",
                        "reuse_minutes",
                        "remote_path",
                        "mode",
                        "content_base64",
                        "upload",
                        "context",
                    ],
                )?;
                let remote_path = req_nonempty_str(env.obj, "remote_path")?.to_owned();
                let mode =
                    Some(parse_octal_mode(opt_string_field(env.obj, "mode")?)?.unwrap_or(0o600));
                let content_b64 = opt_string_field(env.obj, "content_base64")?;
                if content_b64.is_some() && env.upload_bytes.is_some() {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "Provide either content_base64 or binary upload, not both.",
                    )
                    .into());
                }
                let upload_bytes = if let Some(b) = env.upload_bytes.clone() {
                    b
                } else if let Some(b64) = content_b64 {
                    let decoded = decode_base64(b64)
                        .map_err(|msg| proto_err(ErrorCode::InvalidRequest, msg))?;
                    if decoded.len() > UPLOAD_LIMIT {
                        return Err(proto_err(
                            ErrorCode::TooLarge,
                            "Decoded upload exceeds upload limit.",
                        )
                        .into());
                    }
                    decoded
                } else {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "ssh_upload requires upload or content_base64.",
                    )
                    .into());
                };
                (
                    SshOpKind::Upload {
                        remote_path,
                        mode,
                        upload_bytes,
                    },
                    false,
                    None,
                )
            }
            "ssh_download" => {
                reject_unknown_keys(
                    env.obj,
                    &[
                        "version",
                        "operation",
                        "token",
                        "vault",
                        "entry",
                        "origin",
                        "attachment",
                        "host_key_sha256",
                        "timeout",
                        "reuse_minutes",
                        "remote_path",
                        "encoding",
                        "max_bytes",
                        "context",
                    ],
                )?;
                let remote_path = req_nonempty_str(env.obj, "remote_path")?.to_owned();
                let encoding = match opt_string_field(env.obj, "encoding")? {
                    Some("text") | None => SshDownloadEncoding::Text,
                    Some("base64") => SshDownloadEncoding::Base64,
                    Some(_) => {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "encoding must be 'text' or 'base64'.",
                        )
                        .into())
                    }
                };
                let max_bytes = match opt_u64_field(env.obj, "max_bytes")? {
                    Some(m) if (1..=MAX_SSH_DOWNLOAD_BYTES as u64).contains(&m) => m as usize,
                    Some(_) => {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "max_bytes exceeds allowed SSH download size.",
                        )
                        .into())
                    }
                    None => match encoding {
                        SshDownloadEncoding::Text => DEFAULT_SSH_DOWNLOAD_TEXT_BYTES,
                        SshDownloadEncoding::Base64 => DEFAULT_SSH_DOWNLOAD_BASE64_BYTES,
                    },
                };
                (
                    SshOpKind::Download {
                        remote_path,
                        encoding,
                        max_bytes,
                    },
                    false,
                    None,
                )
            }
            other => {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Unsupported SSH operation: {other}."),
                )
                .into())
            }
        };

        let required_use = match op_kind {
            SshOpKind::Exec { .. } => CredentialUse::SshExec,
            SshOpKind::Upload { .. } | SshOpKind::Download { .. } => CredentialUse::SshSftp,
        };

        // Check scope permissions, sudo+ssh_exec invariant, and existing SSH host-key pin status.
        let (
            reg_name,
            current_rev,
            mut pinned_keys,
            prompt_host_key,
            pending_host_pin,
            auto_approved,
            reuse_enabled,
        ) = {
            let mut st = self.scoped.lock_state();
            if st.workspace.session(vault_id).is_none() {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
            }
            let Some(reg) = st.workspace.registry.get(vault_id) else {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is unavailable.").into());
            };
            let reg_name = reg.name.clone();
            let rev = st.workspace.credential_revision(vault_id, entry_id);

            let has_matching_scopes = grant.scope.iter().any(|s| {
                s.vault == vault_id
                    && s.entry == Some(entry_id)
                    && s.uses.contains(&required_use)
                    && s.origins.iter().any(|o| o == &origin_url)
            });
            if !has_matching_scopes {
                return Err(proto_err(
                    ErrorCode::Ineligible,
                    "Token does not approve this SSH operation or origin.",
                )
                .into());
            }

            if sudo_requested {
                if let Some(sid) = sudo_entry_id {
                    // When a separate sudo_entry is supplied, primary entry only needs ssh_exec
                    // (verified above); sudo_entry MUST be authorized for ssh_sudo at the exact
                    // origin, not released, and match its current credential_revision.
                    if grant.released_entries.contains(&(vault_id, sid)) {
                        return Err(proto_err(
                            ErrorCode::Ineligible,
                            "Requested sudo_entry has been released from this grant.",
                        )
                        .into());
                    }
                    let has_sudo_scopes = grant.scope.iter().any(|s| {
                        s.vault == vault_id
                            && s.entry == Some(sid)
                            && s.uses.contains(&CredentialUse::SshSudo)
                            && s.origins.iter().any(|o| o == &origin_url)
                    });
                    if !has_sudo_scopes {
                        return Err(proto_err(
                            ErrorCode::Ineligible,
                            "Token does not authorize ssh_sudo for sudo_entry at this origin.",
                        )
                        .into());
                    }
                    let sudo_rev = st.workspace.credential_revision(vault_id, sid);
                    if let Some(ref srev) = sudo_rev {
                        let srev_ok = grant.scope.iter().any(|s| {
                            s.vault == vault_id
                                && s.entry == Some(sid)
                                && s.uses.contains(&CredentialUse::SshSudo)
                                && s.origins.iter().any(|o| o == &origin_url)
                                && s.use_revision.as_deref() == Some(srev.as_str())
                        });
                        if !srev_ok {
                            let BrokerState {
                                workspace,
                                grants,
                                activity,
                            } = &mut *st;
                            let refreshed = grants.refresh_rotated_credential(
                                workspace,
                                activity,
                                grant.id,
                                vault_id,
                                sid,
                                srev,
                                now_unix_secs(),
                            )?;
                            match refreshed {
                                Some(updated) => grant = updated,
                                None => {
                                    return Err(proto_err(
                                        ErrorCode::CredentialChanged,
                                        "sudo_entry credentials changed since approval.",
                                    )
                                    .into());
                                }
                            }
                        }
                    }
                } else {
                    let has_sudo_with_exec = grant.scope.iter().any(|s| {
                        s.vault == vault_id
                            && s.entry == Some(entry_id)
                            && s.uses.contains(&CredentialUse::SshExec)
                            && s.uses.contains(&CredentialUse::SshSudo)
                            && s.origins.iter().any(|o| o == &origin_url)
                    });
                    if !has_sudo_with_exec {
                        return Err(proto_err(
                            ErrorCode::Ineligible,
                            "SSH sudo requires both ssh_exec and ssh_sudo permissions in scope.",
                        )
                        .into());
                    }
                }
            }

            if let Some(ref curr_rev) = rev {
                let rev_ok = grant.scope.iter().any(|s| {
                    s.vault == vault_id
                        && s.entry == Some(entry_id)
                        && s.uses.contains(&required_use)
                        && s.origins.iter().any(|o| o == &origin_url)
                        && (!sudo_requested
                            || sudo_entry_id.is_some()
                            || s.uses.contains(&CredentialUse::SshSudo))
                        && s.use_revision.as_deref() == Some(curr_rev.as_str())
                });
                if !rev_ok {
                    let BrokerState {
                        workspace,
                        grants,
                        activity,
                    } = &mut *st;
                    let refreshed = grants.refresh_rotated_credential(
                        workspace,
                        activity,
                        grant.id,
                        vault_id,
                        entry_id,
                        curr_rev,
                        now_unix_secs(),
                    )?;
                    match refreshed {
                        Some(updated) => grant = updated,
                        None => {
                            return Err(proto_err(
                                ErrorCode::CredentialChanged,
                                "SSH entry credentials changed since approval.",
                            )
                            .into());
                        }
                    }
                }
            }

            let curr_rev_str = rev.as_deref().unwrap_or("");
            let existing_pins = GrantStore::ssh_host_key_pins(
                &grant,
                vault_id,
                entry_id,
                curr_rev_str,
                &origin_url,
            );
            let mut pins_vec: Vec<(String, String)> = existing_pins
                .iter()
                .flatten()
                .map(|p| (origin_url.clone(), p.clone()))
                .collect();
            let mut need_pin_prompt: Option<(String, bool)> = None;
            let mut pending_pin: Option<PendingPinCommit> = None;

            if let Some(ref fp) = requested_host_key {
                let (pins, trusted, _first, changed) = GrantStore::ssh_host_key_status(
                    &grant,
                    vault_id,
                    entry_id,
                    curr_rev_str,
                    &origin_url,
                    fp,
                );
                if !trusted {
                    let (auto_pins, _trusted2, auto_ok) = st.grants.ssh_host_key_auto_pin(
                        &st.workspace,
                        &grant,
                        vault_id,
                        entry_id,
                        curr_rev_str,
                        &origin_url,
                        fp,
                    );
                    let expected = if auto_pins.is_empty() {
                        pins
                    } else {
                        auto_pins
                    };
                    // Replace stale pin for this origin and defer GrantStore persistence strictly
                    // until AFTER the SSH transport connects and verifies this exact host key.
                    replace_origin_pin(&mut pins_vec, &origin_url, fp);
                    pending_pin = Some(PendingPinCommit {
                        grant_id: grant.id,
                        generation: grant.generation,
                        vault_id,
                        entry_id,
                        revision: curr_rev_str.to_owned(),
                        origin: origin_url.clone(),
                        fingerprint: fp.clone(),
                        expected,
                    });
                    if !auto_ok {
                        need_pin_prompt = Some((fp.clone(), changed));
                    }
                }
            }

            let review_key = if matches!(op_kind, SshOpKind::Exec { .. }) {
                ReviewActionKey::UseSsh
            } else {
                ReviewActionKey::UseSshSftp
            };
            let auto_ok = !st.workspace.requires_review(review_key);
            let reuse_ok = st
                .workspace
                .scoped_auto_approval_enabled(ScopedAutoApprovalKey::SshReuse);

            (
                reg_name,
                rev,
                pins_vec,
                need_pin_prompt,
                pending_pin,
                auto_ok,
                reuse_ok,
            )
        };

        if let Some((fp, is_repin)) = prompt_host_key {
            let (title, summary) = if is_repin {
                (
                    "Replace SSH host key".to_owned(),
                    format!("Replace trusted SSH host key with {fp} for {origin_url}"),
                )
            } else {
                (
                    "Trust SSH host key".to_owned(),
                    format!("Trust SSH host key {fp} for {origin_url}"),
                )
            };
            self.scoped
                .request_owner_approval(
                    ctx,
                    &grant,
                    &env.attribution,
                    title,
                    vec![summary],
                    Some(origin_url.clone()),
                    |t| t.ssh_operation = true,
                )
                .await?;
        }

        // Reuse permit / owner approval gate for SSH action (bound to revocation_generation).
        let action_label = if matches!(op_kind, SshOpKind::Exec { .. }) {
            if sudo_requested {
                "ssh_exec_sudo"
            } else {
                "ssh_exec"
            }
        } else if matches!(op_kind, SshOpKind::Upload { .. }) {
            "ssh_upload"
        } else {
            "ssh_download"
        };
        let permit_key = SshPermitKey {
            token_id: grant.id,
            revocation_generation: grant.revocation_generation,
            uid: ctx.caller.uid,
            os_sid: ctx.caller.os_sid.clone(),
            vault_id,
            entry_id,
            origin: origin_url.clone(),
            action_kind: action_label.to_owned(),
        };

        let mut reuse_expires_in: Option<i64> = if reuse_enabled {
            let mut ps = self.permits.lock();
            ps.prune();
            let now = ps.now();
            ps.permits
                .get(&permit_key)
                .map(|p| p.expires_at.saturating_duration_since(now).as_secs() as i64)
        } else {
            None
        };

        if !auto_approved && reuse_expires_in.is_none() {
            let req_mins = if reuse_enabled {
                reuse_minutes.unwrap_or(0) as u32
            } else {
                0
            };
            self.scoped
                .request_owner_approval(
                    ctx,
                    &grant,
                    &env.attribution,
                    format!("Approve {action_label}"),
                    vec![format!("{action_label} on {origin_url}")],
                    Some(origin_url.clone()),
                    |t| {
                        t.ssh_operation = true;
                        t.reuse_minutes = req_mins;
                    },
                )
                .await?;
            if reuse_enabled {
                if let Some(mins) = reuse_minutes {
                    let ttl_secs = (mins * 60) as i64;
                    let mut ps = self.permits.lock();
                    if mins > 0 && ps.permits.len() < MAX_SSH_PERMITS {
                        let now = ps.now();
                        ps.permits.insert(
                            permit_key,
                            SshPermit {
                                expires_at: now + Duration::from_secs(mins * 60),
                            },
                        );
                    }
                    reuse_expires_in = Some(ttl_secs);
                }
            }
        } else if reuse_enabled && reuse_minutes.is_some() && reuse_expires_in.is_none() {
            reuse_expires_in = Some((reuse_minutes.unwrap_or(0) * 60) as i64);
        }

        let vid_str = uuid_str(vault_id);
        let eid_str = uuid_str(entry_id);
        let tok_str = uuid_str(grant.id);
        let event_id = {
            let st = self.scoped.lock_state();
            let id = st.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: &env.attribution,
                action: action_label,
                destination: Some(&origin_url),
                entry: Some(&eid_str),
                vault: Some(&reg_name),
                vault_id: Some(&vid_str),
                token: Some(&tok_str),
                agent: Some(&grant.identity),
                project: Some(&grant.project),
                ..Default::default()
            })?;
            st.activity.authorize(id, "Approved")?;
            st.activity.dispatched(id)?;
            id
        };

        let secret = self
            .load_ssh_secret_material(
                vault_id,
                entry_id,
                sudo_entry_id,
                attachment_name,
                secrets_out,
            )
            .await?;
        self.scoped
            .check_params_against_secrets(req_val, secrets_out)?;

        // Execute with single TOFU retry if server demands HostKeyPinRequired on unpinned host.
        let result = self
            .dispatch_with_tofu(
                ctx,
                &grant,
                &env.attribution,
                vault_id,
                entry_id,
                current_rev.as_deref().unwrap_or(""),
                &origin_url,
                &host,
                port,
                timeout_secs,
                sudo_requested,
                &mut pinned_keys,
                &op_kind,
                secret.clone(),
            )
            .await;

        let borrowed: Vec<&str> = secrets_out.iter().map(|s| s.as_str()).collect();
        match result {
            Ok((resp, tofu_pending)) => {
                // Persist approved/auto-pinned host key ONLY AFTER the SSH transport connected
                // and verified the remote server actually presented that exact host key.
                let active_pending = tofu_pending.or(pending_host_pin);
                if let Some(pin) = active_pending {
                    if let Some(ref presented_fp) = resp.host_key_fingerprint {
                        if !presented_fp.eq_ignore_ascii_case(&pin.fingerprint) {
                            let st = self.scoped.lock_state();
                            let _ = st.activity.finish(
                                event_id,
                                FinishActivity {
                                    outcome: "Blocked",
                                    detail: Some("SSH host key mismatch."),
                                    ..Default::default()
                                },
                            );
                            return Err(proto_err(
                                ErrorCode::HostKeyMismatch,
                                "SSH host key fingerprint did not match approved pin.",
                            )
                            .into());
                        }
                    }
                    let mut st = self.scoped.lock_state();
                    let _ = st.grants.trust_ssh_host_key(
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
                } else if let Some(ref presented_fp) = resp.host_key_fingerprint {
                    let mut st = self.scoped.lock_state();
                    let curr_rev_str = current_rev.as_deref().unwrap_or("");
                    let (pins, trusted, _first, changed) = GrantStore::ssh_host_key_status(
                        &grant,
                        vault_id,
                        entry_id,
                        curr_rev_str,
                        &origin_url,
                        presented_fp,
                    );
                    if changed {
                        let _ = st.activity.finish(
                            event_id,
                            FinishActivity {
                                outcome: "Blocked",
                                detail: Some("SSH host key mismatch."),
                                ..Default::default()
                            },
                        );
                        return Err(proto_err(
                            ErrorCode::HostKeyMismatch,
                            "SSH host key fingerprint changed from pinned key.",
                        )
                        .into());
                    }
                    if !trusted {
                        let _ = st.grants.trust_ssh_host_key(
                            grant.id,
                            grant.generation,
                            vault_id,
                            entry_id,
                            curr_rev_str,
                            &origin_url,
                            presented_fp,
                            &pins,
                            now_unix_secs(),
                        );
                    }
                }

                let ok_exit = resp.exit_code == Some(0);
                {
                    let st = self.scoped.lock_state();
                    st.activity.finish(
                        event_id,
                        FinishActivity {
                            outcome: if ok_exit { "Succeeded" } else { "Failed" },
                            status: resp.exit_code.map(i64::from),
                            ..Default::default()
                        },
                    )?;
                }

                Ok(format_ssh_response(
                    &op_kind,
                    resp,
                    reuse_expires_in.filter(|_| reuse_minutes.is_some()),
                    &secret,
                    &borrowed,
                )?)
            }
            Err(err) => {
                let clean = scrub_detail(&err.to_string(), &borrowed);
                let st = self.scoped.lock_state();
                let _ = st.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some(&clean),
                        ..Default::default()
                    },
                );
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_with_tofu(
        &self,
        ctx: &BrokerRequestContext,
        grant: &Grant,
        attribution: &Attribution,
        vault_id: Uuid,
        entry_id: Uuid,
        curr_rev: &str,
        origin_url: &str,
        host: &str,
        port: u16,
        timeout_secs: u64,
        sudo: bool,
        pinned_keys: &mut Vec<(String, String)>,
        op_kind: &SshOpKind,
        secret: SecretMaterial,
    ) -> BrokerResult<(SshResultResponse, Option<PendingPinCommit>)> {
        let first = self
            .call_ssh_transport(
                origin_url,
                host,
                port,
                timeout_secs,
                sudo,
                pinned_keys,
                op_kind,
                secret.clone(),
            )
            .await;

        match first {
            Err(TransportError::HostKeyPinRequired {
                origin,
                fingerprint,
            }) => {
                let (pins, auto_pin, changed) = {
                    let st = self.scoped.lock_state();
                    let (pins, _trusted, _first, changed) = GrantStore::ssh_host_key_status(
                        grant,
                        vault_id,
                        entry_id,
                        curr_rev,
                        &origin,
                        &fingerprint,
                    );
                    let (auto_pins, _t2, auto_ok) = st.grants.ssh_host_key_auto_pin(
                        &st.workspace,
                        grant,
                        vault_id,
                        entry_id,
                        curr_rev,
                        &origin,
                        &fingerprint,
                    );
                    (
                        if auto_pins.is_empty() {
                            pins
                        } else {
                            auto_pins
                        },
                        auto_ok,
                        changed,
                    )
                };
                if !auto_pin {
                    let (title, summary) = if changed {
                        (
                            "Replace SSH host key".to_owned(),
                            format!("Replace trusted SSH host key with {fingerprint} for {origin}"),
                        )
                    } else {
                        (
                            "Trust SSH host key".to_owned(),
                            format!("Trust SSH host key {fingerprint} for {origin}"),
                        )
                    };
                    self.scoped
                        .request_owner_approval(
                            ctx,
                            grant,
                            attribution,
                            title,
                            vec![summary],
                            Some(origin.clone()),
                            |t| t.ssh_operation = true,
                        )
                        .await?;
                }
                replace_origin_pin(pinned_keys, &origin, &fingerprint);
                let pending = PendingPinCommit {
                    grant_id: grant.id,
                    generation: grant.generation,
                    vault_id,
                    entry_id,
                    revision: curr_rev.to_owned(),
                    origin,
                    fingerprint,
                    expected: pins,
                };
                let retry_resp = self
                    .call_ssh_transport(
                        origin_url,
                        host,
                        port,
                        timeout_secs,
                        sudo,
                        pinned_keys,
                        op_kind,
                        secret,
                    )
                    .await?;
                Ok((retry_resp, Some(pending)))
            }
            other => Ok((other?, None)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_ssh_transport(
        &self,
        origin_url: &str,
        host: &str,
        port: u16,
        timeout_secs: u64,
        sudo: bool,
        pinned_keys: &[(String, String)],
        op_kind: &SshOpKind,
        secret: SecretMaterial,
    ) -> Result<SshResultResponse, TransportError> {
        let tb = self.scoped.transport_backend();
        match op_kind {
            SshOpKind::Exec { command, .. } => {
                tb.ssh_exec(SshExecRequest {
                    origin: origin_url.to_owned(),
                    host: host.to_owned(),
                    port,
                    command: command.clone(),
                    use_sudo: sudo,
                    timeout_secs,
                    pinned_host_keys: pinned_keys.to_vec(),
                    secret,
                })
                .await
            }
            SshOpKind::Upload {
                remote_path,
                mode,
                upload_bytes,
            } => {
                tb.ssh_upload(SshUploadRequest {
                    origin: origin_url.to_owned(),
                    host: host.to_owned(),
                    port,
                    remote_path: remote_path.clone(),
                    upload_bytes: upload_bytes.clone(),
                    mode: *mode,
                    use_sudo: sudo,
                    timeout_secs,
                    pinned_host_keys: pinned_keys.to_vec(),
                    secret,
                })
                .await
            }
            SshOpKind::Download {
                remote_path,
                max_bytes,
                ..
            } => {
                tb.ssh_download(SshDownloadRequest {
                    origin: origin_url.to_owned(),
                    host: host.to_owned(),
                    port,
                    remote_path: remote_path.clone(),
                    max_bytes: *max_bytes,
                    use_sudo: sudo,
                    timeout_secs,
                    pinned_host_keys: pinned_keys.to_vec(),
                    secret,
                })
                .await
            }
        }
    }

    async fn load_ssh_secret_material(
        &self,
        vault_id: Uuid,
        entry_id: Uuid,
        sudo_entry_id: Option<Uuid>,
        attachment_name: Option<String>,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<SecretMaterial> {
        let vp = self.scoped.vault_provider();
        let view = vp.read_entry_view(vault_id, entry_id).await?;
        let payload = vp
            .get_secret(
                vault_id,
                entry_id,
                SecretPurpose::SshCredentials {
                    sudo_entry_id,
                    attachment_name,
                },
            )
            .await?;

        let creds = match payload {
            SecretPayload::SshCredentials(c) => c,
            _ => {
                return Err(proto_err(
                    ErrorCode::Unavailable,
                    "Unexpected SSH secret payload type.",
                )
                .into())
            }
        };

        let pw = Zeroizing::new(creds.password.as_str().to_owned());
        push_secret_and_lines(secrets_out, pw.as_str());
        let priv_key = creds.private_key.map(|k| {
            let z = Zeroizing::new(k.as_str().to_owned());
            push_secret_and_lines(secrets_out, z.as_str());
            z
        });
        let sudo_pw = creds.sudo_password.map(|sp| {
            let z = Zeroizing::new(sp.as_str().to_owned());
            push_secret_and_lines(secrets_out, z.as_str());
            z
        });

        let mut custom_attributes = BTreeMap::new();
        for attr_name in &view.custom_attribute_keys {
            if let Ok(SecretPayload::CustomAttribute { name, value }) = vp
                .get_secret(
                    vault_id,
                    entry_id,
                    SecretPurpose::CustomAttribute {
                        name: attr_name.clone(),
                    },
                )
                .await
            {
                let z = Zeroizing::new(value.as_str().to_owned());
                if !z.is_empty() {
                    push_secret_and_lines(secrets_out, z.as_str());
                    custom_attributes.insert(name, z);
                }
            }
        }
        if let Some(sudo_z) = sudo_pw {
            custom_attributes.insert("sudo_password".to_owned(), sudo_z);
        }

        let mut forbidden = Vec::new();
        for s in secrets_out.iter() {
            if !s.is_empty() {
                forbidden.push(s.as_str().to_owned());
            }
        }

        let ssh_passphrase = if priv_key.is_some() && !pw.is_empty() {
            Some(pw.clone())
        } else {
            None
        };

        Ok(SecretMaterial {
            username: creds.username,
            password: pw,
            url: view.url,
            totp_code: None,
            custom_attributes,
            ssh_private_key: priv_key,
            ssh_passphrase,
            forbidden_variants: forbidden,
        })
    }
}

#[derive(Debug, Clone)]
enum SshOpKind {
    Exec {
        command: String,
    },
    Upload {
        remote_path: String,
        mode: Option<u32>,
        upload_bytes: Vec<u8>,
    },
    Download {
        remote_path: String,
        encoding: SshDownloadEncoding,
        max_bytes: usize,
    },
}

#[derive(Debug, Clone, Copy)]
enum SshDownloadEncoding {
    Text,
    Base64,
}

fn format_ssh_response(
    op_kind: &SshOpKind,
    resp: SshResultResponse,
    reuse_expires_in: Option<i64>,
    secret: &SecretMaterial,
    secrets: &[&str],
) -> BrokerResult<Value> {
    let outcome = if resp.exit_code == Some(0) {
        "succeeded"
    } else {
        "failed"
    };
    let mut map = Map::new();
    map.insert("outcome".to_owned(), Value::String(outcome.to_owned()));

    match op_kind {
        SshOpKind::Exec { .. } => {
            let (stdout, out_trunc) =
                scrub_multiline_output(&resp.stdout, secrets, MAX_SSH_TEXT_OUTPUT);
            let (stderr, err_trunc) =
                scrub_multiline_output(&resp.stderr, secrets, MAX_SSH_TEXT_OUTPUT);
            map.insert(
                "exit_code".to_owned(),
                resp.exit_code
                    .map(|c| Value::Number(c.into()))
                    .unwrap_or(Value::Null),
            );
            map.insert("stdout".to_owned(), Value::String(stdout));
            map.insert("stderr".to_owned(), Value::String(stderr));
            if resp.truncated || out_trunc || err_trunc {
                map.insert("truncated".to_owned(), Value::Bool(true));
            }
        }
        SshOpKind::Upload {
            remote_path,
            upload_bytes,
            ..
        } => {
            let written = if resp.exit_code == Some(0) {
                upload_bytes.len()
            } else {
                0
            };
            map.insert("remote_path".to_owned(), Value::String(remote_path.clone()));
            map.insert(
                "bytes_written".to_owned(),
                Value::Number((written as u64).into()),
            );
        }
        SshOpKind::Download {
            remote_path,
            encoding,
            max_bytes,
        } => {
            let raw = resp.bytes.unwrap_or_default();
            let local_trunc = raw.len() > *max_bytes;
            let slice = if local_trunc {
                &raw[..*max_bytes]
            } else {
                raw.as_slice()
            };
            let size = slice.len();
            let (content, text_trunc) = match encoding {
                SshDownloadEncoding::Text => {
                    let s = String::from_utf8(slice.to_vec()).map_err(|_| {
                        proto_err(
                            ErrorCode::InvalidResponse,
                            "Downloaded remote file is not valid UTF-8 for text encoding.",
                        )
                    })?;
                    scrub_multiline_output(&s, secrets, *max_bytes)
                }
                SshDownloadEncoding::Base64 => {
                    if contains_forbidden_bytes(slice, secret, None) {
                        return Err(proto_err(
                            ErrorCode::InvalidResponse,
                            "Downloaded binary file contained protected credential material.",
                        )
                        .into());
                    }
                    (encode_base64(slice), false)
                }
            };
            map.insert("remote_path".to_owned(), Value::String(remote_path.clone()));
            map.insert(
                "encoding".to_owned(),
                Value::String(match encoding {
                    SshDownloadEncoding::Text => "text".to_owned(),
                    SshDownloadEncoding::Base64 => "base64".to_owned(),
                }),
            );
            map.insert("size".to_owned(), Value::Number((size as u64).into()));
            map.insert("content".to_owned(), Value::String(content));
            if resp.truncated || local_trunc || text_trunc {
                map.insert("truncated".to_owned(), Value::Bool(true));
            }
        }
    }

    if let Some(ttl) = reuse_expires_in {
        map.insert("reuse_expires_in".to_owned(), Value::Number(ttl.into()));
    }
    Ok(Value::Object(map))
}

fn push_secret_and_lines(secrets_out: &mut Vec<Zeroizing<String>>, value: &str) {
    if value.is_empty() {
        return;
    }
    secrets_out.push(Zeroizing::new(value.to_owned()));
    if value.contains('\n') || value.contains('\r') {
        for line in value.lines() {
            let trimmed = line.trim();
            if trimmed.len() >= 4
                && !trimmed.starts_with("-----BEGIN ")
                && !trimmed.starts_with("-----END ")
            {
                secrets_out.push(Zeroizing::new(trimmed.to_owned()));
            }
        }
    }
}

fn parse_octal_mode(mode: Option<&str>) -> BrokerResult<Option<u32>> {
    let Some(m) = mode else {
        return Ok(None);
    };
    if !(3..=4).contains(&m.len()) || !m.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "mode must be a 3 or 4 digit octal string.",
        )
        .into());
    }
    u32::from_str_radix(m, 8)
        .map(Some)
        .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid file mode.").into())
}

fn parse_ssh_host_port(origin: &str) -> BrokerResult<(String, u16)> {
    let rest = origin
        .strip_prefix("ssh://")
        .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "Invalid ssh:// origin."))?;
    let host_port = rest.split('/').next().unwrap_or("");
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((h, after)) = bracketed.split_once(']') else {
            return Err(
                proto_err(ErrorCode::InvalidRequest, "Invalid IPv6 host in origin.").into(),
            );
        };
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid SSH port."))?
        } else {
            22
        };
        return Ok((h.to_owned(), port));
    }
    if let Some((h, p)) = host_port.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid SSH port."))?;
        Ok((h.to_owned(), port))
    } else {
        Ok((host_port.to_owned(), 22))
    }
}
