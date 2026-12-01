//! Windows Filtering Platform (WFP) dynamic ALE policy, wire protocol, and
//! `\\.\pipe\keeper-wfp-<OwnerSID>` helper interface.
//!
//! Enforces:
//! - Bounded `1..=30` second filter lifetimes
//! - `FWPM_SESSION_FLAG_DYNAMIC` session cleanup on service exit/crash
//! - High-weight `FWP_ACTION_PERMIT` strictly on `127.0.0.1:<relay_port>` and `[::1]:<relay_port>` TCP
//! - Lower-weight `FWP_ACTION_BLOCK` catch-all scoped to the AppContainer SID
//! - Fail-closed policy check requiring WFP for `HTTPS_PROXY` networked commands while
//!   permitting `ProxyCommand` Named Pipe mode without WFP

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

use crate::appcontainer::validate_app_container_sid;
use crate::ipc::{is_sid_allowed, validate_windows_sid, LocalTransportClient, PeerIdentity};
use crate::wire_json::{
    encode_json_string, parse_flat_json_object, JsonValue, MAX_WIRE_JSON_BYTES,
};
use crate::{Result, SandboxError};

/// Prefix for the privileged WFP helper Named Pipe (`\\.\pipe\keeper-wfp-<OwnerSID>`).
pub const WFP_PIPE_PREFIX: &str = "keeper-wfp-";

/// Minimum WFP filter lease lifetime in seconds.
pub const MIN_WFP_LIFETIME_SEC: u32 = 1;

/// Maximum WFP filter lease lifetime in seconds (`<= 30s`).
pub const MAX_WFP_LIFETIME_SEC: u32 = 30;

/// Maximum wire frame size for WFP helper JSON lines.
pub const MAX_WFP_WIRE_BYTES: usize = 4096;

/// High filter weight (`0..=15` `FWP_UINT8` scale) for explicit loopback SOCKS5 permit rules.
pub const WFP_PERMIT_WEIGHT: u8 = 15;

/// Lower filter weight (`0..=15` `FWP_UINT8` scale) for the AppContainer catch-all block rule.
pub const WFP_BLOCK_WEIGHT: u8 = 1;

/// IPv4 protocol number for TCP (`IPPROTO_TCP`).
pub const IPPROTO_TCP_U8: u8 = 6;

/// Builds `\\.\pipe\keeper-wfp-<OwnerSID>` after strictly validating `owner_sid`.
pub fn wfp_pipe_path(owner_sid: &str) -> Result<String> {
    let owner = validate_windows_sid(owner_sid)?;
    Ok(format!(r"\\.\pipe\{WFP_PIPE_PREFIX}{owner}"))
}

/// Builds the protected WFP helper pipe SDDL DACL:
/// `D:P(A;;GA;;;SY)(A;;GRGW;;;<OwnerSID>)` (LocalSystem owns pipe; Owner reads/writes).
pub fn build_wfp_pipe_sddl(owner_sid: &str) -> Result<String> {
    let owner = validate_windows_sid(owner_sid)?;
    Ok(format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{owner})"))
}

/// Network isolation strategy used to enforce fail-closed WFP policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkIsolationMode {
    /// `local_command`: zero AppContainer capabilities; no WFP needed.
    LocalZeroCapability,
    /// `ProxyCommand` over Named Pipe (`keeper-prompt --proxy-stdio`); works without WFP.
    ProxyCommandNamedPipe,
    /// `HTTPS_PROXY` / `ALL_PROXY` over loopback SOCKS5; REQUIRES dynamic WFP ALE isolation.
    HttpsProxyLoopbackSocks5,
}

/// Policy state checked fail-closed prior to launching any sandboxed job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpPolicyCheck {
    /// Isolation mode of the job.
    pub mode: NetworkIsolationMode,
    /// Whether dynamic WFP filters are currently installed and active for this job.
    pub wfp_active: bool,
    /// Ephemeral AppContainer SID (`S-1-15-2-...`) assigned to the job.
    pub app_container_sid: Option<String>,
    /// Loopback SOCKS5 relay port (`127.0.0.1:<relay_port>`).
    pub relay_port: Option<u16>,
    /// Requested lease lifetime in seconds (`1..=30` when WFP is active).
    pub lifetime_sec: Option<u32>,
}

/// Validates fail-closed WFP policy before spawning a sandboxed command.
///
/// - `HttpsProxyLoopbackSocks5` MUST have `wfp_active == true`, a valid `S-1-15-2-...`
///   AppContainer SID, `relay_port > 0`, and `1 <= lifetime_sec <= 30`.
/// - `ProxyCommandNamedPipe` and `LocalZeroCapability` succeed without WFP.
pub fn validate_wfp_policy(policy: &WfpPolicyCheck) -> Result<()> {
    match policy.mode {
        NetworkIsolationMode::LocalZeroCapability => {
            if policy.relay_port.is_some() {
                return Err(SandboxError::Wfp(
                    "local_command cannot declare a SOCKS5 relay port".into(),
                ));
            }
            Ok(())
        }
        NetworkIsolationMode::ProxyCommandNamedPipe => Ok(()),
        NetworkIsolationMode::HttpsProxyLoopbackSocks5 => {
            if !policy.wfp_active {
                return Err(SandboxError::Wfp(
                    "HTTPS_PROXY networked commands require active WFP isolation (fail-closed)"
                        .into(),
                ));
            }
            let sid = policy.app_container_sid.as_deref().ok_or_else(|| {
                SandboxError::Wfp("missing AppContainer SID for WFP policy".into())
            })?;
            validate_app_container_sid(sid)?;
            let port = policy.relay_port.unwrap_or(0);
            if port == 0 {
                return Err(SandboxError::Wfp(
                    "HTTPS_PROXY WFP policy requires non-zero loopback relay_port".into(),
                ));
            }
            let lifetime = policy.lifetime_sec.unwrap_or(0);
            if !(MIN_WFP_LIFETIME_SEC..=MAX_WFP_LIFETIME_SEC).contains(&lifetime) {
                return Err(SandboxError::Wfp(format!(
                    "WFP lease lifetime must be within {MIN_WFP_LIFETIME_SEC}..={MAX_WFP_LIFETIME_SEC} seconds"
                )));
            }
            Ok(())
        }
    }
}

/// Wire request sent over `\\.\pipe\keeper-wfp-<OwnerSID>` to install or revoke dynamic WFP filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpHelperRequest {
    /// Ephemeral AppContainer package SID (`S-1-15-2-...`).
    pub app_container_sid: String,
    /// Loopback TCP relay port (`1..=65535`).
    pub relay_port: u16,
    /// Filter lease lifetime in seconds (`1..=30`).
    pub lifetime_sec: u32,
    /// Self-reported caller PID (cross-checked against OS `GetNamedPipeClientProcessId`).
    pub caller_pid: u32,
    /// Self-reported caller SID (cross-checked against OS peer token SID == `OwnerSID`).
    pub caller_sid: String,
    /// Optional lease ID to revoke instead of installing new filters.
    pub revoke_lease_id: Option<String>,
    /// When `true`, the helper keeps the Named Pipe open for the lifetime of the lease so:
    /// - If the helper crashes or closes its dynamic WFP session, the broker immediately sees
    ///   pipe EOF and terminates the sandboxed AppContainer Job Object (preventing fail-open).
    /// - If the broker closes the pipe or crashes, the helper immediately revokes the lease.
    pub keepalive: bool,
}

impl WfpHelperRequest {
    /// Builds a filter installation request for `(app_container_sid, relay_port, lifetime_sec)`.
    pub fn new_install(
        app_container_sid: impl Into<String>,
        relay_port: u16,
        lifetime_sec: u32,
        caller_pid: u32,
        caller_sid: impl Into<String>,
    ) -> Self {
        Self {
            app_container_sid: app_container_sid.into(),
            relay_port,
            lifetime_sec,
            caller_pid,
            caller_sid: caller_sid.into(),
            revoke_lease_id: None,
            keepalive: false,
        }
    }

    /// Builds a lease revocation request.
    pub fn new_revoke(
        app_container_sid: impl Into<String>,
        lease_id: impl Into<String>,
        caller_pid: u32,
        caller_sid: impl Into<String>,
    ) -> Self {
        Self {
            app_container_sid: app_container_sid.into(),
            relay_port: 1,
            lifetime_sec: MIN_WFP_LIFETIME_SEC,
            caller_pid,
            caller_sid: caller_sid.into(),
            revoke_lease_id: Some(lease_id.into()),
            keepalive: false,
        }
    }

    /// Validates all request bounds AND verifies `verified_peer` against `expected_owner_sid`.
    pub fn validate(&self, verified_peer: &PeerIdentity, expected_owner_sid: &str) -> Result<()> {
        validate_windows_sid(expected_owner_sid)?;
        if !is_sid_allowed(&verified_peer.sid, &[expected_owner_sid.to_owned()])? {
            return Err(SandboxError::UnauthorizedClient {
                pid: verified_peer.pid,
                sid: verified_peer.sid.clone(),
            });
        }

        validate_windows_sid(&self.caller_sid)?;
        if !self.caller_sid.eq_ignore_ascii_case(&verified_peer.sid) {
            return Err(SandboxError::UnauthorizedClient {
                pid: verified_peer.pid,
                sid: verified_peer.sid.clone(),
            });
        }
        if self.caller_pid == 0 || self.caller_pid != verified_peer.pid {
            return Err(SandboxError::Wfp(format!(
                "caller_pid mismatch: claimed {}, OS peer {}",
                self.caller_pid, verified_peer.pid
            )));
        }

        validate_app_container_sid(&self.app_container_sid)?;

        if let Some(lease_id) = &self.revoke_lease_id {
            if Uuid::parse_str(lease_id).is_err() {
                return Err(SandboxError::Wfp("invalid revoke_lease_id UUID".into()));
            }
            return Ok(());
        }

        if self.relay_port == 0 {
            return Err(SandboxError::Wfp("relay_port must be 1..=65535".into()));
        }
        if !(MIN_WFP_LIFETIME_SEC..=MAX_WFP_LIFETIME_SEC).contains(&self.lifetime_sec) {
            return Err(SandboxError::Wfp(format!(
                "lifetime_sec must be within {MIN_WFP_LIFETIME_SEC}..={MAX_WFP_LIFETIME_SEC}"
            )));
        }
        Ok(())
    }

    /// Serializes this request as an NDJSON ASCII line (`<= 4096` bytes).
    pub fn to_wire_line(&self) -> Result<Vec<u8>> {
        let mut s = format!(
            "{{\"app_container_sid\":{},\"relay_port\":{},\"lifetime_sec\":{},\"caller_pid\":{},\"caller_sid\":{}",
            encode_json_string(&self.app_container_sid),
            self.relay_port,
            self.lifetime_sec,
            self.caller_pid,
            encode_json_string(&self.caller_sid),
        );
        if let Some(lease_id) = &self.revoke_lease_id {
            s.push_str(",\"revoke_lease_id\":");
            s.push_str(&encode_json_string(lease_id));
        }
        if self.keepalive {
            s.push_str(",\"keepalive\":true");
        }
        s.push_str("}\n");
        if s.len() > MAX_WFP_WIRE_BYTES {
            return Err(SandboxError::Wfp("WFP request exceeds wire limit".into()));
        }
        Ok(s.into_bytes())
    }

    /// Parses a strictly validated NDJSON ASCII line into [`WfpHelperRequest`].
    pub fn from_wire_line(line: &[u8]) -> Result<Self> {
        if line.len() > MAX_WFP_WIRE_BYTES {
            return Err(SandboxError::Wfp("WFP request exceeds wire limit".into()));
        }
        let text = std::str::from_utf8(line)
            .map_err(|_| SandboxError::Wfp("WFP request is not UTF-8".into()))?;
        let trimmed = text.trim_end_matches(['\r', '\n']);
        let map = parse_flat_json_object(trimmed, MAX_WIRE_JSON_BYTES)?;

        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "app_container_sid"
                    | "relay_port"
                    | "lifetime_sec"
                    | "caller_pid"
                    | "caller_sid"
                    | "revoke_lease_id"
                    | "keepalive"
            ) {
                return Err(SandboxError::Wfp(format!(
                    "unexpected WFP request key: {key}"
                )));
            }
        }

        let app_container_sid = match map.get("app_container_sid") {
            Some(JsonValue::Str(v)) => v.clone(),
            _ => return Err(SandboxError::Wfp("missing app_container_sid".into())),
        };
        let relay_port = match map.get("relay_port") {
            Some(JsonValue::U64(v)) => u16::try_from(*v)
                .map_err(|_| SandboxError::Wfp("relay_port out of u16 range".into()))?,
            _ => return Err(SandboxError::Wfp("missing relay_port".into())),
        };
        let lifetime_sec = match map.get("lifetime_sec") {
            Some(JsonValue::U64(v)) => u32::try_from(*v)
                .map_err(|_| SandboxError::Wfp("lifetime_sec out of u32 range".into()))?,
            _ => return Err(SandboxError::Wfp("missing lifetime_sec".into())),
        };
        let caller_pid = match map.get("caller_pid") {
            Some(JsonValue::U64(v)) => u32::try_from(*v)
                .map_err(|_| SandboxError::Wfp("caller_pid out of u32 range".into()))?,
            _ => return Err(SandboxError::Wfp("missing caller_pid".into())),
        };
        let caller_sid = match map.get("caller_sid") {
            Some(JsonValue::Str(v)) => v.clone(),
            _ => return Err(SandboxError::Wfp("missing caller_sid".into())),
        };
        let revoke_lease_id = match map.get("revoke_lease_id") {
            Some(JsonValue::Str(v)) => Some(v.clone()),
            Some(JsonValue::Null) | None => None,
            Some(_) => return Err(SandboxError::Wfp("invalid revoke_lease_id".into())),
        };
        let keepalive = match map.get("keepalive") {
            Some(JsonValue::Bool(v)) => *v,
            None => false,
            Some(_) => return Err(SandboxError::Wfp("invalid keepalive boolean".into())),
        };

        Ok(Self {
            app_container_sid,
            relay_port,
            lifetime_sec,
            caller_pid,
            caller_sid,
            revoke_lease_id,
            keepalive,
        })
    }
}

/// Wire response returned by the WFP helper service over `\\.\pipe\keeper-wfp-<OwnerSID>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpHelperResponse {
    /// `true` when dynamic WFP filters were installed or revoked successfully.
    pub ok: bool,
    /// Server-assigned lease UUID when `ok == true`.
    pub lease_id: Option<String>,
    /// Installed WFP kernel filter IDs (`4` IDs: v4 permit, v4 block, v6 permit, v6 block).
    pub filter_ids: Vec<u64>,
    /// Enforced bounded lifetime in seconds (`<= 30`).
    pub lifetime_sec: u32,
    /// Sanitized non-sensitive error string on failure.
    pub error: Option<String>,
}

impl WfpHelperResponse {
    /// Constructs a success response.
    pub fn success(lease_id: String, filter_ids: Vec<u64>, lifetime_sec: u32) -> Self {
        Self {
            ok: true,
            lease_id: Some(lease_id),
            filter_ids,
            lifetime_sec,
            error: None,
        }
    }

    /// Constructs a failure response.
    pub fn failure(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            lease_id: None,
            filter_ids: Vec::new(),
            lifetime_sec: 0,
            error: Some(message.into()),
        }
    }

    /// Serializes this response as an NDJSON ASCII line.
    pub fn to_wire_line(&self) -> Result<Vec<u8>> {
        let mut s = format!(
            "{{\"ok\":{},\"lifetime_sec\":{},\"filter_ids\":[",
            if self.ok { "true" } else { "false" },
            self.lifetime_sec,
        );
        for (idx, id) in self.filter_ids.iter().enumerate() {
            if idx > 0 {
                s.push(',');
            }
            s.push_str(&id.to_string());
        }
        s.push(']');
        if let Some(lease_id) = &self.lease_id {
            s.push_str(",\"lease_id\":");
            s.push_str(&encode_json_string(lease_id));
        }
        if let Some(err) = &self.error {
            s.push_str(",\"error\":");
            s.push_str(&encode_json_string(err));
        }
        s.push_str("}\n");
        if s.len() > MAX_WFP_WIRE_BYTES {
            return Err(SandboxError::Wfp("WFP response exceeds wire limit".into()));
        }
        Ok(s.into_bytes())
    }

    /// Parses a strictly validated NDJSON ASCII line into [`WfpHelperResponse`].
    pub fn from_wire_line(line: &[u8]) -> Result<Self> {
        if line.len() > MAX_WFP_WIRE_BYTES {
            return Err(SandboxError::Wfp("WFP response exceeds wire limit".into()));
        }
        let text = std::str::from_utf8(line)
            .map_err(|_| SandboxError::Wfp("WFP response is not UTF-8".into()))?;
        let trimmed = text.trim_end_matches(['\r', '\n']);
        let map = parse_flat_json_object(trimmed, MAX_WIRE_JSON_BYTES)?;

        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "ok" | "lease_id" | "filter_ids" | "lifetime_sec" | "error"
            ) {
                return Err(SandboxError::Wfp(format!(
                    "unexpected WFP response key: {key}"
                )));
            }
        }

        let ok = match map.get("ok") {
            Some(JsonValue::Bool(v)) => *v,
            _ => return Err(SandboxError::Wfp("missing ok boolean".into())),
        };
        let lifetime_sec = match map.get("lifetime_sec") {
            Some(JsonValue::U64(v)) => u32::try_from(*v)
                .map_err(|_| SandboxError::Wfp("lifetime_sec out of u32 range".into()))?,
            _ => return Err(SandboxError::Wfp("missing lifetime_sec".into())),
        };
        let filter_ids = match map.get("filter_ids") {
            Some(JsonValue::U64Array(ids)) => ids.clone(),
            _ => return Err(SandboxError::Wfp("missing filter_ids array".into())),
        };
        let lease_id = match map.get("lease_id") {
            Some(JsonValue::Str(v)) => Some(v.clone()),
            Some(JsonValue::Null) | None => None,
            _ => return Err(SandboxError::Wfp("invalid lease_id".into())),
        };
        let error = match map.get("error") {
            Some(JsonValue::Str(v)) => Some(v.clone()),
            Some(JsonValue::Null) | None => None,
            _ => return Err(SandboxError::Wfp("invalid error field".into())),
        };

        Ok(Self {
            ok,
            lease_id,
            filter_ids,
            lifetime_sec,
            error,
        })
    }
}

/// Platform-independent specification of the 4 dynamic WFP ALE rules installed per job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpFilterPlan {
    /// Target AppContainer package SID (`S-1-15-2-...`).
    pub app_container_sid: String,
    /// Loopback SOCKS5 relay port (`127.0.0.1:<port>` & `[::1]:<port>`).
    pub relay_port: u16,
    /// Dynamic session flag (`FWPM_SESSION_FLAG_DYNAMIC == 1`).
    pub dynamic_session: bool,
    /// Permit filter weight (higher than `block_weight`).
    pub permit_weight: u8,
    /// Catch-all block filter weight.
    pub block_weight: u8,
    /// Lease duration (`<= 30s`).
    pub lifetime: Duration,
}

impl WfpFilterPlan {
    /// Builds and validates a dynamic WFP filter plan for `(app_container_sid, relay_port, lifetime_sec)`.
    pub fn new(
        app_container_sid: impl Into<String>,
        relay_port: u16,
        lifetime_sec: u32,
    ) -> Result<Self> {
        let sid = app_container_sid.into();
        validate_app_container_sid(&sid)?;
        if relay_port == 0 {
            return Err(SandboxError::Wfp("relay_port must be non-zero".into()));
        }
        if !(MIN_WFP_LIFETIME_SEC..=MAX_WFP_LIFETIME_SEC).contains(&lifetime_sec) {
            return Err(SandboxError::Wfp(format!(
                "lifetime_sec must be within {MIN_WFP_LIFETIME_SEC}..={MAX_WFP_LIFETIME_SEC}"
            )));
        }
        Ok(Self {
            app_container_sid: sid,
            relay_port,
            dynamic_session: true,
            permit_weight: WFP_PERMIT_WEIGHT,
            block_weight: WFP_BLOCK_WEIGHT,
            lifetime: Duration::from_secs(lifetime_sec as u64),
        })
    }
}

/// Installed dynamic WFP lease record returned by [`WfpBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpInstalledLease {
    /// Unique lease UUID.
    pub lease_id: String,
    /// Installed WFP filter IDs.
    pub filter_ids: Vec<u64>,
    /// Bounded lifetime in seconds (`<= 30`).
    pub lifetime_sec: u32,
}

/// Abstraction over dynamic Windows Filtering Platform engine management.
pub trait WfpBackend: Send + Sync {
    /// Installs the 4 dynamic ALE_AUTH_CONNECT V4/V6 permit+block rules for `plan`.
    fn install_filters(&self, plan: &WfpFilterPlan) -> Result<WfpInstalledLease>;

    /// Deletes all filters belonging to `lease_id` (idempotent if already expired/removed).
    fn revoke_lease(&self, lease_id: &str) -> Result<()>;

    /// Removes any expired leases and returns how many were swept.
    fn reap_expired(&self) -> usize;
}

/// In-memory mock [`WfpBackend`] verifying dynamic session invariants, weights, and expiry on Linux/Windows.
#[derive(Debug, Default)]
pub struct MockWfpBackend {
    next_filter_id: AtomicU64,
    leases: Mutex<HashMap<String, MockWfpLease>>,
}

#[derive(Debug, Clone)]
pub struct MockWfpLease {
    /// Filter plan installed for this lease.
    pub plan: WfpFilterPlan,
    /// Synthetic WFP filter IDs (`4` entries).
    pub filter_ids: Vec<u64>,
    /// Expiration monotonic timestamp.
    pub expires_at: Instant,
}

impl MockWfpBackend {
    /// Creates an empty mock WFP engine manager.
    pub fn new() -> Self {
        Self {
            next_filter_id: AtomicU64::new(100),
            leases: Mutex::new(HashMap::new()),
        }
    }

    /// Returns currently active (unexpired) lease count for tests.
    pub fn active_lease_count(&self) -> usize {
        self.reap_expired();
        self.leases.lock().len()
    }

    /// Snapshot of a specific active lease for test assertions.
    pub fn get_lease(&self, lease_id: &str) -> Option<MockWfpLease> {
        self.reap_expired();
        self.leases.lock().get(lease_id).cloned()
    }
}

impl WfpBackend for MockWfpBackend {
    fn install_filters(&self, plan: &WfpFilterPlan) -> Result<WfpInstalledLease> {
        if !plan.dynamic_session || plan.permit_weight <= plan.block_weight {
            return Err(SandboxError::Wfp(
                "WFP filter plan violates dynamic session or weight ordering".into(),
            ));
        }
        let secs = plan.lifetime.as_secs();
        if secs < MIN_WFP_LIFETIME_SEC as u64 || secs > MAX_WFP_LIFETIME_SEC as u64 {
            return Err(SandboxError::Wfp("WFP lease lifetime out of bounds".into()));
        }

        let base = self.next_filter_id.fetch_add(4, Ordering::SeqCst);
        let filter_ids = vec![base, base + 1, base + 2, base + 3];
        let lease_id = Uuid::new_v4().to_string();
        let entry = MockWfpLease {
            plan: plan.clone(),
            filter_ids: filter_ids.clone(),
            expires_at: Instant::now() + plan.lifetime,
        };
        self.leases.lock().insert(lease_id.clone(), entry);

        Ok(WfpInstalledLease {
            lease_id,
            filter_ids,
            lifetime_sec: secs as u32,
        })
    }

    fn revoke_lease(&self, lease_id: &str) -> Result<()> {
        self.leases.lock().remove(lease_id);
        Ok(())
    }

    fn reap_expired(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.leases.lock();
        let before = guard.len();
        guard.retain(|_, lease| lease.expires_at > now);
        before - guard.len()
    }
}

/// Async client helper that requests a bounded WFP lease over a `LocalTransportClient`.
pub struct WfpHelperClient<C: LocalTransportClient> {
    client: C,
    endpoint: String,
}

impl<C: LocalTransportClient> WfpHelperClient<C> {
    /// Creates a new WFP helper client targeting `endpoint` (`\\.\pipe\keeper-wfp-<OwnerSID>`).
    pub fn new(client: C, endpoint: impl Into<String>) -> Self {
        Self {
            client,
            endpoint: endpoint.into(),
        }
    }

    /// Sends a [`WfpHelperRequest`] and awaits the validated [`WfpHelperResponse`].
    pub async fn send_request(&self, req: &WfpHelperRequest) -> Result<WfpHelperResponse> {
        let wire = req.to_wire_line()?;
        let mut stream = self.client.connect(&self.endpoint).await?;
        stream.write_all(&wire).await?;
        stream.flush().await?;

        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        let read_fut = async {
            loop {
                let mut chunk = [0u8; 512];
                let n = tokio::io::AsyncReadExt::read(&mut reader, &mut chunk).await?;
                if n == 0 {
                    break;
                }
                if line.len() + n > MAX_WFP_WIRE_BYTES {
                    return Err(SandboxError::Wfp("WFP response exceeds wire limit".into()));
                }
                line.extend_from_slice(&chunk[..n]);
                if line.contains(&b'\n') {
                    break;
                }
            }
            Ok(line)
        };

        let raw = tokio::time::timeout(Duration::from_secs(5), read_fut)
            .await
            .map_err(|_| SandboxError::Wfp("WFP helper response timed out".into()))??;
        let _ = BufReader::into_inner(reader);
        let resp = WfpHelperResponse::from_wire_line(&raw)?;
        if !resp.ok {
            return Err(SandboxError::Wfp(
                resp.error
                    .unwrap_or_else(|| "WFP helper denied request".to_owned()),
            ));
        }
        Ok(resp)
    }

    /// Sends an install [`WfpHelperRequest`] with `keepalive = true` and returns both the
    /// validated [`WfpHelperResponse`] and a live [`WfpLeaseMonitor`] holding the helper pipe open.
    ///
    /// If `KeeperWfpHelper` crashes, stops, or drops the lease, [`WfpLeaseMonitor::wait_for_helper_exit`]
    /// returns immediately so the broker can terminate the sandboxed Job Object before WFP fails open.
    pub async fn install_lease_monitored(
        &self,
        req: &WfpHelperRequest,
    ) -> Result<(WfpHelperResponse, WfpLeaseMonitor)> {
        let mut ka_req = req.clone();
        ka_req.keepalive = true;
        let wire = ka_req.to_wire_line()?;
        let mut stream = self.client.connect(&self.endpoint).await?;
        stream.write_all(&wire).await?;
        stream.flush().await?;

        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        let read_fut = async {
            loop {
                let mut byte = [0u8; 1];
                let n = tokio::io::AsyncReadExt::read(&mut reader, &mut byte).await?;
                if n == 0 {
                    break;
                }
                if line.len() + 1 > MAX_WFP_WIRE_BYTES {
                    return Err(SandboxError::Wfp("WFP response exceeds wire limit".into()));
                }
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            Ok(line)
        };

        let raw = tokio::time::timeout(Duration::from_secs(5), read_fut)
            .await
            .map_err(|_| SandboxError::Wfp("WFP helper response timed out".into()))??;
        let resp = WfpHelperResponse::from_wire_line(&raw)?;
        if !resp.ok {
            return Err(SandboxError::Wfp(
                resp.error
                    .unwrap_or_else(|| "WFP helper denied request".to_owned()),
            ));
        }
        Ok((resp, WfpLeaseMonitor { reader }))
    }
}

/// Live pipe monitor tied to a `keepalive = true` WFP helper lease.
pub struct WfpLeaseMonitor {
    reader: BufReader<Box<dyn crate::ipc::AsyncTransportStream>>,
}

impl WfpLeaseMonitor {
    /// Resolves as soon as the WFP helper service disconnects, crashes, or closes the lease pipe.
    pub async fn wait_for_helper_exit(&mut self) {
        let mut buf = [0u8; 16];
        loop {
            match tokio::io::AsyncReadExt::read(&mut self.reader, &mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => continue,
            }
        }
    }
}

/// Reads one bounded `\n`-terminated WFP request line from `stream`.
pub(crate) async fn read_wfp_request_line<S>(stream: &mut S) -> Result<WfpHelperRequest>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .map_err(|_| SandboxError::Wfp("timed out reading WFP request".into()))??;
    if n == 0 {
        return Err(SandboxError::Wfp(
            "unexpected EOF reading WFP request".into(),
        ));
    }
    if line.len() > MAX_WFP_WIRE_BYTES {
        return Err(SandboxError::Wfp("WFP request exceeds wire limit".into()));
    }
    WfpHelperRequest::from_wire_line(line.as_bytes())
}

#[cfg(windows)]
pub mod windows_wfp {
    //! Dynamic Windows Filtering Platform (`fwpuclnt.dll`) ALE_AUTH_CONNECT V4/V6 engine manager.

    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Instant;

    use parking_lot::Mutex;
    use uuid::Uuid;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmSubLayerAdd0,
        FWPM_ACTION0, FWPM_CONDITION_ALE_PACKAGE_ID, FWPM_CONDITION_IP_PROTOCOL,
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_NONE,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0,
        FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
        FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_SID, FWP_UINT16,
        FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
        FWP_VALUE0, FWP_VALUE0_0,
    };
    use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows::Win32::Security::{PSID, SID};

    use super::{
        WfpBackend, WfpFilterPlan, WfpInstalledLease, IPPROTO_TCP_U8, MAX_WFP_LIFETIME_SEC,
        MIN_WFP_LIFETIME_SEC,
    };
    use crate::{Result, SandboxError};

    const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;

    // Dedicated sublayer GUID for Keeper sandbox dynamic ALE filters.
    const KEEPER_WFP_SUBLAYER_GUID: GUID =
        GUID::from_u128(0x9b6d_c2a1_4c7e_4d8a_9f22_1a8f_e011_4c55);

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct LocalSidGuard(PSID);
    impl Drop for LocalSidGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0));
                }
            }
        }
    }

    #[derive(Debug)]
    struct ActiveWinLease {
        filter_ids: Vec<u64>,
        expires_at: Instant,
        _loopback_exemption: crate::appcontainer::AppContainerLoopbackExemption,
    }

    /// Real Windows WFP engine session opened with `FWPM_SESSION_FLAG_DYNAMIC`.
    ///
    /// Closing the engine handle on `Drop` instructs the Windows kernel Base Filtering Engine
    /// to automatically purge all dynamic sublayers and filters created under this session.
    pub struct WindowsWfpManager {
        engine: HANDLE,
        leases: Mutex<HashMap<String, ActiveWinLease>>,
    }

    unsafe impl Send for WindowsWfpManager {}
    unsafe impl Sync for WindowsWfpManager {}

    impl WindowsWfpManager {
        /// Opens a dynamic WFP engine session (`FWPM_SESSION_FLAG_DYNAMIC`) and registers
        /// Keeper's dedicated ALE sublayer.
        pub fn open_dynamic() -> Result<Self> {
            let mut name_w = to_wide_null("Keeper Sandbox Dynamic WFP Session");
            let mut desc_w = to_wide_null("Per-job loopback SOCKS5 ALE isolation");
            let session = FWPM_SESSION0 {
                sessionKey: GUID::zeroed(),
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name_w.as_mut_ptr()),
                    description: PWSTR(desc_w.as_mut_ptr()),
                },
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                txnWaitTimeoutInMSec: 5_000,
                processId: 0,
                sid: std::ptr::null_mut(),
                username: PWSTR::null(),
                kernelMode: false.into(),
            };

            let mut engine = HANDLE::default();
            let err = unsafe {
                FwpmEngineOpen0(
                    PCWSTR::null(),
                    RPC_C_AUTHN_DEFAULT,
                    None,
                    Some(&session),
                    &mut engine,
                )
            };
            if err != 0 || engine.is_invalid() {
                return Err(SandboxError::Wfp(format!(
                    "FwpmEngineOpen0(DYNAMIC) failed with Win32 status {err}"
                )));
            }

            let mut sub_name_w = to_wide_null("Keeper Sandbox Sublayer");
            let mut sub_desc_w = to_wide_null("Keeper ephemeral AppContainer ALE sublayer");
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: KEEPER_WFP_SUBLAYER_GUID,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(sub_name_w.as_mut_ptr()),
                    description: PWSTR(sub_desc_w.as_mut_ptr()),
                },
                flags: 0,
                providerKey: std::ptr::null_mut(),
                providerData: Default::default(),
                weight: 0x7FFF,
            };
            let sub_err = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
            // `0x8032_0009` = FWP_E_ALREADY_EXISTS if sublayer already registered in session.
            if sub_err != 0 && sub_err != 0x8032_0009 {
                unsafe {
                    let _ = FwpmEngineClose0(engine);
                }
                return Err(SandboxError::Wfp(format!(
                    "FwpmSubLayerAdd0 failed with Win32 status {sub_err:#x}"
                )));
            }

            Ok(Self {
                engine,
                leases: Mutex::new(HashMap::new()),
            })
        }

        fn add_filter(
            &self,
            layer_key: GUID,
            name: &str,
            action_type: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_ACTION_TYPE,
            weight_u8: u8,
            conditions: &mut [FWPM_FILTER_CONDITION0],
        ) -> Result<u64> {
            let mut name_w = to_wide_null(name);
            let filter = FWPM_FILTER0 {
                filterKey: GUID::from_u128(Uuid::new_v4().as_u128()),
                displayData: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name_w.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                flags: FWPM_FILTER_FLAG_NONE,
                layerKey: layer_key,
                subLayerKey: KEEPER_WFP_SUBLAYER_GUID,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: weight_u8 },
                },
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                action: FWPM_ACTION0 {
                    r#type: action_type,
                    Anonymous: Default::default(),
                },
                ..Default::default()
            };

            let mut filter_id: u64 = 0;
            let err = unsafe { FwpmFilterAdd0(self.engine, &filter, None, Some(&mut filter_id)) };
            if err != 0 {
                return Err(SandboxError::Wfp(format!(
                    "FwpmFilterAdd0({name}) failed with Win32 status {err:#x}"
                )));
            }
            Ok(filter_id)
        }

        fn delete_filters(&self, filter_ids: &[u64]) {
            for &id in filter_ids {
                unsafe {
                    let _ = FwpmFilterDeleteById0(self.engine, id);
                }
            }
        }
    }

    impl Drop for WindowsWfpManager {
        fn drop(&mut self) {
            if !self.engine.is_invalid() {
                unsafe {
                    let _ = FwpmEngineClose0(self.engine);
                }
            }
        }
    }

    impl WfpBackend for WindowsWfpManager {
        fn install_filters(&self, plan: &WfpFilterPlan) -> Result<WfpInstalledLease> {
            if !plan.dynamic_session || plan.permit_weight <= plan.block_weight {
                return Err(SandboxError::Wfp("invalid WFP filter plan".into()));
            }
            let secs = plan.lifetime.as_secs();
            if secs < MIN_WFP_LIFETIME_SEC as u64 || secs > MAX_WFP_LIFETIME_SEC as u64 {
                return Err(SandboxError::Wfp("WFP lease lifetime out of bounds".into()));
            }

            let sid_w = to_wide_null(&plan.app_container_sid);
            let mut psid = PSID::default();
            unsafe { ConvertStringSidToSidW(PCWSTR(sid_w.as_ptr()), &mut psid) }.map_err(|e| {
                SandboxError::InvalidSid(format!("ConvertStringSidToSidW failed: {e}"))
            })?;
            let _sid_guard = LocalSidGuard(psid);

            let sid_cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_SID,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        sid: psid.0.cast::<SID>(),
                    },
                },
            };

            let proto_cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint8: IPPROTO_TCP_U8,
                    },
                },
            };

            let port_cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint16: plan.relay_port,
                    },
                },
            };

            let mut v4_addr_mask = FWP_V4_ADDR_AND_MASK {
                addr: u32::from(Ipv4Addr::LOCALHOST),
                mask: 0xFFFF_FFFF,
            };
            let v4_addr_cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut v4_addr_mask,
                    },
                },
            };

            let mut v6_addr_mask = FWP_V6_ADDR_AND_MASK {
                addr: Ipv6Addr::LOCALHOST.octets(),
                prefixLength: 128,
            };
            let v6_addr_cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut v6_addr_mask,
                    },
                },
            };

            let mut installed = Vec::with_capacity(4);

            let res = (|| -> Result<()> {
                let mut v4_permit = [sid_cond, proto_cond, v4_addr_cond, port_cond];
                installed.push(self.add_filter(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    "Keeper AppContainer Loopback V4 Permit",
                    FWP_ACTION_PERMIT,
                    plan.permit_weight,
                    &mut v4_permit,
                )?);

                let mut v4_block = [sid_cond];
                installed.push(self.add_filter(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    "Keeper AppContainer V4 Block All",
                    FWP_ACTION_BLOCK,
                    plan.block_weight,
                    &mut v4_block,
                )?);

                let mut v6_permit = [sid_cond, proto_cond, v6_addr_cond, port_cond];
                installed.push(self.add_filter(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    "Keeper AppContainer Loopback V6 Permit",
                    FWP_ACTION_PERMIT,
                    plan.permit_weight,
                    &mut v6_permit,
                )?);

                let mut v6_block = [sid_cond];
                installed.push(self.add_filter(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    "Keeper AppContainer V6 Block All",
                    FWP_ACTION_BLOCK,
                    plan.block_weight,
                    &mut v6_block,
                )?);

                Ok(())
            })();

            if let Err(err) = res {
                self.delete_filters(&installed);
                return Err(err);
            }

            // Grant the AppContainer loopback exemption under the privileged WFP session
            // (LocalSystem in KeeperWfpHelper or elevated direct fallback) AFTER ALE filters
            // are in place, so unprivileged Medium-IL brokers do not fail with ERROR_ACCESS_DENIED.
            let loopback_exemption = match crate::appcontainer::AppContainerLoopbackExemption::grant(
                &plan.app_container_sid,
            ) {
                Ok(guard) => guard,
                Err(err) => {
                    self.delete_filters(&installed);
                    return Err(err);
                }
            };

            let lease_id = Uuid::new_v4().to_string();
            self.leases.lock().insert(
                lease_id.clone(),
                ActiveWinLease {
                    filter_ids: installed.clone(),
                    expires_at: Instant::now() + plan.lifetime,
                    _loopback_exemption: loopback_exemption,
                },
            );

            Ok(WfpInstalledLease {
                lease_id,
                filter_ids: installed,
                lifetime_sec: secs as u32,
            })
        }

        fn revoke_lease(&self, lease_id: &str) -> Result<()> {
            if let Some(entry) = self.leases.lock().remove(lease_id) {
                self.delete_filters(&entry.filter_ids);
                drop(entry);
            }
            Ok(())
        }

        fn reap_expired(&self) -> usize {
            let now = Instant::now();
            let expired: Vec<ActiveWinLease> = {
                let mut guard = self.leases.lock();
                let keys: Vec<String> = guard
                    .iter()
                    .filter(|(_, lease)| lease.expires_at <= now)
                    .map(|(k, _)| k.clone())
                    .collect();
                keys.into_iter().filter_map(|k| guard.remove(&k)).collect()
            };
            let count = expired.len();
            for lease in expired {
                self.delete_filters(&lease.filter_ids);
                drop(lease);
            }
            count
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";
    const OTHER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-2002";
    const APP_SID: &str = "S-1-15-2-100-200-300-400-500-600-700";

    #[test]
    fn validates_wfp_request_bounds_sid_and_wire_codec() {
        assert_eq!(
            wfp_pipe_path(OWNER_SID).unwrap(),
            format!(r"\\.\pipe\keeper-wfp-{OWNER_SID}")
        );
        assert_eq!(
            build_wfp_pipe_sddl(OWNER_SID).unwrap(),
            format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{OWNER_SID})")
        );

        let peer = PeerIdentity {
            pid: 5150,
            sid: OWNER_SID.to_owned(),
            appcontainer_sid: None,
        };
        let req = WfpHelperRequest::new_install(APP_SID, 49200, 30, 5150, OWNER_SID);
        assert!(req.validate(&peer, OWNER_SID).is_ok());

        let wire = req.to_wire_line().unwrap();
        let parsed = WfpHelperRequest::from_wire_line(&wire).unwrap();
        assert_eq!(parsed, req);

        // Lifetime > 30s or 0s must be rejected.
        let over_ttl = WfpHelperRequest::new_install(APP_SID, 49200, 31, 5150, OWNER_SID);
        assert!(over_ttl.validate(&peer, OWNER_SID).is_err());
        let zero_ttl = WfpHelperRequest::new_install(APP_SID, 49200, 0, 5150, OWNER_SID);
        assert!(zero_ttl.validate(&peer, OWNER_SID).is_err());

        // Non-AppContainer SID rejected.
        let bad_app_sid = WfpHelperRequest::new_install(OWNER_SID, 49200, 15, 5150, OWNER_SID);
        assert!(bad_app_sid.validate(&peer, OWNER_SID).is_err());

        // Mismatched caller SID or PID rejected.
        let evil_peer = PeerIdentity {
            pid: 5150,
            sid: OTHER_SID.to_owned(),
            appcontainer_sid: None,
        };
        assert!(matches!(
            req.validate(&evil_peer, OWNER_SID),
            Err(SandboxError::UnauthorizedClient { .. })
        ));

        let spoofed_pid = WfpHelperRequest::new_install(APP_SID, 49200, 15, 9999, OWNER_SID);
        assert!(spoofed_pid.validate(&peer, OWNER_SID).is_err());

        // Duplicate JSON keys and unknown fields fail closed.
        let dup_json = format!(
            "{{\"app_container_sid\":\"{APP_SID}\",\"app_container_sid\":\"{APP_SID}\",\"relay_port\":49200,\"lifetime_sec\":10,\"caller_pid\":5150,\"caller_sid\":\"{OWNER_SID}\"}}\n"
        );
        assert!(WfpHelperRequest::from_wire_line(dup_json.as_bytes()).is_err());

        let unknown_key = format!(
            "{{\"app_container_sid\":\"{APP_SID}\",\"relay_port\":49200,\"lifetime_sec\":10,\"caller_pid\":5150,\"caller_sid\":\"{OWNER_SID}\",\"extra\":1}}\n"
        );
        assert!(WfpHelperRequest::from_wire_line(unknown_key.as_bytes()).is_err());

        let resp = WfpHelperResponse::success("lease-1".into(), vec![1, 2, 3, 4], 22);
        let resp_wire = resp.to_wire_line().unwrap();
        assert_eq!(WfpHelperResponse::from_wire_line(&resp_wire).unwrap(), resp);
    }

    #[test]
    fn enforces_fail_closed_wfp_policy_for_https_proxy_vs_proxy_command() {
        // HTTPS_PROXY requires active WFP.
        let https_missing_wfp = WfpPolicyCheck {
            mode: NetworkIsolationMode::HttpsProxyLoopbackSocks5,
            wfp_active: false,
            app_container_sid: Some(APP_SID.to_owned()),
            relay_port: Some(12345),
            lifetime_sec: Some(22),
        };
        assert!(validate_wfp_policy(&https_missing_wfp).is_err());

        let https_ok = WfpPolicyCheck {
            wfp_active: true,
            ..https_missing_wfp
        };
        assert!(validate_wfp_policy(&https_ok).is_ok());

        // ProxyCommand Named Pipe works without WFP.
        let pipe_cmd = WfpPolicyCheck {
            mode: NetworkIsolationMode::ProxyCommandNamedPipe,
            wfp_active: false,
            app_container_sid: Some(APP_SID.to_owned()),
            relay_port: None,
            lifetime_sec: None,
        };
        assert!(validate_wfp_policy(&pipe_cmd).is_ok());
    }

    #[test]
    fn mock_wfp_backend_tracks_weights_dynamic_session_and_expiry() {
        let backend = MockWfpBackend::new();
        let plan = WfpFilterPlan::new(APP_SID, 50505, 22).unwrap();
        assert!(plan.dynamic_session);
        assert!(plan.permit_weight > plan.block_weight);

        let lease = backend.install_filters(&plan).unwrap();
        assert_eq!(lease.filter_ids.len(), 4);
        assert_eq!(lease.lifetime_sec, 22);
        assert_eq!(backend.active_lease_count(), 1);

        backend.revoke_lease(&lease.lease_id).unwrap();
        assert_eq!(backend.active_lease_count(), 0);
    }
}
