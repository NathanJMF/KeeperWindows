//! Vault resource discovery catalog (`discovery.json`) and bounded
//! one-shot owner approval queue (`60s` timeout, capacity `4`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use keeper_core::protocol::{ErrorCode, ProtocolError, APPROVAL_TIMEOUT};
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::activity::Attribution;
use crate::error::{PolicyError, PolicyResult};
use crate::settings::{is_printable_char, read_strict_json_file, write_private_json};

/// Default owner approval wait timeout (`60s` matching `protocol.py:APPROVAL_TIMEOUT`).
pub const APPROVAL_TIMEOUT_DURATION: Duration = Duration::from_secs(APPROVAL_TIMEOUT);
/// Default maximum concurrent pending owner approval tickets (`approvals.py`).
pub const DEFAULT_APPROVAL_CAPACITY: usize = 4;

/// Cached or live KeePass group entry in [`DiscoveryCatalog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryGroup {
    pub id: Uuid,
    pub name: String,
    pub parent: Option<Uuid>,
}

/// Cached or live KeePass entry metadata in [`DiscoveryCatalog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryEntry {
    pub id: Uuid,
    pub title: String,
    pub group: Uuid,
}

/// Per-vault cached group and entry catalog stored in `discovery.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCatalogSnapshot {
    pub groups: Vec<DiscoveryGroup>,
    pub entries: Vec<DiscoveryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiscoveryFile {
    version: u32,
    vaults: BTreeMap<Uuid, VaultCatalogSnapshot>,
}

/// Read-only vault state view supplied to [`DiscoveryCatalog::read`].
#[derive(Debug, Clone)]
pub struct DiscoveryVaultInput<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub unlocked_groups: Option<&'a [DiscoveryGroup]>,
    pub unlocked_entries: Option<&'a [DiscoveryEntry]>,
}

/// Source of registered vaults and optional unlocked snapshots for discovery queries.
pub trait DiscoverySource {
    fn discovery_vaults(&self) -> Vec<DiscoveryVaultInput<'_>>;
}

impl DiscoverySource for [DiscoveryVaultInput<'_>] {
    fn discovery_vaults(&self) -> Vec<DiscoveryVaultInput<'_>> {
        self.to_vec()
    }
}

impl DiscoverySource for Vec<DiscoveryVaultInput<'_>> {
    fn discovery_vaults(&self) -> Vec<DiscoveryVaultInput<'_>> {
        self.clone()
    }
}

/// Single vault row in a [`DiscoveryResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryVault {
    pub id: Uuid,
    pub name: String,
    pub locked: bool,
    pub cached: bool,
    pub available: bool,
    pub groups: Vec<DiscoveryGroup>,
    pub entries: Vec<DiscoveryEntry>,
}

/// Wire-compatible response returned by `discover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryResponse {
    pub vaults: Vec<DiscoveryVault>,
}

fn casefold(text: &str) -> String {
    text.replace(['ß', 'ẞ'], "ss").to_lowercase()
}

/// Persistent pre-grant vault catalog backed by `discovery.json` (`discovery.py:DiscoveryCatalog`).
#[derive(Debug, Clone)]
pub struct DiscoveryCatalog {
    path: PathBuf,
    snapshots: BTreeMap<Uuid, VaultCatalogSnapshot>,
}

impl DiscoveryCatalog {
    /// Loads `discovery.json` from `path`, falling back to an empty catalog if missing
    /// or unreadable (never failing unlock/startup on cache corruption).
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let snapshots = Self::load_snapshots(&path).unwrap_or_default();
        Self { path, snapshots }
    }

    fn load_snapshots(path: &Path) -> Option<BTreeMap<Uuid, VaultCatalogSnapshot>> {
        let value = read_strict_json_file(path).ok()??;
        let parsed: DiscoveryFile = serde_json::from_value(value).ok()?;
        if parsed.version != 1 {
            return None;
        }
        Some(parsed.vaults)
    }

    /// Returns the underlying `discovery.json` path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the cached snapshot for `vault_id`, if any.
    pub fn snapshot(&self, vault_id: Uuid) -> Option<&VaultCatalogSnapshot> {
        self.snapshots.get(&vault_id)
    }

    /// Returns all cached snapshots keyed by vault UUID.
    pub fn snapshots(&self) -> &BTreeMap<Uuid, VaultCatalogSnapshot> {
        &self.snapshots
    }

    /// Stores a live vault snapshot in memory and persists `discovery.json` (best-effort on I/O errors).
    pub fn remember(
        &mut self,
        vault_id: Uuid,
        groups: Vec<DiscoveryGroup>,
        entries: Vec<DiscoveryEntry>,
    ) {
        self.snapshots
            .insert(vault_id, VaultCatalogSnapshot { groups, entries });
        let _ = self.save();
    }

    /// Removes `vault_id` from the catalog and persists `discovery.json` (best-effort on I/O errors).
    pub fn forget(&mut self, vault_id: Uuid) {
        self.snapshots.remove(&vault_id);
        let _ = self.save();
    }

    /// Atomically writes `discovery.json`.
    pub fn save(&self) -> PolicyResult<()> {
        let file = DiscoveryFile {
            version: 1,
            vaults: self.snapshots.clone(),
        };
        write_private_json(&self.path, &file)
    }

    /// Filters `data` case-insensitively against `needle` (already case-folded), matching
    /// group names, slash paths (`"A/B"`), spaced paths (`"A / B"`), and entry titles,
    /// while preserving ancestor group chains.
    pub fn filter_snapshot(
        data: &VaultCatalogSnapshot,
        needle: &str,
    ) -> Option<VaultCatalogSnapshot> {
        let groups_by_id: HashMap<Uuid, &DiscoveryGroup> =
            data.groups.iter().map(|g| (g.id, g)).collect();
        let mut chains: HashMap<Uuid, Vec<&DiscoveryGroup>> = HashMap::new();

        fn build_chain<'a>(
            id: Uuid,
            groups_by_id: &HashMap<Uuid, &'a DiscoveryGroup>,
            chains: &mut HashMap<Uuid, Vec<&'a DiscoveryGroup>>,
        ) -> Vec<&'a DiscoveryGroup> {
            if let Some(existing) = chains.get(&id) {
                return existing.clone();
            }
            let mut chain = Vec::new();
            let mut visited = BTreeSet::new();
            let mut current = Some(id);
            while let Some(gid) = current {
                if !visited.insert(gid) {
                    break;
                }
                let Some(group) = groups_by_id.get(&gid).copied() else {
                    break;
                };
                chain.push(group);
                current = group.parent;
            }
            chain.reverse();
            chains.insert(id, chain.clone());
            chain
        }

        let mut matched_groups = BTreeSet::new();
        for group in &data.groups {
            let chain = build_chain(group.id, &groups_by_id, &mut chains);
            let names: Vec<&str> = chain
                .iter()
                .filter(|item| !item.name.is_empty())
                .map(|item| item.name.as_str())
                .collect();
            let slash_path = casefold(&names.join("/"));
            let spaced_path = casefold(&names.join(" / "));
            if casefold(&group.name).contains(needle)
                || slash_path.contains(needle)
                || spaced_path.contains(needle)
            {
                matched_groups.insert(group.id);
            }
        }

        let matched_entries: Vec<DiscoveryEntry> = data
            .entries
            .iter()
            .filter(|entry| {
                casefold(&entry.title).contains(needle) || matched_groups.contains(&entry.group)
            })
            .cloned()
            .collect();

        if matched_groups.is_empty() && matched_entries.is_empty() {
            return None;
        }

        let mut included_groups = BTreeSet::new();
        for gid in &matched_groups {
            for item in build_chain(*gid, &groups_by_id, &mut chains) {
                included_groups.insert(item.id);
            }
        }
        for entry in &matched_entries {
            for item in build_chain(entry.group, &groups_by_id, &mut chains) {
                included_groups.insert(item.id);
            }
        }

        let groups = data
            .groups
            .iter()
            .filter(|g| included_groups.contains(&g.id))
            .cloned()
            .collect();
        Some(VaultCatalogSnapshot {
            groups,
            entries: matched_entries,
        })
    }

    /// Reads the discovery catalog across `source`, applying optional `vault` filter,
    /// `summary` mode, and case-insensitive `query` filter (`discovery.py:read`).
    pub fn read<S: DiscoverySource + ?Sized>(
        &self,
        source: &S,
        vault: Option<Uuid>,
        summary: bool,
        query: Option<&str>,
    ) -> PolicyResult<DiscoveryResponse> {
        let needle = match query {
            Some(q) => {
                if q.trim().is_empty()
                    || q.chars().count() > 128
                    || !q.chars().all(is_printable_char)
                {
                    return Err(PolicyError::Validation(
                        "Invalid discovery query.".to_owned(),
                    ));
                }
                Some(casefold(q))
            }
            None => None,
        };

        let mut rows = Vec::new();
        for record in source.discovery_vaults() {
            if let Some(target_vault) = vault {
                if record.id != target_vault {
                    continue;
                }
            }
            let unlocked = match (record.unlocked_groups, record.unlocked_entries) {
                (Some(groups), Some(entries)) => Some((groups, entries)),
                _ => None,
            };
            let is_locked = unlocked.is_none();
            let cached = self.snapshots.get(&record.id);

            let mut data: Option<VaultCatalogSnapshot> = if let Some((groups, entries)) = unlocked {
                if !summary || needle.is_some() {
                    Some(VaultCatalogSnapshot {
                        groups: groups.to_vec(),
                        entries: entries.to_vec(),
                    })
                } else {
                    cached.cloned()
                }
            } else {
                cached.cloned()
            };

            if let Some(ref q) = needle {
                let vault_matches = casefold(record.name).contains(q.as_str());
                if !vault_matches {
                    let Some(snapshot_data) = data.as_ref() else {
                        continue;
                    };
                    data = Self::filter_snapshot(snapshot_data, q);
                    if data.is_none() {
                        continue;
                    }
                }
            }

            let available = !is_locked || data.is_some();
            let (groups, entries) = match data {
                Some(snapshot) if !summary => (snapshot.groups, snapshot.entries),
                _ => (Vec::new(), Vec::new()),
            };
            rows.push(DiscoveryVault {
                id: record.id,
                name: record.name.to_owned(),
                locked: is_locked,
                cached: is_locked && cached.is_some(),
                available,
                groups,
                entries,
            });
        }

        Ok(DiscoveryResponse { vaults: rows })
    }
}

/// Resolution outcome of an [`Approval`] ticket in [`ApprovalQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved,
    Declined,
    Expired,
    Revoked,
}

impl ApprovalOutcome {
    /// Wire status / error string matching `approvals.py`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Declined => "declined",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

/// Bounded one-shot authorization ticket shared with the owner UI (`approvals.py:Approval`).
#[derive(Debug, Clone, PartialEq)]
pub struct Approval {
    pub id: i64,
    pub uid: i64,
    pub os_sid: Option<String>,
    pub context: Attribution,
    pub action: String,
    pub scope: Vec<String>,
    pub destination: Option<String>,
    pub expires_at: Instant,
    pub identity: String,
    pub project: String,
    pub requested: f64,
    pub trusts_certificate: bool,
    pub write_once: bool,
    pub opens_console: bool,
    pub reuse_minutes: u32,
    pub guest_command: bool,
    pub workflow_review: bool,
    pub workflow_enrollment: bool,
    pub resume_access: bool,
    pub provision_account: bool,
    pub ssh_operation: bool,
}

impl Approval {
    /// Creates a new [`Approval`] ticket expiring after `timeout`.
    pub fn new(
        id: i64,
        uid: i64,
        context: Attribution,
        action: impl Into<String>,
        scope: Vec<String>,
        destination: Option<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            id,
            uid,
            os_sid: None,
            context,
            action: action.into(),
            scope,
            destination,
            expires_at: Instant::now() + timeout,
            identity: String::new(),
            project: String::new(),
            requested: 0.0,
            trusts_certificate: false,
            write_once: false,
            opens_console: false,
            reuse_minutes: 0,
            guest_command: false,
            workflow_review: false,
            workflow_enrollment: false,
            resume_access: false,
            provision_account: false,
            ssh_operation: false,
        }
    }
}

struct PendingEntry {
    ticket: Approval,
    answer: Option<ApprovalOutcome>,
    condvar: Arc<Condvar>,
    notify: Arc<Notify>,
}

struct QueueState {
    pending: HashMap<i64, PendingEntry>,
}

/// Thread-safe bounded queue of pending owner approval requests (`60s` default timeout, capacity `4`).
#[derive(Clone)]
pub struct ApprovalQueue {
    timeout: Duration,
    capacity: usize,
    state: Arc<Mutex<QueueState>>,
}

impl Default for ApprovalQueue {
    fn default() -> Self {
        Self::new(APPROVAL_TIMEOUT_DURATION, DEFAULT_APPROVAL_CAPACITY)
    }
}

impl std::fmt::Debug for ApprovalQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.state.lock().pending.len();
        f.debug_struct("ApprovalQueue")
            .field("timeout", &self.timeout)
            .field("capacity", &self.capacity)
            .field("pending_count", &count)
            .finish()
    }
}

struct TicketRemoveGuard<'a> {
    state: &'a Mutex<QueueState>,
    id: i64,
}

impl Drop for TicketRemoveGuard<'_> {
    fn drop(&mut self) {
        self.state.lock().pending.remove(&self.id);
    }
}

impl ApprovalQueue {
    /// Creates an [`ApprovalQueue`] with custom `timeout` and `capacity`.
    pub fn new(timeout: Duration, capacity: usize) -> Self {
        Self {
            timeout,
            capacity,
            state: Arc::new(Mutex::new(QueueState {
                pending: HashMap::new(),
            })),
        }
    }

    /// Configured default ticket timeout (`60s` by default).
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Configured maximum concurrent pending tickets (`4` by default).
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Lists currently unanswered and unexpired pending [`Approval`] tickets.
    pub fn pending(&self) -> Vec<Approval> {
        let now = Instant::now();
        let guard = self.state.lock();
        guard
            .pending
            .values()
            .filter(|entry| entry.answer.is_none() && entry.ticket.expires_at > now)
            .map(|entry| entry.ticket.clone())
            .collect()
    }

    /// Resolves a pending ticket (`approve = true` -> `Approved`, `false` -> `Declined`).
    /// Returns `false` if missing, already answered, or expired.
    pub fn resolve(&self, identifier: i64, approve: bool) -> bool {
        let now = Instant::now();
        let mut guard = self.state.lock();
        let Some(entry) = guard.pending.get_mut(&identifier) else {
            return false;
        };
        if entry.answer.is_some() || entry.ticket.expires_at <= now {
            return false;
        }
        entry.answer = Some(if approve {
            ApprovalOutcome::Approved
        } else {
            ApprovalOutcome::Declined
        });
        entry.condvar.notify_all();
        entry.notify.notify_waiters();
        true
    }

    /// Enqueues `ticket` and blocks until resolved, expired, or `live()` returns `false`.
    pub fn wait(
        &self,
        ticket: Approval,
        live: impl Fn() -> bool,
    ) -> Result<ApprovalOutcome, ProtocolError> {
        let id = ticket.id;
        let condvar = Arc::new(Condvar::new());
        let notify = Arc::new(Notify::new());
        {
            let mut guard = self.state.lock();
            if guard.pending.len() >= self.capacity || guard.pending.contains_key(&id) {
                return Err(ProtocolError::new(ErrorCode::Busy, None));
            }
            guard.pending.insert(
                id,
                PendingEntry {
                    ticket,
                    answer: None,
                    condvar: Arc::clone(&condvar),
                    notify: Arc::clone(&notify),
                },
            );
        }
        let _cleanup = TicketRemoveGuard {
            state: &self.state,
            id,
        };

        while live() {
            let mut guard = self.state.lock();
            let Some(entry) = guard.pending.get(&id) else {
                return Ok(ApprovalOutcome::Revoked);
            };
            if let Some(answer) = entry.answer {
                return Ok(if live() {
                    answer
                } else {
                    ApprovalOutcome::Revoked
                });
            }
            let now = Instant::now();
            if entry.ticket.expires_at <= now {
                return Ok(ApprovalOutcome::Expired);
            }
            let wait_for = (entry.ticket.expires_at - now).min(Duration::from_millis(100));
            condvar.wait_for(&mut guard, wait_for);
            if let Some(entry) = guard.pending.get(&id) {
                if let Some(answer) = entry.answer {
                    return Ok(if live() {
                        answer
                    } else {
                        ApprovalOutcome::Revoked
                    });
                }
            }
        }
        Ok(ApprovalOutcome::Revoked)
    }

    /// Async Tokio variant of [`ApprovalQueue::wait`].
    pub async fn wait_async(
        &self,
        ticket: Approval,
        live: impl Fn() -> bool,
    ) -> Result<ApprovalOutcome, ProtocolError> {
        let id = ticket.id;
        let condvar = Arc::new(Condvar::new());
        let notify = Arc::new(Notify::new());
        let expires_at = ticket.expires_at;
        {
            let mut guard = self.state.lock();
            if guard.pending.len() >= self.capacity || guard.pending.contains_key(&id) {
                return Err(ProtocolError::new(ErrorCode::Busy, None));
            }
            guard.pending.insert(
                id,
                PendingEntry {
                    ticket,
                    answer: None,
                    condvar: Arc::clone(&condvar),
                    notify: Arc::clone(&notify),
                },
            );
        }
        let _cleanup = TicketRemoveGuard {
            state: &self.state,
            id,
        };

        while live() {
            let notified = notify.notified();
            {
                let guard = self.state.lock();
                let Some(entry) = guard.pending.get(&id) else {
                    return Ok(ApprovalOutcome::Revoked);
                };
                if let Some(answer) = entry.answer {
                    return Ok(if live() {
                        answer
                    } else {
                        ApprovalOutcome::Revoked
                    });
                }
            }
            let now = Instant::now();
            if expires_at <= now {
                return Ok(ApprovalOutcome::Expired);
            }
            let step = (expires_at - now).min(Duration::from_millis(100));
            let _ = tokio::time::timeout(step, notified).await;
        }
        Ok(ApprovalOutcome::Revoked)
    }
}
