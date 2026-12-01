//! Local structured SQLite authorization audit store (`activity.sqlite`).
//!
//! Preserves all 5 tables from the architecture blueprint (`sessions`, `activity`,
//! `write_receipts`, `reviewed_workflows`, `edit_requests`), WAL mode with
//! `foreign_keys=ON` and `busy_timeout=250`, crash recovery, retention pruning,
//! and the 512-receipt-per-token cap.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keeper_core::protocol::{sanitize_error_detail, ErrorCode};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{PolicyError, PolicyResult};
use crate::settings::validate_label;

/// Maximum write receipts (or reviewed workflows) tracked per token (`activity.py:WRITE_RECEIPTS_PER_TOKEN`).
pub const WRITE_RECEIPTS_PER_TOKEN: usize = 512;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    uid INTEGER NOT NULL,
    chat_id TEXT NOT NULL,
    os_sid TEXT,
    UNIQUE(uid, chat_id, os_sid)
);
CREATE TABLE IF NOT EXISTS activity (
    id INTEGER PRIMARY KEY,
    session INTEGER NOT NULL REFERENCES sessions(id),
    requested REAL NOT NULL,
    decided REAL,
    completed REAL,
    model TEXT,
    chat TEXT,
    action TEXT NOT NULL,
    entry TEXT,
    vault TEXT,
    vault_id TEXT,
    token TEXT,
    agent TEXT,
    project TEXT,
    scope TEXT,
    group_id TEXT,
    edit_request_id TEXT,
    workflow_id TEXT,
    workflow_step TEXT,
    folder TEXT,
    entry_title TEXT,
    destination TEXT,
    note TEXT,
    decision TEXT,
    outcome TEXT NOT NULL,
    status INTEGER,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS activity_requested ON activity(requested DESC, id DESC);
CREATE TABLE IF NOT EXISTS write_receipts (
    token TEXT NOT NULL,
    id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    vault TEXT NOT NULL,
    entry TEXT NOT NULL,
    revision TEXT NOT NULL,
    digest TEXT NOT NULL,
    stage TEXT NOT NULL,
    http_status INTEGER,
    captured_id INTEGER,
    captured_value TEXT,
    secondary_entry TEXT,
    PRIMARY KEY (token, id)
);
CREATE TABLE IF NOT EXISTS reviewed_workflows (
    token TEXT NOT NULL,
    id TEXT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY (token, id)
);
CREATE TABLE IF NOT EXISTS edit_requests (
    token TEXT NOT NULL,
    id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    digest TEXT NOT NULL,
    payload BLOB,
    context BLOB,
    requested REAL NOT NULL,
    identity TEXT NOT NULL,
    project TEXT NOT NULL,
    status TEXT NOT NULL,
    result TEXT,
    PRIMARY KEY (token, id)
);
CREATE INDEX IF NOT EXISTS edit_requests_status ON edit_requests(status, requested);
"#;

/// Current wall-clock UNIX timestamp in fractional seconds.
pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Agent attribution metadata supplied with broker requests (`activity.py:Attribution`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribution {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl Attribution {
    /// Validates attribution string lengths and printability (`180` for `note`, `160` otherwise).
    pub fn validated(self) -> PolicyResult<Self> {
        Ok(Self {
            model: self
                .model
                .map(|v| validate_label(&v, 160))
                .transpose()?,
            chat: self
                .chat
                .map(|v| validate_label(&v, 160))
                .transpose()?,
            chat_id: self
                .chat_id
                .map(|v| validate_label(&v, 160))
                .transpose()?,
            note: self
                .note
                .map(|v| validate_label(&v, 180))
                .transpose()?,
        })
    }
}

/// Formats folder segments for audit display (`activity.py:folder_label`).
pub fn folder_label<I, S>(parts: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let formatted: Vec<String> = parts
        .into_iter()
        .map(|part| {
            let s = part.as_ref();
            if s.is_empty() {
                "(Untitled folder)".to_owned()
            } else {
                s.to_owned()
            }
        })
        .collect();
    if formatted.is_empty() {
        "Root".to_owned()
    } else {
        formatted.join(" / ")
    }
}

/// Formats an entry title for audit display (`activity.py:entry_label`).
pub fn entry_label(title: &str) -> String {
    if title.is_empty() {
        "(Untitled entry)".to_owned()
    } else {
        title.to_owned()
    }
}

/// Lightweight entry label input for resolving `(folder, entry_title)` in audit logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryLabelRef<'a> {
    pub id: Uuid,
    pub title: &'a str,
    pub group_path: &'a [String],
}

/// Resolves `(folder, entry_title)` when `entries` has a unique match for `entry_id`.
pub fn entry_target_labels<'a, I>(entries: I, entry_id: Uuid) -> (Option<String>, Option<String>)
where
    I: IntoIterator<Item = EntryLabelRef<'a>>,
{
    let mut matches = entries
        .into_iter()
        .filter(|row| row.id == entry_id);
    let Some(first) = matches.next() else {
        return (None, None);
    };
    if matches.next().is_some() {
        return (None, None);
    }
    (
        Some(folder_label(first.group_path)),
        Some(entry_label(first.title)),
    )
}

/// Parameters passed to [`ActivityStore::begin`].
#[derive(Debug, Clone)]
pub struct BeginActivity<'a> {
    pub uid: i64,
    pub os_sid: Option<&'a str>,
    pub context: &'a Attribution,
    pub action: &'a str,
    pub destination: Option<&'a str>,
    pub entry: Option<&'a str>,
    pub vault: Option<&'a str>,
    pub vault_id: Option<&'a str>,
    pub token: Option<&'a str>,
    pub agent: Option<&'a str>,
    pub project: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub folder: Option<&'a str>,
    pub entry_title: Option<&'a str>,
    pub group_id: Option<&'a str>,
    pub edit_request_id: Option<&'a str>,
    pub workflow_id: Option<&'a str>,
    pub workflow_step: Option<&'a str>,
}

static EMPTY_ATTRIBUTION: Attribution = Attribution {
    model: None,
    chat: None,
    chat_id: None,
    note: None,
};

impl<'a> Default for BeginActivity<'a> {
    fn default() -> Self {
        Self {
            uid: 0,
            os_sid: None,
            context: &EMPTY_ATTRIBUTION,
            action: "",
            destination: None,
            entry: None,
            vault: None,
            vault_id: None,
            token: None,
            agent: None,
            project: None,
            scope: None,
            folder: None,
            entry_title: None,
            group_id: None,
            edit_request_id: None,
            workflow_id: None,
            workflow_step: None,
        }
    }
}

/// Completion parameters passed to [`ActivityStore::finish`].
#[derive(Debug, Clone, Default)]
pub struct FinishActivity<'a> {
    pub outcome: &'a str,
    pub status: Option<i64>,
    pub entry: Option<&'a str>,
    pub group_id: Option<&'a str>,
    pub folder: Option<&'a str>,
    pub entry_title: Option<&'a str>,
    pub detail: Option<&'a str>,
}

/// Single row returned by [`ActivityStore::rows`].
#[derive(Debug, Clone, PartialEq)]
pub struct ActivityRow {
    pub id: i64,
    pub session: i64,
    pub uid: i64,
    pub chat_id: String,
    pub os_sid: Option<String>,
    pub requested: f64,
    pub decided: Option<f64>,
    pub completed: Option<f64>,
    pub model: Option<String>,
    pub chat: Option<String>,
    pub action: String,
    pub entry: Option<String>,
    pub vault: Option<String>,
    pub vault_id: Option<String>,
    pub token: Option<String>,
    pub agent: Option<String>,
    pub project: Option<String>,
    pub scope: Option<String>,
    pub group_id: Option<String>,
    pub edit_request_id: Option<String>,
    pub workflow_id: Option<String>,
    pub workflow_step: Option<String>,
    pub folder: Option<String>,
    pub entry_title: Option<String>,
    pub destination: Option<String>,
    pub note: Option<String>,
    pub decision: Option<String>,
    pub outcome: String,
    pub status: Option<i64>,
    pub detail: Option<String>,
}

/// Substring query filter for [`ActivityStore::rows`].
#[derive(Debug, Clone, Default)]
pub struct ActivityQueryFilter<'a> {
    pub model: &'a str,
    pub chat: &'a str,
    pub action: &'a str,
    pub outcome: &'a str,
    pub vault: &'a str,
    pub agent: &'a str,
    pub limit: Option<usize>,
}

/// Row from `write_receipts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteReceiptRecord {
    pub token: String,
    pub id: String,
    pub generation: u64,
    pub vault: String,
    pub entry: String,
    pub revision: String,
    pub digest: String,
    pub stage: String,
    pub http_status: Option<i64>,
    pub captured_id: Option<i64>,
    pub captured_value: Option<String>,
    pub secondary_entry: Option<String>,
}

/// Outcome of [`ActivityStore::claim_write`] or [`ActivityStore::claim_workflow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    Claimed,
    Rejected(ErrorCode),
}

/// Row from `edit_requests`.
#[derive(Debug, Clone, PartialEq)]
pub struct EditRequestRow {
    pub token: String,
    pub id: String,
    pub generation: u64,
    pub digest: String,
    pub payload: Option<Vec<u8>>,
    pub context: Option<Vec<u8>>,
    pub requested: f64,
    pub identity: String,
    pub project: String,
    pub status: String,
    pub result: Option<String>,
}

/// Summary of startup crash recovery & retention pruning returned by [`ActivityStore::recover`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoverySummary {
    pub recovered_activity_interrupted: usize,
    pub recovered_activity_revoked: usize,
    pub recovered_receipts_not_sent: usize,
    pub recovered_receipts_uncertain: usize,
    pub recovered_edits_stale: usize,
    pub recovered_edits_interrupted: usize,
    pub pruned_activity: usize,
    pub pruned_sessions: usize,
    pub scrubbed_edit_requests: usize,
}

/// Persistent SQLite audit store (`activity.sqlite`).
#[derive(Debug, Clone)]
pub struct ActivityStore {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl ActivityStore {
    /// Creates an [`ActivityStore`] targeting `path` (e.g., `config/activity.sqlite`).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Arc::new(Mutex::new(())),
        }
    }

    /// Returns the SQLite database file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens a configured SQLite connection (`foreign_keys=ON`, `busy_timeout=250`, `journal_mode=WAL`).
    pub fn open_connection(&self) -> PolicyResult<Connection> {
        self.prepare_db_file()?;
        let conn = Connection::open(&self.path).map_err(|err| {
            PolicyError::Activity(format!("could not open activity database: {err}"))
        })?;
        conn.busy_timeout(Duration::from_millis(250))
            .map_err(|err| PolicyError::Activity(err.to_string()))?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")
            .map_err(|err| PolicyError::Activity(err.to_string()))?;
        #[cfg(windows)]
        {
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = self.path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar_path = PathBuf::from(sidecar);
                if sidecar_path.exists() {
                    let _ = keeper_win_sandbox::restrict_path_to_owner(&sidecar_path);
                }
            }
        }
        Ok(conn)
    }

    fn prepare_db_file(&self) -> PolicyResult<()> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|err| {
                    PolicyError::Activity(format!("could not create activity directory: {err}"))
                })?;

            match fs::symlink_metadata(&self.path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() || (meta.mode() & 0o077) != 0
                    {
                        return Err(PolicyError::Activity(
                            "activity database has unsafe file type or permissions".to_owned(),
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    let mut opts = OpenOptions::new();
                    opts.create_new(true).write(true).mode(0o600);
                    #[cfg(target_os = "linux")]
                    {
                        opts.custom_flags(0o400000); // O_NOFOLLOW
                    }
                    match opts.open(&self.path) {
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                            let meta = fs::symlink_metadata(&self.path).map_err(|me| {
                                PolicyError::Activity(format!(
                                    "could not stat activity database: {me}"
                                ))
                            })?;
                            if meta.file_type().is_symlink()
                                || !meta.is_file()
                                || (meta.mode() & 0o077) != 0
                            {
                                return Err(PolicyError::Activity(
                                    "activity database has unsafe file type or permissions"
                                        .to_owned(),
                                ));
                            }
                        }
                        Err(e) => {
                            return Err(PolicyError::Activity(format!(
                                "could not create activity database: {e}"
                            )));
                        }
                    }
                }
                Err(err) => {
                    return Err(PolicyError::Activity(format!(
                        "could not inspect activity database: {err}"
                    )));
                }
            }
            Ok(())
        }

        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent).map_err(|err| {
                PolicyError::Activity(format!("could not create activity directory: {err}"))
            })?;
            keeper_win_sandbox::restrict_path_to_owner(parent).map_err(|err| {
                PolicyError::Activity(format!("could not restrict activity directory ACL: {err}"))
            })?;
            match fs::symlink_metadata(&self.path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(PolicyError::Activity(
                            "activity database has unsafe file type".to_owned(),
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    let _ = OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&self.path);
                }
                Err(err) => {
                    return Err(PolicyError::Activity(format!(
                        "could not inspect activity database: {err}"
                    )));
                }
            }
            if self.path.exists() {
                keeper_win_sandbox::restrict_path_to_owner(&self.path).map_err(|err| {
                    PolicyError::Activity(format!(
                        "could not restrict activity database ACL: {err}"
                    ))
                })?;
            }
            Ok(())
        }
    }

    fn with_tx<F, R>(&self, f: F) -> PolicyResult<R>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> PolicyResult<R>,
    {
        let _guard = self.lock.lock();
        let mut conn = self.open_connection()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| PolicyError::Activity(err.to_string()))?;
        let res = f(&tx)?;
        tx.commit()
            .map_err(|err| PolicyError::Activity(err.to_string()))?;
        Ok(res)
    }

    fn with_conn<F, R>(&self, f: F) -> PolicyResult<R>
    where
        F: FnOnce(&Connection) -> PolicyResult<R>,
    {
        let _guard = self.lock.lock();
        let conn = self.open_connection()?;
        f(&conn)
    }

    /// Initializes the 5-table schema, runs startup crash recovery across `activity`,
    /// `write_receipts`, and `edit_requests`, clears non-pending blobs, and prunes
    /// records older than `retention_days`.
    pub fn recover(&self, retention_days: u32) -> PolicyResult<RecoverySummary> {
        self.recover_at(retention_days, now_unix_secs())
    }

    /// Deterministic-timestamp variant of [`ActivityStore::recover`] for tests.
    pub fn recover_at(&self, retention_days: u32, now: f64) -> PolicyResult<RecoverySummary> {
        let mut summary = RecoverySummary::default();
        self.with_tx(|tx| {
            tx.execute_batch(SCHEMA_SQL)
                .map_err(|err| PolicyError::Activity(err.to_string()))?;

            Self::migrate_columns(tx)?;

            summary.recovered_activity_interrupted = tx.execute(
                "UPDATE activity SET completed = ?1, outcome = 'Interrupted · outcome unknown' \
                 WHERE completed IS NULL AND outcome = 'Dispatching'",
                params![now],
            )?;
            summary.recovered_activity_revoked = tx.execute(
                "UPDATE activity SET completed = ?1, outcome = 'Revoked' \
                 WHERE completed IS NULL",
                params![now],
            )?;

            summary.recovered_receipts_not_sent = tx.execute(
                "UPDATE write_receipts SET stage = 'not_sent' WHERE stage = 'pending'",
                [],
            )?;
            summary.recovered_receipts_uncertain = tx.execute(
                "UPDATE write_receipts SET stage = 'uncertain' WHERE stage = 'dispatching'",
                [],
            )?;

            summary.recovered_edits_interrupted = tx.execute(
                "UPDATE edit_requests SET payload = NULL, context = NULL, status = 'interrupted' \
                 WHERE status = 'dispatched'",
                [],
            )?;
            summary.recovered_edits_stale = tx.execute(
                "UPDATE edit_requests SET payload = NULL, context = NULL, status = 'stale' \
                 WHERE status = 'applying'",
                [],
            )?;
            // Ensure any terminal edit_requests rows have no leftover payload/context blobs.
            tx.execute(
                "UPDATE edit_requests SET payload = NULL, context = NULL \
                 WHERE status != 'pending' AND (payload IS NOT NULL OR context IS NOT NULL)",
                [],
            )?;

            let cutoff = now - (retention_days as f64) * 86_400.0;
            let (pa, ps, pe) = Self::prune_in_tx(tx, cutoff)?;
            summary.pruned_activity = pa;
            summary.pruned_sessions = ps;
            summary.scrubbed_edit_requests = pe;
            Ok(())
        })?;
        Ok(summary)
    }

    fn migrate_columns(tx: &rusqlite::Transaction<'_>) -> PolicyResult<()> {
        let session_cols = table_columns(tx, "sessions")?;
        if !session_cols.contains("os_sid") {
            tx.execute("ALTER TABLE sessions ADD COLUMN os_sid TEXT", [])?;
        }

        let activity_cols = table_columns(tx, "activity")?;
        for col in [
            "entry",
            "vault",
            "vault_id",
            "token",
            "agent",
            "project",
            "scope",
            "folder",
            "entry_title",
            "group_id",
            "edit_request_id",
            "workflow_id",
            "workflow_step",
            "note",
            "detail",
        ] {
            if !activity_cols.contains(col) {
                tx.execute(&format!("ALTER TABLE activity ADD COLUMN {col} TEXT"), [])?;
            }
        }

        let receipt_cols = table_columns(tx, "write_receipts")?;
        if !receipt_cols.contains("captured_id") {
            tx.execute("ALTER TABLE write_receipts ADD COLUMN captured_id INTEGER", [])?;
        }
        if !receipt_cols.contains("captured_value") {
            tx.execute("ALTER TABLE write_receipts ADD COLUMN captured_value TEXT", [])?;
        }
        if !receipt_cols.contains("secondary_entry") {
            tx.execute(
                "ALTER TABLE write_receipts ADD COLUMN secondary_entry TEXT",
                [],
            )?;
        }

        let edit_cols = table_columns(tx, "edit_requests")?;
        if !edit_cols.contains("context") {
            tx.execute("ALTER TABLE edit_requests ADD COLUMN context BLOB", [])?;
        }
        Ok(())
    }

    /// Prunes completed `activity` rows older than `retention_days`, orphaned `sessions`,
    /// and scrubs `identity`/`project`/`payload`/`context` on expired `edit_requests`
    /// while preserving `digest` and `status` for replay prevention.
    pub fn prune(&self, retention_days: u32) -> PolicyResult<(usize, usize, usize)> {
        self.prune_at(retention_days, now_unix_secs())
    }

    /// Deterministic-timestamp variant of [`ActivityStore::prune`] for tests.
    pub fn prune_at(&self, retention_days: u32, now: f64) -> PolicyResult<(usize, usize, usize)> {
        let cutoff = now - (retention_days as f64) * 86_400.0;
        self.with_tx(|tx| Self::prune_in_tx(tx, cutoff))
    }

    fn prune_in_tx(
        tx: &rusqlite::Transaction<'_>,
        cutoff: f64,
    ) -> PolicyResult<(usize, usize, usize)> {
        let pruned_activity = tx.execute(
            "DELETE FROM activity WHERE requested < ?1 AND completed IS NOT NULL",
            params![cutoff],
        )?;
        let pruned_sessions = tx.execute(
            "DELETE FROM sessions WHERE id NOT IN (SELECT session FROM activity)",
            [],
        )?;
        let scrubbed_edits = tx.execute(
            "UPDATE edit_requests SET identity = '', project = '', payload = NULL, context = NULL \
             WHERE requested < ?1 AND status NOT IN ('pending', 'applying', 'dispatched')",
            params![cutoff],
        )?;
        Ok((pruned_activity, pruned_sessions, scrubbed_edits))
    }

    /// Inserts a new `Pending` activity row and returns its primary key ID.
    pub fn begin(&self, req: BeginActivity<'_>) -> PolicyResult<i64> {
        self.begin_at(req, now_unix_secs())
    }

    /// Deterministic-timestamp variant of [`ActivityStore::begin`].
    pub fn begin_at(&self, req: BeginActivity<'_>, now: f64) -> PolicyResult<i64> {
        self.with_tx(|tx| {
            let chat_id = req.context.chat_id.as_deref().unwrap_or("");
            let session_id: i64 = match tx
                .query_row(
                    "SELECT id FROM sessions WHERE uid = ?1 AND chat_id = ?2 AND os_sid IS ?3",
                    params![req.uid, chat_id, req.os_sid],
                    |row| row.get(0),
                )
                .optional()?
            {
                Some(id) => id,
                None => {
                    tx.execute(
                        "INSERT INTO sessions(uid, chat_id, os_sid) VALUES (?1, ?2, ?3)",
                        params![req.uid, chat_id, req.os_sid],
                    )?;
                    tx.last_insert_rowid()
                }
            };

            tx.execute(
                "INSERT INTO activity(
                    session, requested, model, chat, action, destination, entry,
                    vault, vault_id, token, agent, project, scope, folder, entry_title,
                    group_id, edit_request_id, workflow_id, workflow_step, note, outcome
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, 'Pending')",
                params![
                    session_id,
                    now,
                    req.context.model.as_deref(),
                    req.context.chat.as_deref(),
                    req.action,
                    req.destination,
                    req.entry,
                    req.vault,
                    req.vault_id,
                    req.token,
                    req.agent,
                    req.project,
                    req.scope,
                    req.folder,
                    req.entry_title,
                    req.group_id,
                    req.edit_request_id,
                    req.workflow_id,
                    req.workflow_step,
                    req.context.note.as_deref(),
                ],
            )?;
            Ok(tx.last_insert_rowid())
        })
    }

    /// Transitions an activity row from `Pending` to `Authorized`.
    pub fn authorize(&self, event_id: i64, decision: &str) -> PolicyResult<()> {
        let now = now_unix_secs();
        self.with_tx(|tx| {
            let changed = tx.execute(
                "UPDATE activity SET decided = ?1, decision = ?2, outcome = 'Authorized' \
                 WHERE id = ?3 AND outcome = 'Pending'",
                params![now, decision, event_id],
            )?;
            if changed != 1 {
                return Err(PolicyError::Activity(format!(
                    "cannot authorize activity row {event_id}: expected Pending state"
                )));
            }
            Ok(())
        })
    }

    /// Transitions an activity row from `Authorized` to `Dispatching`.
    pub fn dispatched(&self, event_id: i64) -> PolicyResult<()> {
        self.with_tx(|tx| {
            let changed = tx.execute(
                "UPDATE activity SET outcome = 'Dispatching' \
                 WHERE id = ?1 AND outcome = 'Authorized'",
                params![event_id],
            )?;
            if changed != 1 {
                return Err(PolicyError::Activity(format!(
                    "cannot mark activity row {event_id} as Dispatching: expected Authorized state"
                )));
            }
            Ok(())
        })
    }

    /// Completes an activity row with outcome, optional HTTP status, target metadata, and sanitized detail.
    pub fn finish(&self, event_id: i64, finish: FinishActivity<'_>) -> PolicyResult<()> {
        let now = now_unix_secs();
        let cleaned = finish.detail.and_then(sanitize_error_detail);
        self.with_tx(|tx| {
            tx.execute(
                "UPDATE activity SET
                    decided = coalesce(decided, ?1),
                    completed = ?2,
                    outcome = ?3,
                    status = ?4,
                    entry = coalesce(entry, ?5),
                    group_id = coalesce(?6, group_id),
                    folder = coalesce(?7, folder),
                    entry_title = coalesce(?8, entry_title),
                    detail = coalesce(?9, detail)
                 WHERE id = ?10",
                params![
                    now,
                    now,
                    finish.outcome,
                    finish.status,
                    finish.entry,
                    finish.group_id,
                    finish.folder,
                    finish.entry_title,
                    cleaned,
                    event_id,
                ],
            )?;
            Ok(())
        })
    }

    /// Returns total recorded `activity` row count.
    pub fn count(&self) -> PolicyResult<usize> {
        self.with_conn(|conn| {
            let count: i64 =
                conn.query_row("SELECT COUNT(*) FROM activity", [], |row| row.get(0))?;
            Ok(count.max(0) as usize)
        })
    }

    /// Queries activity rows joined with `sessions`, ordered newest-first.
    pub fn rows(&self, filter: &ActivityQueryFilter<'_>) -> PolicyResult<Vec<ActivityRow>> {
        self.with_conn(|conn| {
            let limit: i64 = filter.limit.map(|l| l as i64).unwrap_or(-1);
            let mut stmt = conn.prepare(
                "SELECT activity.id, activity.session, sessions.uid, sessions.chat_id, sessions.os_sid,
                        activity.requested, activity.decided, activity.completed,
                        activity.model, activity.chat, activity.action, activity.entry,
                        activity.vault, activity.vault_id, activity.token, activity.agent,
                        activity.project, activity.scope, activity.group_id, activity.edit_request_id,
                        activity.workflow_id, activity.workflow_step, activity.folder, activity.entry_title,
                        activity.destination, activity.note, activity.decision, activity.outcome,
                        activity.status, activity.detail
                 FROM activity
                 JOIN sessions ON activity.session = sessions.id
                 WHERE instr(lower(coalesce(activity.model, '')), lower(?1)) > 0
                   AND instr(lower(coalesce(activity.chat, '')), lower(?2)) > 0
                   AND instr(lower(activity.action), lower(?3)) > 0
                   AND instr(lower(activity.outcome), lower(?4)) > 0
                   AND instr(lower(coalesce(activity.vault, '') || ' ' || coalesce(activity.vault_id, '')), lower(?5)) > 0
                   AND instr(lower(coalesce(activity.agent, '')), lower(?6)) > 0
                 ORDER BY activity.requested DESC, activity.id DESC
                 LIMIT ?7",
            )?;
            let mapped = stmt.query_map(
                params![
                    filter.model,
                    filter.chat,
                    filter.action,
                    filter.outcome,
                    filter.vault,
                    filter.agent,
                    limit,
                ],
                |row| {
                    Ok(ActivityRow {
                        id: row.get(0)?,
                        session: row.get(1)?,
                        uid: row.get(2)?,
                        chat_id: row.get(3)?,
                        os_sid: row.get(4)?,
                        requested: row.get(5)?,
                        decided: row.get(6)?,
                        completed: row.get(7)?,
                        model: row.get(8)?,
                        chat: row.get(9)?,
                        action: row.get(10)?,
                        entry: row.get(11)?,
                        vault: row.get(12)?,
                        vault_id: row.get(13)?,
                        token: row.get(14)?,
                        agent: row.get(15)?,
                        project: row.get(16)?,
                        scope: row.get(17)?,
                        group_id: row.get(18)?,
                        edit_request_id: row.get(19)?,
                        workflow_id: row.get(20)?,
                        workflow_step: row.get(21)?,
                        folder: row.get(22)?,
                        entry_title: row.get(23)?,
                        destination: row.get(24)?,
                        note: row.get(25)?,
                        decision: row.get(26)?,
                        outcome: row.get(27)?,
                        status: row.get(28)?,
                        detail: row.get(29)?,
                    })
                },
            )?;
            let mut out = Vec::new();
            for item in mapped {
                out.push(item?);
            }
            Ok(out)
        })
    }

    /// Claims a write receipt ID for `(token, id)` enforcing `WRITE_RECEIPTS_PER_TOKEN = 512`,
    /// conflict detection (`ReceiptConflict`), and duplicate-submission detection (`ReceiptExists`).
    #[allow(clippy::too_many_arguments)]
    pub fn claim_write(
        &self,
        token: &str,
        identifier: &str,
        generation: u64,
        vault: &str,
        entry: &str,
        revision: &str,
        digest: &str,
        secondary_entry: Option<&str>,
    ) -> PolicyResult<ClaimOutcome> {
        self.with_tx(|tx| {
            let previous: Option<(String, String)> = tx
                .query_row(
                    "SELECT digest, stage FROM write_receipts WHERE token = ?1 AND id = ?2",
                    params![token, identifier],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((prev_digest, prev_stage)) = previous {
                if prev_digest != digest {
                    return Ok(ClaimOutcome::Rejected(ErrorCode::ReceiptConflict));
                }
                if prev_stage != "failed" && prev_stage != "not_sent" {
                    return Ok(ClaimOutcome::Rejected(ErrorCode::ReceiptExists));
                }
                tx.execute(
                    "UPDATE write_receipts
                     SET generation = ?1, vault = ?2, entry = ?3, revision = ?4, secondary_entry = ?5,
                         stage = 'pending', http_status = NULL, captured_id = NULL, captured_value = NULL
                     WHERE token = ?6 AND id = ?7",
                    params![
                        generation as i64,
                        vault,
                        entry,
                        revision,
                        secondary_entry,
                        token,
                        identifier,
                    ],
                )?;
                return Ok(ClaimOutcome::Claimed);
            }

            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM write_receipts WHERE token = ?1",
                params![token],
                |row| row.get(0),
            )?;
            if (count as usize) >= WRITE_RECEIPTS_PER_TOKEN {
                return Ok(ClaimOutcome::Rejected(ErrorCode::ReceiptLimit));
            }
            tx.execute(
                "INSERT INTO write_receipts(
                    token, id, generation, vault, entry, revision, digest, secondary_entry, stage
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending')",
                params![
                    token,
                    identifier,
                    generation as i64,
                    vault,
                    entry,
                    revision,
                    digest,
                    secondary_entry,
                ],
            )?;
            Ok(ClaimOutcome::Claimed)
        })
    }

    /// Advances a write receipt's stage using compare-and-swap on `expected_stage`.
    pub fn advance_write(
        &self,
        token: &str,
        identifier: &str,
        expected_stage: &str,
        new_stage: &str,
        http_status: Option<i64>,
        captured_value: Option<&serde_json::Value>,
    ) -> PolicyResult<()> {
        let legacy_id: Option<i64> =
            captured_value.and_then(|v| v.as_i64());
        let serialized: Option<String> = captured_value
            .map(keeper_core::json_guard::canonical_json_ascii)
            .transpose()?;
        self.with_tx(|tx| {
            let changed = tx.execute(
                "UPDATE write_receipts
                 SET stage = ?1, http_status = ?2, captured_id = ?3, captured_value = ?4
                 WHERE token = ?5 AND id = ?6 AND stage = ?7",
                params![
                    new_stage,
                    http_status,
                    legacy_id,
                    serialized,
                    token,
                    identifier,
                    expected_stage,
                ],
            )?;
            if changed != 1 {
                return Err(PolicyError::Activity(format!(
                    "write receipt ({token}, {identifier}) was not in expected stage {expected_stage}"
                )));
            }
            Ok(())
        })
    }

    /// Fetches a single `write_receipts` row by `(token, identifier)`.
    pub fn write_receipt(
        &self,
        token: &str,
        identifier: &str,
    ) -> PolicyResult<Option<WriteReceiptRecord>> {
        self.with_conn(|conn| {
            let row = conn
                .query_row(
                    "SELECT token, id, generation, vault, entry, revision, digest, stage,
                            http_status, captured_id, captured_value, secondary_entry
                     FROM write_receipts WHERE token = ?1 AND id = ?2",
                    params![token, identifier],
                    |row| {
                        let gen_i64: i64 = row.get(2)?;
                        Ok(WriteReceiptRecord {
                            token: row.get(0)?,
                            id: row.get(1)?,
                            generation: gen_i64.max(0) as u64,
                            vault: row.get(3)?,
                            entry: row.get(4)?,
                            revision: row.get(5)?,
                            digest: row.get(6)?,
                            stage: row.get(7)?,
                            http_status: row.get(8)?,
                            captured_id: row.get(9)?,
                            captured_value: row.get(10)?,
                            secondary_entry: row.get(11)?,
                        })
                    },
                )
                .optional()?;
            Ok(row)
        })
    }

    /// Returns `true` if `write_receipts` contains an account-provisioning record for `(token, vault, secondary_entry)`.
    pub fn has_provision(&self, token: &str, vault: &str, entry: &str) -> PolicyResult<bool> {
        self.with_conn(|conn| {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM write_receipts WHERE token = ?1 AND vault = ?2 AND secondary_entry = ?3 LIMIT 1",
                    params![token, vault, entry],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(found.is_some())
        })
    }

    /// Claims a `reviewed_workflows` entry for `(token, identifier)`, enforcing `WRITE_RECEIPTS_PER_TOKEN = 512`
    /// and manifest digest consistency (`ReceiptConflict`).
    pub fn claim_workflow(
        &self,
        token: &str,
        identifier: &str,
        digest: &str,
    ) -> PolicyResult<ClaimOutcome> {
        self.with_tx(|tx| {
            let existing: Option<String> = tx
                .query_row(
                    "SELECT digest FROM reviewed_workflows WHERE token = ?1 AND id = ?2",
                    params![token, identifier],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(prev_digest) = existing {
                return Ok(if prev_digest == digest {
                    ClaimOutcome::Claimed
                } else {
                    ClaimOutcome::Rejected(ErrorCode::ReceiptConflict)
                });
            }
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM reviewed_workflows WHERE token = ?1",
                params![token],
                |row| row.get(0),
            )?;
            if (count as usize) >= WRITE_RECEIPTS_PER_TOKEN {
                return Ok(ClaimOutcome::Rejected(ErrorCode::ReceiptLimit));
            }
            tx.execute(
                "INSERT INTO reviewed_workflows(token, id, digest) VALUES (?1, ?2, ?3)",
                params![token, identifier, digest],
            )?;
            Ok(ClaimOutcome::Claimed)
        })
    }

    /// Reads an `edit_requests` row by `(token, id)`.
    pub fn get_edit_request(
        &self,
        token: &str,
        request_id: &str,
    ) -> PolicyResult<Option<EditRequestRow>> {
        self.with_conn(|conn| {
            let row = conn
                .query_row(
                    "SELECT token, id, generation, digest, payload, context, requested, identity, project, status, result
                     FROM edit_requests WHERE token = ?1 AND id = ?2",
                    params![token, request_id],
                    row_to_edit_request,
                )
                .optional()?;
            Ok(row)
        })
    }

    /// Lists all `edit_requests` rows in `('pending', 'applying', 'dispatched')`, newest first.
    pub fn active_edit_requests(&self) -> PolicyResult<Vec<EditRequestRow>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT token, id, generation, digest, payload, context, requested, identity, project, status, result
                 FROM edit_requests WHERE status IN ('pending', 'applying', 'dispatched')
                 ORDER BY requested DESC",
            )?;
            let mapped = stmt.query_map([], row_to_edit_request)?;
            let mut out = Vec::new();
            for item in mapped {
                out.push(item?);
            }
            Ok(out)
        })
    }

    /// Lists all `edit_requests` rows with `status = 'pending'`.
    pub fn pending_edit_requests(&self) -> PolicyResult<Vec<EditRequestRow>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT token, id, generation, digest, payload, context, requested, identity, project, status, result
                 FROM edit_requests WHERE status = 'pending' ORDER BY requested DESC",
            )?;
            let mapped = stmt.query_map([], row_to_edit_request)?;
            let mut out = Vec::new();
            for item in mapped {
                out.push(item?);
            }
            Ok(out)
        })
    }

    /// Counts `(total_active, token_active)` in `edit_requests` for capacity limits (`64` / `8`).
    pub fn active_edit_counts(&self, token: &str) -> PolicyResult<(usize, usize)> {
        self.with_conn(|conn| {
            let (total, own): (i64, i64) = conn.query_row(
                "SELECT COUNT(*), COUNT(CASE WHEN token = ?1 THEN 1 END)
                 FROM edit_requests WHERE status IN ('pending', 'applying', 'dispatched')",
                params![token],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            Ok((total.max(0) as usize, own.max(0) as usize))
        })
    }

    /// Inserts a new `pending` row in `edit_requests`.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_edit_request(
        &self,
        token: &str,
        id: &str,
        generation: u64,
        digest: &str,
        payload: &[u8],
        context: &[u8],
        requested: f64,
        identity: &str,
        project: &str,
    ) -> PolicyResult<()> {
        self.with_tx(|tx| {
            tx.execute(
                "INSERT INTO edit_requests(
                    token, id, generation, digest, payload, context, requested, identity, project, status
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending')",
                params![
                    token,
                    id,
                    generation as i64,
                    digest,
                    payload,
                    context,
                    requested,
                    identity,
                    project,
                ],
            )?;
            Ok(())
        })
    }

    /// Atomically transitions an `edit_requests` row from `old_status` to `new_status`,
    /// clearing `payload` and `context` blobs unless `new_status` is `'applying'` or `'dispatched'`.
    pub fn transition_edit_request(
        &self,
        token: &str,
        id: &str,
        old_status: &str,
        new_status: &str,
        result: Option<&str>,
    ) -> PolicyResult<()> {
        self.with_tx(|tx| {
            let changed = tx.execute(
                "UPDATE edit_requests
                 SET status = ?1,
                     result = ?2,
                     payload = CASE WHEN ?3 IN ('applying', 'dispatched') THEN payload ELSE NULL END,
                     context = CASE WHEN ?4 IN ('applying', 'dispatched') THEN context ELSE NULL END
                 WHERE token = ?5 AND id = ?6 AND status = ?7",
                params![new_status, result, new_status, new_status, token, id, old_status],
            )?;
            if changed != 1 {
                return Err(PolicyError::Activity(format!(
                    "edit request ({token}, {id}) was not in expected status {old_status}"
                )));
            }
            Ok(())
        })
    }
}

fn table_columns(tx: &rusqlite::Transaction<'_>, table: &str) -> PolicyResult<BTreeSet<String>> {
    let mut stmt = tx.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<BTreeSet<String>, _>>()?;
    Ok(cols)
}

fn row_to_edit_request(row: &rusqlite::Row<'_>) -> rusqlite::Result<EditRequestRow> {
    let gen_i64: i64 = row.get(2)?;
    Ok(EditRequestRow {
        token: row.get(0)?,
        id: row.get(1)?,
        generation: gen_i64.max(0) as u64,
        digest: row.get(3)?,
        payload: row.get(4)?,
        context: row.get(5)?,
        requested: row.get(6)?,
        identity: row.get(7)?,
        project: row.get(8)?,
        status: row.get(9)?,
        result: row.get(10)?,
    })
}
