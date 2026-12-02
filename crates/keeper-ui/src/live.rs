//! Live backend implementation of [`WorkspaceService`] wiring `keeper-broker`,
//! `keeper-policy`, `keeper-vault`, `keeper-transports`, and `keeper-win-sandbox`.
//!
//! Plaintext entry passwords, KDBX master passwords, and TOTP secrets stay inside
//! [`Zeroizing`] memory / isolated vault workers / protected OS clipboard and are NEVER
//! serialized into DTOs, logs, or unscrubbed error messages.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use keeper_broker::scoped::{BrokerState, SandboxCommandRunner, ScopedBroker};
use keeper_broker::server::{BrokerServer, BrokerServerConfig, BrokerService};
use keeper_broker::vault_provider::{
    InProcessKdbxProvider, VaultSecretProvider, VaultWorkerProvider,
};
use keeper_core::scrub::{scrub_error_text, DEFAULT_SCRUB_MAX_LEN};
use keeper_core::totp::{compute_totp, entry_totp, generate_totp, TotpAlgorithm, TotpConfig};
use keeper_core::usage::{CredentialUse, PasswordSource};
use keeper_policy::{
    group_location, now_unix_secs, ActivityQueryFilter, ActivityStore, Approval, ApprovalQueue,
    ChangeStatus, Choice, EditPolicy, EditPreview, EditRecord, Grant,
    GrantStatus as PolicyGrantStatus, GrantStore, Item, PolicyError, Registration, Scope,
    VaultTarget, Workspace,
};
use keeper_transports::DefaultTransportBackend;
use keeper_vault::{
    GroupTreeNode, KdbxVault, OwnerSnapshot, SecretPayload, SecretPurpose, SecretText,
    TotpSettings, VaultEditSpec, VaultError, VaultWorkerClient, VaultWorkerConfig,
};
#[cfg(not(windows))]
use keeper_win_sandbox::ipc::mock_pipe::UnixLocalTransportServer;
#[cfg(windows)]
use keeper_win_sandbox::ipc::windows_pipe::WindowsNamedPipeServer;
use keeper_win_sandbox::ipc::LocalTransportServer;
#[cfg(windows)]
use keeper_win_sandbox::ipc::{
    build_broker_pipe_sddl_for_runner, validate_pipe_path, PipeServerConfig,
};
#[cfg(windows)]
use keeper_win_sandbox::keyring::windows_keyring::WinCredDpapiKeyring;
use keeper_win_sandbox::keyring::{InMemoryKeyring, KeyringBackend};
#[cfg(windows)]
use keeper_win_sandbox::session::windows_session::{
    Win32ClipboardBackend, WinSessionLockProbe, WtsSessionWatcher,
};
use keeper_win_sandbox::session::{
    MockClipboardBackend, MockSessionLockMonitor, PasswordClipboard, SessionLockMonitor,
    SessionLockState,
};
use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::security::{
    require_mouse_decisions, ReviewDecisionInput, ReviewDecisionKind, ReviewKind, ReviewModalGuard,
};
use crate::service::{
    current_epoch_ms, current_epoch_secs, format_lifespan, sync_option_metadata, AccessSettingsDto,
    ActivityFilter, ActivityRow, AgentStatusDto, ClientIntegrationInstallResult,
    ClipboardCopyReceipt, CreateEntryInput, CreateGroupInput, CredentialActionSummary,
    EditFieldDiffDto, EditSummaryDto, EntryDetail, EntryRow, ExtensionSummaryDto, GrantRow,
    GrantStatus, GroupNode, PendingReviewItem, PermissionDiffDto, ReviewCandidateDto,
    ReviewDecisionOutcome, ReviewPermissionDetailDto, ReviewResourceDto, ScopeRow, ServiceError,
    SettingsUpdateDto, UpdateEntryInput, UsageSummaryDto, VaultSummary, WorkspaceService,
    MAX_DAYS_SETTING, MIN_DAYS_SETTING, PASSWORD_CLIPBOARD_TTL_SECS,
};
use crate::setup::{build_windows_client_setup, install_client_integration};
use crate::updates::{
    download_and_launch_msi_update, evaluate_update_non_destructive, fetch_latest_release_advisory,
    load_or_init_installation, save_installation, InstallationMetadata, ReleaseAdvisory,
    UpdateApplyOutcome, UpdateCheckOutcome, UpdateError, UpdateStatus, DEFAULT_RELEASES_API_URL,
    DEFAULT_RELEASE_FEED_URL, DEFAULT_UPSTREAM_REPO,
};

/// Default Windows Named Pipe IPC endpoint for the Keeper broker.
pub const DEFAULT_WINDOWS_BROKER_ENDPOINT: &str = r"\\.\pipe\keeper-agent";

/// Default approval queue timeout matching `protocol.py:APPROVAL_TIMEOUT`.
const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 60;
/// Default approval queue concurrency limit.
const DEFAULT_APPROVAL_CAPACITY: usize = 4;

/// Configuration for opening [`LiveWorkspaceService`].
#[derive(Debug, Clone)]
pub struct LiveWorkspaceConfig {
    /// Persistent workspace directory holding `access.json`, `workspace.json`,
    /// `tokens.json`, `discovery.json`, `activity.sqlite`, and `installation.json`.
    pub data_dir: PathBuf,
    /// Broker local IPC endpoint (`\\.\pipe\keeper-agent` on Windows, `<data_dir>/keeper-agent.sock` otherwise).
    pub broker_endpoint: String,
    /// Unique installation identifier persisted in `installation.json`.
    pub install_id: String,
    /// Whether vault master passwords may be saved/retrieved from the configured keyring.
    pub use_keyring: bool,
    /// Optional explicit installation directory for binary resolution & client setup snippets.
    pub install_dir: Option<PathBuf>,
    /// Protected clipboard expiration duration (default: 30 seconds).
    pub clipboard_ttl: Duration,
    /// Timeout for pending one-shot broker usage approvals (default: 60 seconds).
    pub approval_timeout: Duration,
    /// Maximum concurrent pending usage approvals in [`ApprovalQueue`].
    pub approval_capacity: usize,
    /// Whether broker dispatching/resume is enabled.
    pub broker_enabled: bool,
}

impl LiveWorkspaceConfig {
    /// Resolves the platform default Keeper data directory:
    /// - Windows: `%LOCALAPPDATA%\Keeper`
    /// - Non-Windows: `$XDG_DATA_HOME/keeper` or `$HOME/.local/share/keeper`
    pub fn default_data_dir() -> PathBuf {
        #[cfg(windows)]
        {
            if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
                return PathBuf::from(local).join("Keeper");
            }
            if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
                return PathBuf::from(profile)
                    .join("AppData")
                    .join("Local")
                    .join("Keeper");
            }
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("keeper-data")
        }
        #[cfg(not(windows))]
        {
            if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
                return PathBuf::from(xdg).join("keeper");
            }
            if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
                return PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("keeper");
            }
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(".keeper-data")
        }
    }

    /// Resolves the platform default broker IPC endpoint for `data_dir`.
    pub fn default_broker_endpoint(data_dir: &Path) -> String {
        #[cfg(windows)]
        {
            let _ = data_dir;
            keeper_win_sandbox::current_user_sid()
                .ok()
                .and_then(|sid| keeper_win_sandbox::ipc::broker_pipe_path(&sid).ok())
                .unwrap_or_else(|| DEFAULT_WINDOWS_BROKER_ENDPOINT.to_owned())
        }
        #[cfg(not(windows))]
        {
            data_dir
                .join("keeper-agent.sock")
                .to_string_lossy()
                .into_owned()
        }
    }

    /// Resolves the platform default `keeper-connect` MCP bridge IPC endpoint.
    pub fn default_connect_endpoint(data_dir: &Path) -> Result<String, ServiceError> {
        #[cfg(windows)]
        {
            let _ = data_dir;
            let sid = keeper_win_sandbox::current_user_sid()
                .map_err(|e| ServiceError::Conflict(format!("Failed to resolve user SID: {e}")))?;
            keeper_win_sandbox::ipc::connect_pipe_path(&sid).map_err(|e| {
                ServiceError::Conflict(format!("Failed to build connect pipe path: {e}"))
            })
        }
        #[cfg(not(windows))]
        {
            let _ = data_dir;
            let uid = current_effective_uid().map_err(|e| {
                ServiceError::Conflict(format!("Failed to resolve effective UID: {e}"))
            })?;
            Ok(format!("/run/keeper-connect-{uid}.sock"))
        }
    }

    /// Builds a configuration anchored at an explicit `data_dir` (ideal for tests & isolated runs).
    pub fn for_data_dir(data_dir: impl AsRef<Path>) -> Self {
        let data_dir = data_dir.as_ref().to_path_buf();
        let broker_endpoint = Self::default_broker_endpoint(&data_dir);
        Self {
            data_dir,
            broker_endpoint,
            install_id: Uuid::new_v4().to_string(),
            use_keyring: true,
            install_dir: None,
            clipboard_ttl: Duration::from_secs(PASSWORD_CLIPBOARD_TTL_SECS),
            approval_timeout: Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS),
            approval_capacity: DEFAULT_APPROVAL_CAPACITY,
            broker_enabled: true,
        }
    }
}

impl Default for LiveWorkspaceConfig {
    fn default() -> Self {
        Self::for_data_dir(Self::default_data_dir())
    }
}

/// Vault execution backend selected for [`LiveWorkspaceService`].
#[derive(Debug, Clone)]
pub enum LiveVaultMode {
    /// Production isolated `keeper-vault-worker.exe` child processes via [`VaultWorkerProvider`].
    Worker(VaultWorkerConfig),
    /// Deterministic in-process KDBX4 execution via [`InProcessKdbxProvider`].
    InProcess,
}

impl Default for LiveVaultMode {
    fn default() -> Self {
        Self::Worker(VaultWorkerConfig::default())
    }
}

enum VaultDriver {
    Worker {
        provider: Arc<VaultWorkerProvider>,
        config: VaultWorkerConfig,
    },
    InProcess {
        provider: Arc<InProcessKdbxProvider>,
    },
}

impl VaultDriver {
    fn as_provider(&self) -> Arc<dyn VaultSecretProvider> {
        match self {
            Self::Worker { provider, .. } => Arc::clone(provider) as Arc<dyn VaultSecretProvider>,
            Self::InProcess { provider } => Arc::clone(provider) as Arc<dyn VaultSecretProvider>,
        }
    }
}

enum ClipboardDriver {
    #[cfg(windows)]
    Win32 {
        clipboard: PasswordClipboard<Win32ClipboardBackend>,
    },
    Mock {
        backend: Arc<MockClipboardBackend>,
        clipboard: PasswordClipboard<MockClipboardBackend>,
    },
}

impl ClipboardDriver {
    fn new_platform(ttl: Duration) -> Self {
        #[cfg(windows)]
        {
            Self::Win32 {
                clipboard: PasswordClipboard::with_timeout(
                    Arc::new(Win32ClipboardBackend),
                    ttl,
                    None,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            Self::new_mock(ttl)
        }
    }

    fn new_mock(ttl: Duration) -> Self {
        let backend = Arc::new(MockClipboardBackend::new());
        let clipboard = PasswordClipboard::with_timeout(Arc::clone(&backend), ttl, None);
        Self::Mock { backend, clipboard }
    }

    fn copy<F>(&self, secret: &str, is_current: F) -> Result<bool, ServiceError>
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        match self {
            #[cfg(windows)]
            Self::Win32 { clipboard } => clipboard.copy(secret, is_current),
            Self::Mock { clipboard, .. } => clipboard.copy(secret, is_current),
        }
        .map_err(|e| ServiceError::Conflict(scrub_msg(&e.to_string(), &[secret])))
    }

    fn check(&self) {
        match self {
            #[cfg(windows)]
            Self::Win32 { clipboard } => clipboard.check(),
            Self::Mock { clipboard, .. } => clipboard.check(),
        }
    }

    fn clear(&self) {
        match self {
            #[cfg(windows)]
            Self::Win32 { clipboard } => clipboard.clear(),
            Self::Mock { clipboard, .. } => clipboard.clear(),
        }
    }

    fn has_active_copy(&self) -> bool {
        match self {
            #[cfg(windows)]
            Self::Win32 { clipboard } => clipboard.has_active_copy(),
            Self::Mock { clipboard, .. } => clipboard.has_active_copy(),
        }
    }

    fn remaining_secs(&self) -> Option<u64> {
        match self {
            #[cfg(windows)]
            Self::Win32 { clipboard } => clipboard.remaining_ttl().map(|d| d.as_secs().max(1)),
            Self::Mock { clipboard, .. } => clipboard.remaining_ttl().map(|d| d.as_secs().max(1)),
        }
    }

    fn mock_backend(&self) -> Option<Arc<MockClipboardBackend>> {
        match self {
            #[cfg(windows)]
            Self::Win32 { .. } => None,
            Self::Mock { backend, .. } => Some(Arc::clone(backend)),
        }
    }
}

/// Live backend implementation of [`WorkspaceService`] backed by real policy stores,
/// KDBX4 vaults, broker dispatch, DPAPI/in-memory keyring, protected clipboard, and
/// OS session lock monitoring.
pub struct LiveWorkspaceService {
    config: LiveWorkspaceConfig,
    broker: BrokerService,
    vault_driver: VaultDriver,
    keyring: Option<Arc<dyn KeyringBackend>>,
    clipboard: Arc<ClipboardDriver>,
    session_monitor: Arc<dyn SessionLockMonitor>,
    desktop_locked: Arc<AtomicBool>,
    broker_enabled: AtomicBool,
    modal_guard: Mutex<ReviewModalGuard>,
    notice: RwLock<Option<String>>,
    installation: RwLock<InstallationMetadata>,
    last_update_advisory: RwLock<Option<ReleaseAdvisory>>,
    request_popups: AtomicBool,
}

impl LiveWorkspaceService {
    /// Opens a live workspace using platform defaults (`VaultWorkerProvider`, Windows DPAPI
    /// keyring + Win32 clipboard + WTS/input-desktop probe on Windows; in-memory/Unix test
    /// backends on non-Windows).
    pub fn open(config: LiveWorkspaceConfig) -> Result<Self, ServiceError> {
        Self::open_with_options(config, LiveVaultMode::default(), None, None, None, false)
    }

    /// Opens a live workspace backed by [`InProcessKdbxProvider`] and mockable sandbox helpers,
    /// designed for fast deterministic integration tests.
    pub fn open_for_testing(
        config: LiveWorkspaceConfig,
        session_monitor: Option<Arc<dyn SessionLockMonitor>>,
    ) -> Result<Self, ServiceError> {
        let monitor = session_monitor
            .unwrap_or_else(|| Arc::new(MockSessionLockMonitor::new(SessionLockState::Unlocked)));
        Self::open_with_options(
            config,
            LiveVaultMode::InProcess,
            Some(Arc::new(InMemoryKeyring::new())),
            Some(monitor),
            None,
            true,
        )
    }

    /// Advanced constructor allowing explicit injection of vault mode, keyring backend,
    /// session lock monitor, transport backend, and mock vs OS clipboard backend.
    pub fn open_with_options(
        mut config: LiveWorkspaceConfig,
        vault_mode: LiveVaultMode,
        keyring_override: Option<Arc<dyn KeyringBackend>>,
        session_monitor: Option<Arc<dyn SessionLockMonitor>>,
        transport_override: Option<Arc<DefaultTransportBackend>>,
        use_mock_clipboard: bool,
    ) -> Result<Self, ServiceError> {
        std::fs::create_dir_all(&config.data_dir)
            .map_err(|e| ServiceError::Conflict(format!("Failed to prepare data dir: {e}")))?;

        let install_dir_str = config
            .install_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        let installation = load_or_init_installation(
            &config.data_dir,
            &config.install_id,
            install_dir_str.as_deref(),
        )
        .map_err(|e| ServiceError::Conflict(format!("Installation metadata error: {e}")))?;
        config.install_id = installation.install_id.clone();

        let mut workspace = Workspace::open(&config.data_dir).map_err(map_policy_err)?;
        let retention_days = workspace.settings.retention_days;
        let request_popups = workspace
            .notifications_store
            .read()
            .map_err(map_policy_err)?;

        let activity = ActivityStore::new(config.data_dir.join("activity.sqlite"));
        activity.recover(retention_days).map_err(map_policy_err)?;

        let grants =
            GrantStore::open(&config.data_dir, &workspace, &activity).map_err(map_policy_err)?;

        let keyring: Option<Arc<dyn KeyringBackend>> = if !config.use_keyring {
            None
        } else if let Some(kr) = keyring_override {
            Some(kr)
        } else {
            #[cfg(windows)]
            {
                Some(Arc::new(WinCredDpapiKeyring::new()))
            }
            #[cfg(not(windows))]
            {
                Some(Arc::new(InMemoryKeyring::new()))
            }
        };

        if let Some(ref kr) = keyring {
            let kr_ref = Arc::clone(kr);
            let _ = workspace.registry.cleanup_pending(|item_id| {
                kr_ref
                    .remove(item_id)
                    .map_err(|e| PolicyError::Keyring(e.to_string()))
            });
        }

        let vault_driver = match vault_mode {
            LiveVaultMode::Worker(mut worker_cfg) => {
                if worker_cfg.executable.is_none() {
                    if let Some(ref dir) = config.install_dir {
                        let bin_name = if cfg!(windows) {
                            "keeper-vault-worker.exe"
                        } else {
                            "keeper-vault-worker"
                        };
                        let candidate = dir.join(bin_name);
                        if candidate.is_file() {
                            worker_cfg.executable = Some(candidate);
                        }
                    }
                }
                VaultDriver::Worker {
                    provider: Arc::new(VaultWorkerProvider::new()),
                    config: worker_cfg,
                }
            }
            LiveVaultMode::InProcess => VaultDriver::InProcess {
                provider: Arc::new(InProcessKdbxProvider::new()),
            },
        };

        let approvals = Arc::new(ApprovalQueue::new(
            config.approval_timeout,
            config.approval_capacity,
        ));
        let transport =
            transport_override.unwrap_or_else(|| Arc::new(DefaultTransportBackend::default()));
        let command_runner = Arc::new(SandboxCommandRunner);

        let broker = BrokerService::new(
            workspace,
            grants,
            activity,
            approvals,
            vault_driver.as_provider(),
            transport,
            command_runner,
        );

        let clipboard = Arc::new(if use_mock_clipboard {
            ClipboardDriver::new_mock(config.clipboard_ttl)
        } else {
            ClipboardDriver::new_platform(config.clipboard_ttl)
        });

        let monitor: Arc<dyn SessionLockMonitor> = match session_monitor {
            Some(m) => m,
            None => {
                #[cfg(windows)]
                {
                    Arc::new(WinSessionLockProbe)
                }
                #[cfg(not(windows))]
                {
                    Arc::new(MockSessionLockMonitor::new(SessionLockState::Unlocked))
                }
            }
        };
        let initial_locked = monitor.probe_state().is_locked();
        let mut modal_guard = ReviewModalGuard::new();
        modal_guard.set_desktop_locked(initial_locked);

        let broker_enabled = config.broker_enabled;
        let service = Self {
            config,
            broker,
            vault_driver,
            keyring,
            clipboard,
            session_monitor: monitor,
            desktop_locked: Arc::new(AtomicBool::new(initial_locked)),
            broker_enabled: AtomicBool::new(broker_enabled),
            modal_guard: Mutex::new(modal_guard),
            notice: RwLock::new(None),
            installation: RwLock::new(installation),
            last_update_advisory: RwLock::new(None),
            request_popups: AtomicBool::new(request_popups),
        };

        if initial_locked {
            service.broker.scoped().lock_state().workspace.lock_all();
        }
        Ok(service)
    }

    /// Returns the workspace configuration.
    pub fn config(&self) -> &LiveWorkspaceConfig {
        &self.config
    }

    /// Returns the underlying [`BrokerService`] for IPC routing or direct broker calls.
    pub fn broker_service(&self) -> &BrokerService {
        &self.broker
    }

    /// Returns the underlying [`ScopedBroker`].
    pub fn scoped_broker(&self) -> &ScopedBroker {
        self.broker.scoped()
    }

    /// Returns a clone of the current `installation.json` metadata.
    pub fn installation_metadata(&self) -> InstallationMetadata {
        self.installation.read().clone()
    }

    /// Evaluates upstream releases non-destructively and updates `last_checked_at` in
    /// `installation.json`.
    pub fn check_updates_non_destructive(
        &self,
        advisory: Option<&ReleaseAdvisory>,
    ) -> Result<UpdateCheckOutcome, ServiceError> {
        let current = self.installation.read().clone();
        let (updated, outcome) =
            evaluate_update_non_destructive(&current, advisory, current_epoch_secs())
                .map_err(|e| ServiceError::Validation(e.to_string()))?;
        save_installation(&self.config.data_dir, &updated)
            .map_err(|e| ServiceError::Conflict(e.to_string()))?;
        *self.installation.write() = updated;
        Ok(outcome)
    }

    /// Registers a KeePass database in `workspace.json` so it appears in the workspace and
    /// policy registry.
    pub fn register_vault(
        &self,
        id: Option<Uuid>,
        name: impl Into<String>,
        database: PathBuf,
        key_file: Option<PathBuf>,
    ) -> Result<VaultSummary, ServiceError> {
        let vault_id = id.unwrap_or_else(Uuid::new_v4);
        let reg = Registration {
            id: vault_id,
            name: name.into(),
            target: VaultTarget { database, key_file },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
        };
        let mut state = self.broker.scoped().lock_state();
        state
            .workspace
            .registry
            .upsert(reg)
            .map_err(map_policy_err)?;
        let saved = state
            .workspace
            .registry
            .get(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        Ok(build_vault_summary(
            &state.workspace,
            saved,
            self.has_saved_password(saved),
        ))
    }

    /// Returns `true` if Keeper currently owns an unexpired clipboard copy.
    pub fn has_clipboard_secret(&self) -> bool {
        self.clipboard.check();
        self.clipboard.has_active_copy()
    }

    /// Exposes the mock clipboard backend when constructed in mock/test mode.
    pub fn mock_clipboard_backend(&self) -> Option<Arc<MockClipboardBackend>> {
        self.clipboard.mock_backend()
    }

    /// Polls [`SessionLockMonitor`] and reconciles desktop/vault lock state on change.
    pub async fn sync_session_lock_from_monitor(&self) -> Result<AgentStatusDto, ServiceError> {
        let locked = self.session_monitor.probe_state().is_locked();
        if locked != self.desktop_locked.load(Ordering::SeqCst) {
            return self.set_desktop_locked(locked).await;
        }
        self.get_status().await
    }

    /// Clears the protected clipboard immediately (used by synchronous OS session-lock hooks).
    pub fn clear_clipboard_now(&self) {
        self.clipboard.clear();
    }

    fn has_saved_password(&self, reg: &Registration) -> bool {
        self.config.use_keyring && self.keyring.is_some() && reg.item.is_some()
    }

    async fn entry_has_password(&self, vault_id: Uuid, entry_id: Uuid) -> bool {
        match &self.vault_driver {
            VaultDriver::InProcess { provider } => provider
                .with_vault(vault_id, |vault| {
                    Ok(vault
                        .entry_password(entry_id)
                        .map(|pw| !pw.is_empty())
                        .unwrap_or(false))
                })
                .unwrap_or(false),
            VaultDriver::Worker { provider, .. } => match provider
                .get_secret(vault_id, entry_id, SecretPurpose::Password)
                .await
            {
                Ok(SecretPayload::Password { password, .. }) => {
                    !password.into_zeroizing().is_empty()
                }
                _ => false,
            },
        }
    }

    async fn entries_have_password(
        &self,
        vault_id: Uuid,
        entry_ids: &[Uuid],
    ) -> HashMap<Uuid, bool> {
        if entry_ids.is_empty() {
            return HashMap::new();
        }
        match &self.vault_driver {
            VaultDriver::InProcess { provider } => provider
                .with_vault(vault_id, |vault| {
                    let mut map = HashMap::with_capacity(entry_ids.len());
                    for &entry_id in entry_ids {
                        let present = vault
                            .entry_password(entry_id)
                            .map(|pw| !pw.is_empty())
                            .unwrap_or(false);
                        map.insert(entry_id, present);
                    }
                    Ok(map)
                })
                .unwrap_or_default(),
            VaultDriver::Worker { provider, .. } => {
                let mut map = HashMap::with_capacity(entry_ids.len());
                for &entry_id in entry_ids {
                    let present = match provider
                        .get_secret(vault_id, entry_id, SecretPurpose::Password)
                        .await
                    {
                        Ok(SecretPayload::Password { password, .. }) => {
                            !password.into_zeroizing().is_empty()
                        }
                        _ => false,
                    };
                    map.insert(entry_id, present);
                }
                map
            }
        }
    }

    fn copy_is_current_predicate(
        &self,
        vault_id: Uuid,
    ) -> impl Fn() -> bool + Send + Sync + 'static {
        let broker = self.broker.clone();
        let desktop_locked = Arc::clone(&self.desktop_locked);
        move || {
            !desktop_locked.load(Ordering::SeqCst)
                && broker
                    .scoped()
                    .lock_state()
                    .workspace
                    .owner_session(vault_id)
                    .is_some()
        }
    }

    fn resolve_unlock_password(
        &self,
        reg: &Registration,
        password: Option<String>,
    ) -> Result<Option<Zeroizing<String>>, ServiceError> {
        if let Some(pw) = password {
            let z = Zeroizing::new(pw);
            if !z.is_empty() {
                return Ok(Some(z));
            }
        }
        if let (Some(item_id), Some(kr)) = (reg.item.as_deref(), self.keyring.as_ref()) {
            if let Ok(saved) = kr.retrieve(item_id) {
                if !saved.is_empty() {
                    return Ok(Some(saved));
                }
            }
        }
        if reg.target.key_file.is_some() {
            return Ok(None);
        }
        Err(ServiceError::Validation(
            "Enter the vault password to unlock.".to_owned(),
        ))
    }

    fn persist_unlocked_vault(
        &self,
        vault_id: Uuid,
        fingerprint: &str,
        snapshot: OwnerSnapshot,
        password_to_remember: Option<Zeroizing<String>>,
    ) -> Result<VaultSummary, ServiceError> {
        let mut state = self.broker.scoped().lock_state();
        let mut updated_reg = state
            .workspace
            .registry
            .get(vault_id)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;

        if let (Some(pw), Some(kr)) = (password_to_remember, self.keyring.as_ref()) {
            let item_id = updated_reg
                .item
                .clone()
                .unwrap_or_else(|| format!("vault-{}", vault_id));
            state
                .workspace
                .registry
                .journal_keyring_item(&item_id)
                .map_err(map_policy_err)?;
            if let Err(err) = kr.remember(&item_id, pw.as_str()) {
                return Err(ServiceError::Conflict(scrub_msg(
                    &format!("Could not store vault credential in keyring: {err}"),
                    &[pw.as_str()],
                )));
            }
            let retire_old = updated_reg.item.clone();
            updated_reg.item = Some(item_id.clone());
            state
                .workspace
                .registry
                .commit_registration_with_keyring(
                    updated_reg,
                    Some(&item_id),
                    retire_old.as_deref(),
                )
                .map_err(map_policy_err)?;
        }

        if !fingerprint.is_empty() {
            state
                .workspace
                .registry
                .on_unlock_fingerprint_changed(vault_id, fingerprint)
                .map_err(map_policy_err)?;
        }

        drop(state);
        self.broker.scoped().sync_unlocked_vault(vault_id, snapshot);

        let state = self.broker.scoped().lock_state();
        let reg = state
            .workspace
            .registry
            .get(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        let summary = build_vault_summary(&state.workspace, reg, self.has_saved_password(reg));
        *self.notice.write() = None;
        Ok(summary)
    }

    /// Synchronizes an unlocked vault snapshot after an owner-initiated edit WITHOUT treating
    /// the fingerprint change as an external vault rewrite (which would rotate the vault-wide
    /// `credential_epoch` and invalidate unrelated agent grants).
    fn sync_owner_edit_snapshot(
        &self,
        vault_id: Uuid,
        fingerprint: &str,
        snapshot: OwnerSnapshot,
    ) -> Result<(), ServiceError> {
        {
            let mut state = self.broker.scoped().lock_state();
            if let Some(existing) = state.workspace.registry.get(vault_id).cloned() {
                if !fingerprint.is_empty() && existing.fingerprint.as_deref() != Some(fingerprint) {
                    let mut updated = existing;
                    updated.fingerprint = Some(fingerprint.to_owned());
                    state
                        .workspace
                        .registry
                        .upsert(updated)
                        .map_err(map_policy_err)?;
                }
            }
        }
        self.broker.scoped().sync_unlocked_vault(vault_id, snapshot);
        Ok(())
    }

    fn collect_pending_reviews_locked(
        &self,
        state: &mut BrokerState,
    ) -> Result<Vec<PendingReviewItem>, ServiceError> {
        let now_secs = current_epoch_secs();
        let now_ms = current_epoch_ms();
        let now_f64 = now_unix_secs();
        let grants_snapshot = state
            .grants
            .rows(&state.workspace, &state.activity, now_f64)
            .map_err(map_policy_err)?;
        self.collect_pending_reviews_from_grants(state, &grants_snapshot, now_secs, now_ms, now_f64)
    }

    fn collect_pending_reviews_from_grants(
        &self,
        state: &BrokerState,
        grants_snapshot: &[Grant],
        now_secs: i64,
        now_ms: i64,
        now_f64: f64,
    ) -> Result<Vec<PendingReviewItem>, ServiceError> {
        let paused = state.workspace.paused;
        let can_resume = self.broker_enabled.load(Ordering::SeqCst);
        let all_locked_vaults = locked_vault_names(&state.workspace);

        let mut items = Vec::new();
        for grant in grants_snapshot {
            if grant.status == PolicyGrantStatus::Pending {
                items.push(build_access_review_item(
                    grant,
                    None,
                    &state.workspace,
                    &state.grants,
                    paused,
                    can_resume,
                    &all_locked_vaults,
                ));
            } else if grant.status == PolicyGrantStatus::Active {
                if let Some(ch) = grant.pending_change() {
                    items.push(build_access_review_item(
                        grant,
                        Some(ch),
                        &state.workspace,
                        &state.grants,
                        paused,
                        can_resume,
                        &all_locked_vaults,
                    ));
                }
            }

            if matches!(
                grant.status,
                PolicyGrantStatus::Active | PolicyGrantStatus::Disabled
            ) {
                if let Some(ext) = grant.pending_extension() {
                    items.push(build_extension_review_item(
                        grant, ext, paused, can_resume, now_secs, now_f64,
                    ));
                }
            }
        }

        let edit_records =
            EditPolicy::rows(&state.workspace, &state.grants, &state.activity, now_f64)
                .map_err(map_policy_err)?;
        for rec in edit_records {
            if rec.status == "pending" {
                items.push(build_edit_review_item(
                    &rec,
                    &state.workspace,
                    &state.activity,
                    paused,
                    can_resume,
                ));
            }
        }

        for ticket in self.broker.scoped().approvals().pending() {
            items.push(build_usage_review_item(
                &ticket, paused, can_resume, now_secs, now_ms,
            ));
        }

        items.sort_by(|a, b| {
            b.requested_at
                .cmp(&a.requested_at)
                .then_with(|| a.request_id.cmp(&b.request_id))
        });
        Ok(items)
    }

    fn compute_status_from_state(
        &self,
        state: &mut BrokerState,
    ) -> Result<AgentStatusDto, ServiceError> {
        self.clipboard.check();
        let now_secs = current_epoch_secs();
        let now_ms = current_epoch_ms();
        let now_f64 = now_unix_secs();
        let grants = state
            .grants
            .rows(&state.workspace, &state.activity, now_f64)
            .map_err(map_policy_err)?;
        let active_token_count = grants
            .iter()
            .filter(|g| GrantStore::is_active(Some(g), now_f64))
            .count();
        let total_vault_count = state.workspace.registry.registrations().len();
        let unlocked_vault_count = state
            .workspace
            .registry
            .registrations()
            .iter()
            .filter(|reg| state.workspace.owner_session(reg.id).is_some())
            .count();
        let pending_count = self
            .collect_pending_reviews_from_grants(state, &grants, now_secs, now_ms, now_f64)?
            .len();
        let paused = state.workspace.paused;
        let base_desc = if paused {
            "Agent access paused"
        } else {
            "Agent access active"
        };
        let tray_tooltip = if pending_count > 0 {
            format!("Keeper — {base_desc} · {pending_count} pending")
        } else {
            format!("Keeper — {base_desc}")
        };

        Ok(AgentStatusDto {
            agent_paused: paused,
            broker_enabled: self.broker_enabled.load(Ordering::SeqCst),
            desktop_locked: self.desktop_locked.load(Ordering::SeqCst),
            auto_approve_enabled: !state.workspace.settings.review_usage,
            pending_count,
            active_token_count,
            unlocked_vault_count,
            total_vault_count,
            clipboard_clear_in_secs: self.clipboard.remaining_secs(),
            notice: self.notice.read().clone(),
            tray_tooltip,
        })
    }

    fn current_settings_dto(&self, state: &BrokerState) -> AccessSettingsDto {
        let s = &state.workspace.settings;
        let setup_bundle =
            build_windows_client_setup(self.config.install_dir.as_deref(), None, None);
        let mut dto = AccessSettingsDto {
            request_popups: self.request_popups.load(Ordering::SeqCst),
            agent_paused: state.workspace.paused,
            review_usage: s.review_usage,
            review_actions: s.review_actions.iter().cloned().collect(),
            review_results: s.review_results,
            auto_approve_guest_actions: s.auto_approve_guest_actions.iter().cloned().collect(),
            auto_approve_scoped_actions: s.auto_approve_scoped_actions.iter().cloned().collect(),
            token_auto_approval_acknowledged: s.token_auto_approval_acknowledged,
            auto_approve_tokens: s.auto_approve_tokens,
            auto_approve_token_changes: s.auto_approve_token_changes,
            auto_approve_token_extensions: s.auto_approve_token_extensions,
            auto_approve_extended_lifespans: s.auto_approve_extended_lifespans,
            auto_approve_token_credential_uses: s.auto_approve_token_credential_uses,
            auto_approve_token_rotations: s.auto_approve_token_rotations,
            auto_approve_released_entry_restores: s.auto_approve_released_entry_restores,
            auto_approve_expanded_scoped_actions: s.auto_approve_expanded_scoped_actions,
            auto_approve_unscoped_edits: s.auto_approve_unscoped_edits,
            token_lifespan_days: clamp_u32_to_u16(s.token_lifespan_days),
            retention_days: clamp_u32_to_u16(s.retention_days),
            start_unlocked: s.start_unlocked,
            unlock_on_desktop_unlock: s.unlock_on_desktop_unlock,
            resume_on_desktop_unlock: s.resume_on_desktop_unlock,
            action_options: Vec::new(),
            guest_options: Vec::new(),
            scoped_options: Vec::new(),
            token_danger_options: Vec::new(),
            skill_path: setup_bundle.paths.skill_path,
            mcp_command: setup_bundle.paths.keeper_connect_exe,
            mcp_json_snippet: setup_bundle.mcp_json_snippet,
            codex_toml_snippet: setup_bundle.codex_toml_snippet,
            vscode_mcp_json_snippet: setup_bundle.vscode_mcp_json_snippet,
            agent_clients: setup_bundle.clients,
        };
        sync_option_metadata(&mut dto);
        dto
    }

    async fn ensure_unlocked_snapshot(
        &self,
        vault_id: &str,
    ) -> Result<(Uuid, OwnerSnapshot), ServiceError> {
        let uuid = parse_uuid(vault_id, "Vault")?;
        let is_locked = {
            let state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
            state.workspace.owner_session(uuid).is_none()
        };
        if is_locked {
            return Err(ServiceError::Locked(vault_id.to_owned()));
        }
        let snap = self
            .broker
            .scoped()
            .vault_provider()
            .owner_snapshot(uuid)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;
        Ok((uuid, snap))
    }

    fn build_grant_row_from_state(
        &self,
        state: &BrokerState,
        grant: &Grant,
        now_secs: i64,
        now_f64: f64,
    ) -> GrantRow {
        let mut any_cred_changed = false;
        let scopes: Vec<ScopeRow> = grant
            .scope
            .iter()
            .enumerate()
            .map(|(idx, scope)| {
                let cred_changed = scope_credential_changed(&state.workspace, grant, scope);
                if cred_changed {
                    any_cred_changed = true;
                }
                ScopeRow {
                    id: format!(
                        "{}:{}:{}",
                        grant.id,
                        idx,
                        scope.entry.or(scope.group).unwrap_or(scope.vault)
                    ),
                    vault_id: scope.vault.to_string(),
                    vault_name: vault_display_name(&state.workspace, scope.vault),
                    vault_locked: state.workspace.owner_session(scope.vault).is_none(),
                    target_kind: if scope.group.is_some() {
                        "group".to_owned()
                    } else {
                        "entry".to_owned()
                    },
                    target_id: scope
                        .entry
                        .or(scope.group)
                        .unwrap_or(scope.vault)
                        .to_string(),
                    resource_path: resolve_scope_path(&state.workspace, scope),
                    permissions: format_scope_permissions(scope),
                    uses: scope.uses.iter().map(|u| u.as_str().to_owned()).collect(),
                    origins: scope.origins.clone(),
                    edits: scope.edits.iter().map(|e| e.as_str().to_owned()).collect(),
                    credential_changed: cred_changed,
                }
            })
            .collect();

        if !any_cred_changed && state.grants.is_stale(&state.workspace, grant, now_f64) {
            any_cred_changed = true;
        }

        let status = map_policy_grant_status(grant.status);
        let (pending_review_id, pending_review_kind) = if grant.status == PolicyGrantStatus::Pending
        {
            (
                Some(format!("grant:{}", grant.id)),
                Some(ReviewKind::AccessRequest),
            )
        } else if let Some(ch) = grant.pending_change() {
            (
                Some(format!("change:{}:{}", grant.id, ch.id)),
                Some(ReviewKind::PermissionChange),
            )
        } else if let Some(ext) = grant.pending_extension() {
            (
                Some(format!("extension:{}:{}", grant.id, ext.id)),
                Some(ReviewKind::ExtensionRequest),
            )
        } else {
            (None, None)
        };

        let display_status = match status {
            GrantStatus::Pending => "Pending".to_owned(),
            GrantStatus::Active => {
                if grant.pending_change().is_some() {
                    "Permission Change Pending".to_owned()
                } else if grant.pending_extension().is_some() {
                    "Extension Pending".to_owned()
                } else if any_cred_changed {
                    "Credential Changed".to_owned()
                } else if grant.workflow.is_some() {
                    "Workflow Only".to_owned()
                } else {
                    "Active".to_owned()
                }
            }
            GrantStatus::Disabled => {
                if grant.pending_extension().is_some() {
                    "Extension Pending".to_owned()
                } else {
                    "Disabled".to_owned()
                }
            }
            GrantStatus::Expired => "Expired".to_owned(),
            GrantStatus::Removed => "Removed".to_owned(),
            GrantStatus::Denied => "Denied".to_owned(),
        };

        let expires_at = grant.expires_at.map(|ts| ts.round() as i64);
        let (lifespan_label, expiring_soon) = format_lifespan(expires_at, now_secs);

        GrantRow {
            id: grant.id.to_string(),
            status,
            display_status,
            identity: grant.identity.clone(),
            project: grant.project.clone(),
            model: grant.context.model.clone(),
            chat: grant.context.chat.clone(),
            requested_at: grant.requested.round() as i64,
            last_used_at: grant.last_used.map(|ts| ts.round() as i64),
            expires_at,
            lifespan_label,
            expiring_soon,
            credential_changed: any_cred_changed,
            workflow_name: grant.workflow.as_ref().map(|(_, name)| name.clone()),
            can_extend: matches!(status, GrantStatus::Active | GrantStatus::Disabled),
            pending_review_id,
            pending_review_kind,
            scopes,
        }
    }
}

#[async_trait]
impl WorkspaceService for LiveWorkspaceService {
    async fn get_status(&self) -> Result<AgentStatusDto, ServiceError> {
        let mut state = self.broker.scoped().lock_state();
        self.compute_status_from_state(&mut state)
    }

    async fn list_vaults(&self) -> Result<Vec<VaultSummary>, ServiceError> {
        let state = self.broker.scoped().lock_state();
        let summaries = state
            .workspace
            .registry
            .registrations()
            .iter()
            .map(|reg| build_vault_summary(&state.workspace, reg, self.has_saved_password(reg)))
            .collect();
        Ok(summaries)
    }

    async fn list_groups(&self, vault_id: &str) -> Result<Vec<GroupNode>, ServiceError> {
        let uuid = parse_uuid(vault_id, "Vault")?;
        let is_locked = {
            let state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
            state.workspace.owner_session(uuid).is_none()
        };
        if is_locked {
            return Ok(Vec::new());
        }
        let (_, snap) = self.ensure_unlocked_snapshot(vault_id).await?;
        let Some(root) = snap.group_tree() else {
            return Ok(Vec::new());
        };
        // Expose top-level folders directly beneath the vault instead of wrapping them inside
        // a redundant "Root" folder node.
        let mut top_level = Vec::with_capacity(root.groups.len());
        for child in &root.groups {
            let mut path = Vec::new();
            let mut node = convert_group_tree_node(vault_id, child, &mut path);
            node.parent_id = None;
            top_level.push(node);
        }
        Ok(top_level)
    }

    async fn list_entries(
        &self,
        vault_id: &str,
        group_id: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<EntryRow>, ServiceError> {
        let uuid = parse_uuid(vault_id, "Vault")?;
        let is_locked = {
            let state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
            state.workspace.owner_session(uuid).is_none()
        };
        if is_locked {
            return Ok(Vec::new());
        }
        let (vault_uuid, snap) = self.ensure_unlocked_snapshot(vault_id).await?;
        let needle = query.unwrap_or("").trim().to_ascii_lowercase();
        let filtered: Vec<_> = snap
            .entries
            .into_iter()
            .filter(|e| match group_id {
                Some(gid) if !gid.is_empty() => e.group_id.to_string() == gid,
                _ => true,
            })
            .filter(|e| {
                if needle.is_empty() {
                    return true;
                }
                let folder = e.group_path.join(" / ");
                e.title.to_ascii_lowercase().contains(&needle)
                    || e.username.to_ascii_lowercase().contains(&needle)
                    || e.url.to_ascii_lowercase().contains(&needle)
                    || folder.to_ascii_lowercase().contains(&needle)
            })
            .collect();
        let entry_ids: Vec<Uuid> = filtered.iter().map(|e| e.id).collect();
        let pw_presence = self.entries_have_password(vault_uuid, &entry_ids).await;
        let rows = filtered
            .into_iter()
            .map(|e| {
                let has_password = pw_presence.get(&e.id).copied().unwrap_or(false);
                EntryRow {
                    id: e.id.to_string(),
                    vault_id: vault_id.to_owned(),
                    group_id: e.group_id.to_string(),
                    group_path: e.group_path,
                    title: e.title,
                    username: e.username,
                    url: e.url,
                    created_at: e.created,
                    modified_at: e.modified,
                    has_password,
                    has_totp: e.has_totp,
                }
            })
            .collect();
        Ok(rows)
    }

    async fn get_entry_detail(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<EntryDetail, ServiceError> {
        let (vault_uuid, snap) = self.ensure_unlocked_snapshot(vault_id).await?;
        let entry_uuid = parse_uuid(entry_id, "Entry")?;
        let entry = snap
            .entries
            .into_iter()
            .find(|e| e.id == entry_uuid)
            .ok_or_else(|| ServiceError::NotFound(format!("Entry {entry_id}")))?;

        let totp_remaining_seconds = if entry.has_totp {
            let period = entry
                .totp_settings
                .as_ref()
                .map(|s| s.period.max(1))
                .unwrap_or(30);
            let now = current_epoch_secs().max(0) as u32;
            Some(period - (now % period))
        } else {
            None
        };

        let has_password = self.entry_has_password(vault_uuid, entry_uuid).await;
        let actions = {
            let state = self.broker.scoped().lock_state();
            collect_entry_actions(&state.workspace, vault_uuid, entry_uuid)
        };

        Ok(EntryDetail {
            id: entry.id.to_string(),
            vault_id: vault_id.to_owned(),
            group_id: entry.group_id.to_string(),
            group_path: entry.group_path,
            title: entry.title,
            username: entry.username,
            url: entry.url,
            notes: entry.notes,
            created_at: entry.created,
            modified_at: entry.modified,
            has_password,
            has_totp: entry.has_totp,
            totp_remaining_seconds,
            custom_attribute_keys: entry.custom_attribute_keys,
            attachments: entry.attachments.into_iter().map(|a| a.name).collect(),
            actions,
        })
    }

    async fn copy_entry_password(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<ClipboardCopyReceipt, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        let entry_uuid = parse_uuid(entry_id, "Entry")?;
        {
            let state = self.broker.scoped().lock_state();
            let Some(reg) = state.workspace.registry.get(vault_uuid) else {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            };
            if state.workspace.owner_session(vault_uuid).is_none() {
                return Err(ServiceError::Locked(reg.name.clone()));
            }
        }

        let payload = self
            .broker
            .scoped()
            .vault_provider()
            .get_secret(vault_uuid, entry_uuid, SecretPurpose::Password)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;

        let secret = match payload {
            SecretPayload::Password { password, .. } => password.into_zeroizing(),
            _ => {
                return Err(ServiceError::Conflict(
                    "Unexpected secret payload returned for password copy.".into(),
                ));
            }
        };
        if secret.is_empty() {
            return Err(ServiceError::Validation(
                "This entry has no password.".into(),
            ));
        }

        let predicate = self.copy_is_current_predicate(vault_uuid);
        let copied = self.clipboard.copy(secret.as_str(), predicate)?;
        drop(secret);
        if !copied {
            return Err(ServiceError::Conflict(
                "Failed to place password on protected clipboard.".into(),
            ));
        }
        *self.notice.write() = Some(
            "Password copied to secure clipboard (excluded from Windows Clipboard History)."
                .to_owned(),
        );
        let ttl = self.config.clipboard_ttl.as_secs();
        Ok(ClipboardCopyReceipt {
            vault_id: vault_id.to_owned(),
            entry_id: entry_id.to_owned(),
            kind: "password".to_owned(),
            ttl_seconds: ttl,
            message: format!("Password copied. Auto-clears in {ttl}s."),
        })
    }

    async fn copy_entry_totp(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<ClipboardCopyReceipt, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        let entry_uuid = parse_uuid(entry_id, "Entry")?;
        {
            let state = self.broker.scoped().lock_state();
            let Some(reg) = state.workspace.registry.get(vault_uuid) else {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            };
            if state.workspace.owner_session(vault_uuid).is_none() {
                return Err(ServiceError::Locked(reg.name.clone()));
            }
        }

        let payload = self
            .broker
            .scoped()
            .vault_provider()
            .get_secret(vault_uuid, entry_uuid, SecretPurpose::Totp)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;

        let (totp_secret, settings) = match payload {
            SecretPayload::Totp {
                totp_secret,
                settings,
            } => (totp_secret.into_zeroizing(), settings),
            _ => {
                return Err(ServiceError::Conflict(
                    "Unexpected secret payload returned for TOTP copy.".into(),
                ));
            }
        };

        let code = compute_totp_code(&totp_secret, settings.as_ref())?;
        drop(totp_secret);

        let predicate = self.copy_is_current_predicate(vault_uuid);
        let copied = self.clipboard.copy(code.as_str(), predicate)?;
        drop(code);
        if !copied {
            return Err(ServiceError::Conflict(
                "Failed to place TOTP code on protected clipboard.".into(),
            ));
        }

        *self.notice.write() = Some("TOTP code copied to secure clipboard.".to_owned());
        let ttl = self.config.clipboard_ttl.as_secs();
        Ok(ClipboardCopyReceipt {
            vault_id: vault_id.to_owned(),
            entry_id: entry_id.to_owned(),
            kind: "totp".to_owned(),
            ttl_seconds: ttl,
            message: format!("TOTP code copied. Auto-clears in {ttl}s."),
        })
    }

    async fn unlock_vault(
        &self,
        vault_id: &str,
        password: Option<String>,
        remember: bool,
    ) -> Result<VaultSummary, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        let (reg, pw) = {
            let state = self.broker.scoped().lock_state();
            let reg = state
                .workspace
                .registry
                .get(vault_uuid)
                .cloned()
                .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
            let pw = self.resolve_unlock_password(&reg, password)?;
            (reg, pw)
        };

        let forbidden: Vec<String> = pw.iter().map(|z| z.as_str().to_owned()).collect();
        let forbidden_refs: Vec<&str> = forbidden.iter().map(String::as_str).collect();

        let (fp, snapshot) = match &self.vault_driver {
            VaultDriver::InProcess { provider } => {
                let db_path = reg.target.database.clone();
                let kf_path = reg.target.key_file.clone();
                let pw_for_open = pw.clone();
                let vault = tokio::task::spawn_blocking(move || {
                    KdbxVault::open_with_optional_key(
                        &db_path,
                        pw_for_open,
                        kf_path.as_deref(),
                        true,
                    )
                })
                .await
                .map_err(|e| ServiceError::Conflict(scrub_msg(&e.to_string(), &forbidden_refs)))?
                .map_err(|e| map_vault_err(&e, &forbidden_refs))?;

                let fp = vault.fingerprint().to_owned();
                let snapshot = vault.owner_snapshot();
                provider.insert_vault(vault_uuid, vault);
                (fp, snapshot)
            }
            VaultDriver::Worker { provider, config } => {
                let client = VaultWorkerClient::spawn(config.clone())
                    .await
                    .map_err(|e| map_vault_err(&e, &forbidden_refs))?;
                let info = client
                    .unlock(
                        &reg.target.database,
                        pw.clone(),
                        reg.target.key_file.as_deref(),
                        true,
                    )
                    .await
                    .map_err(|e| map_vault_err(&e, &forbidden_refs))?;
                let snapshot = client
                    .snapshot()
                    .await
                    .map_err(|e| map_vault_err(&e, &forbidden_refs))?;
                provider.insert_worker(vault_uuid, client);
                (info.fingerprint, snapshot)
            }
        };

        let pw_to_save = if remember { pw } else { None };
        self.persist_unlocked_vault(vault_uuid, &fp, snapshot, pw_to_save)
    }

    async fn lock_vault(&self, vault_id: &str) -> Result<VaultSummary, ServiceError> {
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        {
            let state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(vault_uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
        }
        self.broker
            .scoped()
            .lock_vault(vault_uuid)
            .await
            .map_err(|e| ServiceError::Conflict(scrub_msg(&e.to_string(), &[])))?;
        self.clipboard.clear();

        let state = self.broker.scoped().lock_state();
        let reg = state
            .workspace
            .registry
            .get(vault_uuid)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        Ok(build_vault_summary(
            &state.workspace,
            reg,
            self.has_saved_password(reg),
        ))
    }

    async fn forget_saved_password(&self, vault_id: &str) -> Result<VaultSummary, ServiceError> {
        let uuid = parse_uuid(vault_id, "Vault")?;
        let mut state = self.broker.scoped().lock_state();
        if state.workspace.registry.get(uuid).is_none() {
            return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
        }
        if let Some(ref kr) = self.keyring {
            let kr_ref = Arc::clone(kr);
            state
                .workspace
                .registry
                .forget_keyring_item(uuid, |item_id| {
                    kr_ref
                        .remove(item_id)
                        .map_err(|e| PolicyError::Keyring(e.to_string()))
                })
                .map_err(map_policy_err)?;
        } else {
            state
                .workspace
                .registry
                .forget_keyring_item(uuid, |_| Ok(()))
                .map_err(map_policy_err)?;
        }
        let reg = state
            .workspace
            .registry
            .get(uuid)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        Ok(build_vault_summary(
            &state.workspace,
            reg,
            self.has_saved_password(reg),
        ))
    }

    async fn lock_all_vaults(&self) -> Result<(), ServiceError> {
        let vault_ids: Vec<Uuid> = {
            let state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .registrations()
                .iter()
                .map(|r| r.id)
                .collect()
        };
        let provider = self.broker.scoped().vault_provider();
        for vid in vault_ids {
            let _ = provider.lock_vault(vid).await;
        }
        self.broker.scoped().lock_state().workspace.lock_all();
        self.broker.scoped().notify_state_changed();
        self.clipboard.clear();
        Ok(())
    }

    async fn unlock_all_vaults(&self) -> Result<Vec<VaultSummary>, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let candidates: Vec<(String, bool)> = {
            let state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .registrations()
                .iter()
                .filter(|r| state.workspace.owner_session(r.id).is_none())
                .map(|r| (r.id.to_string(), self.has_saved_password(r)))
                .collect()
        };
        for (vid, has_saved) in candidates {
            if has_saved {
                let _ = self.unlock_vault(&vid, None, false).await;
            }
        }
        self.list_vaults().await
    }

    async fn add_vault(
        &self,
        name: Option<String>,
        database_path: String,
        key_file_path: Option<String>,
    ) -> Result<VaultSummary, ServiceError> {
        let trimmed_db = database_path.trim();
        if trimmed_db.is_empty() {
            return Err(ServiceError::Validation(
                "Choose a KeePass database file (.kdbx).".into(),
            ));
        }
        let db_path = PathBuf::from(trimmed_db);
        if !db_path.is_file() {
            return Err(ServiceError::Validation(format!(
                "Database file not found: {}",
                db_path.display()
            )));
        }

        let kf_path = key_file_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        if let Some(ref kf) = kf_path {
            if !kf.is_file() {
                return Err(ServiceError::Validation(format!(
                    "Key file not found: {}",
                    kf.display()
                )));
            }
        }

        let candidate_canon = std::fs::canonicalize(&db_path).ok();
        {
            let state = self.broker.scoped().lock_state();
            for existing in state.workspace.registry.registrations() {
                let is_dup = match (
                    &candidate_canon,
                    std::fs::canonicalize(&existing.target.database).ok(),
                ) {
                    (Some(a), Some(b)) => a == &b,
                    _ => {
                        #[cfg(windows)]
                        {
                            existing
                                .target
                                .database
                                .to_string_lossy()
                                .eq_ignore_ascii_case(&db_path.to_string_lossy())
                        }
                        #[cfg(not(windows))]
                        {
                            existing.target.database == db_path
                        }
                    }
                };
                if is_dup {
                    return Err(ServiceError::Conflict(
                        "This KeePass database is already registered.".into(),
                    ));
                }
            }
        }

        let display_name = name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                db_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Vault")
                    .to_owned()
            });

        self.register_vault(None, display_name, db_path, kf_path)
    }

    async fn remove_vault(&self, vault_id: &str) -> Result<(), ServiceError> {
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        {
            let state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(vault_uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
        }

        self.broker
            .scoped()
            .lock_vault(vault_uuid)
            .await
            .map_err(|e| ServiceError::Conflict(scrub_msg(&e.to_string(), &[])))?;
        self.clipboard.clear();

        let mut state = self.broker.scoped().lock_state();
        let removed = if let Some(ref kr) = self.keyring {
            let kr_ref = Arc::clone(kr);
            state
                .workspace
                .registry
                .remove(vault_uuid, |item_id| {
                    kr_ref
                        .remove(item_id)
                        .map_err(|e| PolicyError::Keyring(e.to_string()))
                })
                .map_err(map_policy_err)?
        } else {
            state
                .workspace
                .registry
                .remove(vault_uuid, |_| Ok(()))
                .map_err(map_policy_err)?
        };
        if removed.is_none() {
            return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
        }
        state.workspace.lock(vault_uuid);
        Ok(())
    }

    async fn create_entry(&self, input: CreateEntryInput) -> Result<EntryDetail, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let title = input.title.trim().to_owned();
        if title.is_empty() {
            return Err(ServiceError::Validation("Entry title is required.".into()));
        }
        let (vault_uuid, snap) = self.ensure_unlocked_snapshot(&input.vault_id).await?;
        let group_uuid = if input.group_id.trim().is_empty() {
            snap.root_group_id
        } else {
            parse_uuid(&input.group_id, "Group")?
        };

        let password = input
            .password
            .as_ref()
            .filter(|p| !p.as_str().is_empty())
            .map(|p| SecretText::new(p.as_str().to_owned()));
        let forbidden: Vec<String> = input
            .password
            .as_ref()
            .map(|p| vec![p.as_str().to_owned()])
            .unwrap_or_default();
        let forbidden_refs: Vec<&str> = forbidden.iter().map(String::as_str).collect();

        let spec = VaultEditSpec::CreateEntry {
            parent_id: group_uuid,
            title,
            username: input.username,
            url: input.url,
            notes: if input.notes.is_empty() {
                None
            } else {
                Some(input.notes)
            },
            password,
            generate_password: input.generate_password,
        };
        let outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(vault_uuid, &spec)
            .await
            .map_err(|e| map_vault_err(&e, &forbidden_refs))?;

        let new_entry_id = outcome.id.to_string();
        self.sync_owner_edit_snapshot(vault_uuid, &outcome.fingerprint, outcome.snapshot)?;
        self.get_entry_detail(&input.vault_id, &new_entry_id).await
    }

    async fn update_entry(&self, input: UpdateEntryInput) -> Result<EntryDetail, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let (vault_uuid, snap) = self.ensure_unlocked_snapshot(&input.vault_id).await?;
        let entry_uuid = parse_uuid(&input.entry_id, "Entry")?;
        let existing = snap
            .entries
            .iter()
            .find(|e| e.id == entry_uuid)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(format!("Entry {}", input.entry_id)))?;

        if let Some(ref title) = input.title {
            if title.trim().is_empty() {
                return Err(ServiceError::Validation("Entry title is required.".into()));
            }
        }

        // Validate destination group BEFORE committing field edits so an invalid group cannot
        // leave a partial commit.
        let validated_target_group = if let Some(ref target_gid) = input.group_id {
            let target_group_uuid = parse_uuid(target_gid, "Group")?;
            if !snap.groups.iter().any(|g| g.id == target_group_uuid) {
                return Err(ServiceError::NotFound(format!("Group {target_gid}")));
            }
            Some(target_group_uuid)
        } else {
            None
        };

        let password = input
            .password
            .as_ref()
            .filter(|p| !p.as_str().is_empty())
            .map(|p| SecretText::new(p.as_str().to_owned()));
        let forbidden: Vec<String> = input
            .password
            .as_ref()
            .map(|p| vec![p.as_str().to_owned()])
            .unwrap_or_default();
        let forbidden_refs: Vec<&str> = forbidden.iter().map(String::as_str).collect();

        let password_changed = input.generate_password || password.is_some();
        let username_changed = input
            .username
            .as_deref()
            .is_some_and(|u| u != existing.username);

        // Invalidate saved bindings and `credential_revision` BEFORE publishing the KDBX edit
        // (matching Linux `workspace.py:344-411`) so a concurrent workflow/broker dispatch can
        // never read newly written credentials under a previously approved revision.
        if password_changed || username_changed {
            let new_username = input.username.as_deref().unwrap_or(&existing.username);
            let mut state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .invalidate_entry_credentials(
                    vault_uuid,
                    entry_uuid,
                    &existing.username,
                    new_username,
                    password_changed,
                    input.generate_password,
                )
                .map_err(|e| {
                    ServiceError::Conflict(format!("Failed to invalidate entry credentials: {e}"))
                })?;
        }

        let update_spec = VaultEditSpec::UpdateEntry {
            entry_id: entry_uuid,
            title: input.title.map(|t| t.trim().to_owned()),
            username: input.username.clone(),
            url: input.url,
            notes: input.notes,
            password,
            generate_password: input.generate_password,
        };
        let mut outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(vault_uuid, &update_spec)
            .await
            .map_err(|e| map_vault_err(&e, &forbidden_refs))?;

        if let Some(target_group_uuid) = validated_target_group {
            if target_group_uuid != existing.group_id {
                let move_spec = VaultEditSpec::MoveEntry {
                    entry_id: entry_uuid,
                    parent_id: target_group_uuid,
                };
                outcome = self
                    .vault_driver
                    .as_provider()
                    .apply_owner_edit(vault_uuid, &move_spec)
                    .await
                    .map_err(|e| map_vault_err(&e, &forbidden_refs))?;
            }
        }

        self.sync_owner_edit_snapshot(vault_uuid, &outcome.fingerprint, outcome.snapshot)?;
        self.get_entry_detail(&input.vault_id, &input.entry_id)
            .await
    }

    async fn delete_entry(&self, vault_id: &str, entry_id: &str) -> Result<(), ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let (vault_uuid, snap) = self.ensure_unlocked_snapshot(vault_id).await?;
        let entry_uuid = parse_uuid(entry_id, "Entry")?;
        if let Some(existing) = snap.entries.iter().find(|e| e.id == entry_uuid) {
            let mut state = self.broker.scoped().lock_state();
            let _ = state.workspace.registry.invalidate_entry_credentials(
                vault_uuid,
                entry_uuid,
                &existing.username,
                "",
                true,
                false,
            );
        }
        let spec = VaultEditSpec::DeleteEntry {
            entry_id: entry_uuid,
        };
        let outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(vault_uuid, &spec)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;
        self.sync_owner_edit_snapshot(vault_uuid, &outcome.fingerprint, outcome.snapshot)?;
        Ok(())
    }

    async fn create_group(&self, input: CreateGroupInput) -> Result<GroupNode, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let name = input.name.trim().to_owned();
        if name.is_empty() {
            return Err(ServiceError::Validation("Folder name is required.".into()));
        }
        let (vault_uuid, _snap) = self.ensure_unlocked_snapshot(&input.vault_id).await?;
        let parent_uuid = match input.parent_id.as_deref() {
            Some(pid) if !pid.trim().is_empty() => Some(parse_uuid(pid, "Group")?),
            _ => None,
        };
        let spec = VaultEditSpec::CreateGroup {
            parent_id: parent_uuid,
            name,
        };
        let outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(vault_uuid, &spec)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;
        let created_id = outcome.id.to_string();
        self.sync_owner_edit_snapshot(vault_uuid, &outcome.fingerprint, outcome.snapshot)?;

        let groups = self.list_groups(&input.vault_id).await?;
        find_group_node_by_id(&groups, &created_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Group {created_id}")))
    }

    async fn delete_group(&self, vault_id: &str, group_id: &str) -> Result<(), ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let (vault_uuid, _snap) = self.ensure_unlocked_snapshot(vault_id).await?;
        let group_uuid = parse_uuid(group_id, "Group")?;
        let spec = VaultEditSpec::DeleteGroup {
            group_id: group_uuid,
        };
        let outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(vault_uuid, &spec)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;
        self.sync_owner_edit_snapshot(vault_uuid, &outcome.fingerprint, outcome.snapshot)?;
        Ok(())
    }

    async fn check_for_updates(&self) -> Result<UpdateCheckOutcome, ServiceError> {
        match fetch_latest_release_advisory(DEFAULT_RELEASES_API_URL).await {
            Ok(advisory) => {
                let outcome = self.check_updates_non_destructive(Some(&advisory))?;
                *self.last_update_advisory.write() = Some(advisory);
                Ok(outcome)
            }
            Err(UpdateError::NoReleasesYet) => {
                *self.last_update_advisory.write() = None;
                let current_version = env!("CARGO_PKG_VERSION").to_owned();
                Ok(UpdateCheckOutcome {
                    current_version: current_version.clone(),
                    latest_version: None,
                    status: UpdateStatus::UpToDate,
                    repository_url: DEFAULT_UPSTREAM_REPO.to_owned(),
                    release_url: DEFAULT_RELEASE_FEED_URL.to_owned(),
                    checked_at: current_epoch_secs(),
                    non_destructive: true,
                    notes: format!(
                        "No published GitHub release exists yet for KeeperWindows. You are running v{current_version}."
                    ),
                    msi_download_url: None,
                    msi_sha256: None,
                })
            }
            Err(e) => Err(ServiceError::Conflict(e.to_string())),
        }
    }

    async fn apply_update(
        &self,
        download_url: String,
        expected_sha256: Option<String>,
    ) -> Result<UpdateApplyOutcome, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        // Always source the authoritative download URL and mandatory SHA-256 digest from the
        // backend-cached GitHub release advisory rather than trusting parameters from the UI.
        let cached = self.last_update_advisory.read().clone().ok_or_else(|| {
            ServiceError::Validation(
                "Check for updates first before applying an update.".to_owned(),
            )
        })?;
        let cached_url = cached.msi_download_url.ok_or_else(|| {
            ServiceError::Validation(
                "The latest release does not include a downloadable Windows MSI asset.".to_owned(),
            )
        })?;
        let cached_sha = cached.sha256.ok_or_else(|| {
            ServiceError::Validation(
                "Refusing to install update without a verified SHA-256 checksum from the release."
                    .to_owned(),
            )
        })?;
        if !download_url.is_empty() && download_url != cached_url {
            return Err(ServiceError::Validation(
                "Requested update URL does not match the checked release advisory.".to_owned(),
            ));
        }
        if let Some(ref ui_sha) = expected_sha256 {
            if !ui_sha.eq_ignore_ascii_case(&cached_sha) {
                return Err(ServiceError::Validation(
                    "Requested update SHA-256 does not match the checked release advisory."
                        .to_owned(),
                ));
            }
        }
        download_and_launch_msi_update(&self.config.data_dir, &cached_url, &cached_sha)
            .await
            .map_err(|e| match e {
                crate::updates::UpdateError::Validation(msg) => ServiceError::Validation(msg),
                other => ServiceError::Conflict(other.to_string()),
            })
    }

    async fn set_agent_paused(&self, paused: bool) -> Result<AgentStatusDto, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) && !paused {
            return Err(ServiceError::Locked(
                "Cannot resume agent access while desktop is locked.".into(),
            ));
        }
        self.broker
            .scoped()
            .set_paused(paused, true)
            .map_err(|e| ServiceError::Conflict(e.to_string()))?;
        *self.notice.write() = None;
        self.get_status().await
    }

    async fn list_grants(&self, query: Option<&str>) -> Result<Vec<GrantRow>, ServiceError> {
        let needle = query.unwrap_or("").trim().to_ascii_lowercase();
        let now_secs = current_epoch_secs();
        let now_f64 = now_unix_secs();
        let mut state = self.broker.scoped().lock_state();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let records = grants
            .rows(workspace, activity, now_f64)
            .map_err(map_policy_err)?;

        let rows: Vec<GrantRow> = records
            .iter()
            .map(|g| self.build_grant_row_from_state(&state, g, now_secs, now_f64))
            .filter(|g| {
                if needle.is_empty() {
                    return true;
                }
                let scope_text = g
                    .scopes
                    .iter()
                    .map(|s| format!("{} {}", s.resource_path.join(" "), s.permissions.join(" ")))
                    .collect::<Vec<_>>()
                    .join(" ");
                [
                    g.identity.as_str(),
                    g.project.as_str(),
                    g.model.as_deref().unwrap_or(""),
                    g.chat.as_deref().unwrap_or(""),
                    g.display_status.as_str(),
                    scope_text.as_str(),
                ]
                .iter()
                .any(|part| part.to_ascii_lowercase().contains(&needle))
            })
            .collect();
        Ok(rows)
    }

    async fn extend_grant(
        &self,
        grant_id: &str,
        days: Option<u16>,
    ) -> Result<GrantRow, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let grant_uuid = parse_uuid(grant_id, "Grant")?;
        if let Some(d) = days {
            if !(MIN_DAYS_SETTING..=MAX_DAYS_SETTING).contains(&d) {
                return Err(ServiceError::Validation(format!(
                    "Choose a token lifespan between {MIN_DAYS_SETTING} and {MAX_DAYS_SETTING} days."
                )));
            }
        }
        let now_secs = current_epoch_secs();
        let now_f64 = now_unix_secs();
        let mut state = self.broker.scoped().lock_state();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let updated = grants
            .extend(
                workspace,
                activity,
                grant_uuid,
                days.map(u32::from),
                "Extended in Access",
                now_f64,
            )
            .map_err(map_policy_err)?;
        Ok(self.build_grant_row_from_state(&state, &updated, now_secs, now_f64))
    }

    async fn set_grant_status(
        &self,
        grant_id: &str,
        status: GrantStatus,
    ) -> Result<GrantRow, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let grant_uuid = parse_uuid(grant_id, "Grant")?;
        let target = map_dto_grant_status(status)?;
        let now_secs = current_epoch_secs();
        let now_f64 = now_unix_secs();
        let mut state = self.broker.scoped().lock_state();
        let previous = state
            .grants
            .get(grant_uuid)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(format!("Grant {grant_id}")))?;
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        grants
            .transition(workspace, activity, grant_uuid, target, now_f64)
            .map_err(map_policy_err)?;
        let updated = grants.get(grant_uuid).cloned().unwrap_or(Grant {
            status: target,
            ..previous
        });
        Ok(self.build_grant_row_from_state(&state, &updated, now_secs, now_f64))
    }

    async fn reapprove_grant_credentials(&self, grant_id: &str) -> Result<GrantRow, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let grant_uuid = parse_uuid(grant_id, "Grant")?;
        let now_secs = current_epoch_secs();
        let now_f64 = now_unix_secs();
        let mut state = self.broker.scoped().lock_state();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let updated = grants
            .reapprove_credentials(workspace, activity, grant_uuid, now_f64)
            .map_err(map_policy_err)?;
        Ok(self.build_grant_row_from_state(&state, &updated, now_secs, now_f64))
    }

    async fn list_activity(
        &self,
        filter: &ActivityFilter,
    ) -> Result<Vec<ActivityRow>, ServiceError> {
        const DEFAULT_ACTIVITY_LIMIT: usize = 1_000;
        let has_filter = [
            filter.vault.as_deref(),
            filter.group.as_deref(),
            filter.key.as_deref(),
            filter.identity.as_deref(),
            filter.model.as_deref(),
            filter.chat.as_deref(),
            filter.action.as_deref(),
            filter.outcome.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|s| !s.trim().is_empty());

        let state = self.broker.scoped().lock_state();
        let q = ActivityQueryFilter {
            model: filter.model.as_deref().unwrap_or("").trim(),
            chat: filter.chat.as_deref().unwrap_or("").trim(),
            action: "",
            outcome: "",
            vault: "",
            agent: filter.identity.as_deref().unwrap_or("").trim(),
            limit: if has_filter {
                None
            } else {
                Some(DEFAULT_ACTIVITY_LIMIT)
            },
        };
        let rows = state.activity.rows(&q).map_err(map_policy_err)?;
        let mapped: Vec<ActivityRow> = rows
            .into_iter()
            .map(|r| map_policy_activity_row(r, &state.workspace))
            .filter(|row| {
                matches_opt(
                    &filter.vault,
                    &[row.vault_name.as_deref(), row.vault_id.as_deref()],
                ) && matches_opt(
                    &filter.group,
                    &[row.group_name.as_deref(), row.group_id.as_deref()],
                ) && matches_opt(
                    &filter.key,
                    &[row.entry_title.as_deref(), row.entry_id.as_deref()],
                ) && matches_opt(
                    &filter.action,
                    &[
                        Some(row.action.as_str()),
                        row.destination.as_deref(),
                        row.note.as_deref(),
                    ],
                ) && matches_opt(
                    &filter.outcome,
                    &[Some(row.outcome.as_str()), row.detail.as_deref()],
                )
            })
            .collect();
        Ok(mapped)
    }

    async fn list_pending_reviews(&self) -> Result<Vec<PendingReviewItem>, ServiceError> {
        let mut state = self.broker.scoped().lock_state();
        self.collect_pending_reviews_locked(&mut state)
    }

    async fn open_review_modal(&self, request_id: &str) -> Result<PendingReviewItem, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let item = {
            let mut state = self.broker.scoped().lock_state();
            let pending = self.collect_pending_reviews_locked(&mut state)?;
            pending
                .into_iter()
                .find(|r| r.request_id == request_id)
                .ok_or_else(|| ServiceError::NotFound(format!("Pending review {request_id}")))?
        };
        let now_ms = current_epoch_ms();
        self.modal_guard.lock().open_modal(
            request_id.to_owned(),
            item.kind,
            now_ms,
            item.expires_at_ms,
        )?;
        Ok(item)
    }

    async fn submit_review_decision(
        &self,
        input: ReviewDecisionInput,
    ) -> Result<ReviewDecisionOutcome, ServiceError> {
        let now_ms = current_epoch_ms();
        let validated = {
            let mut guard = self.modal_guard.lock();
            require_mouse_decisions(&mut guard, &input, now_ms)?
        };

        let pending_item = {
            let mut state = self.broker.scoped().lock_state();
            self.collect_pending_reviews_locked(&mut state)?
                .into_iter()
                .find(|r| r.request_id == validated.request_id)
                .ok_or_else(|| {
                    ServiceError::NotFound(format!("Pending review {}", validated.request_id))
                })?
        };

        if validated.decision == ReviewDecisionKind::ResumeAndApprove {
            if !self.broker_enabled.load(Ordering::SeqCst) || !pending_item.can_resume {
                return Err(ServiceError::Paused(
                    "Broker is unavailable to resume agent access.".into(),
                ));
            }
            if self.desktop_locked.load(Ordering::SeqCst) {
                return Err(ServiceError::Locked(
                    "Cannot resume agent access while desktop is locked.".into(),
                ));
            }
            self.broker
                .scoped()
                .set_paused(false, true)
                .map_err(|e| ServiceError::Conflict(e.to_string()))?;
        }

        let approved = matches!(
            validated.decision,
            ReviewDecisionKind::Approve | ReviewDecisionKind::ResumeAndApprove
        );

        let parsed = parse_review_request_id(&validated.request_id)?;
        match parsed {
            ParsedReviewId::Grant { token_id } => {
                if approved {
                    let choices = {
                        let state = self.broker.scoped().lock_state();
                        resolve_grant_choices(
                            &state.workspace,
                            &state.grants,
                            token_id,
                            None,
                            &input.selected_resource_ids,
                        )?
                    };
                    self.broker
                        .scoped()
                        .approve_grant(token_id, Some(choices), None)
                        .map_err(map_broker_err)?;
                } else {
                    self.broker
                        .scoped()
                        .deny_grant(token_id, None)
                        .map_err(map_broker_err)?;
                }
            }
            ParsedReviewId::Change {
                token_id,
                change_id,
            } => {
                if approved {
                    let choices = {
                        let state = self.broker.scoped().lock_state();
                        resolve_grant_choices(
                            &state.workspace,
                            &state.grants,
                            token_id,
                            Some(change_id),
                            &input.selected_resource_ids,
                        )?
                    };
                    self.broker
                        .scoped()
                        .approve_grant(token_id, Some(choices), Some(change_id))
                        .map_err(map_broker_err)?;
                } else {
                    self.broker
                        .scoped()
                        .deny_grant(token_id, Some(change_id))
                        .map_err(map_broker_err)?;
                }
            }
            ParsedReviewId::Extension {
                token_id,
                extension_id,
            } => {
                let now_f64 = now_unix_secs();
                let mut state = self.broker.scoped().lock_state();
                let BrokerState {
                    workspace,
                    grants,
                    activity,
                } = &mut *state;
                grants
                    .decide_extension(
                        workspace,
                        activity,
                        token_id,
                        extension_id,
                        approved,
                        now_f64,
                    )
                    .map_err(map_policy_err)?;
            }
            ParsedReviewId::Edit {
                token_id,
                request_id,
            } => {
                if approved {
                    let owner_pw = input.owner_password.as_ref().map(|s| s.as_str().to_owned());
                    let forbidden: Vec<&str> = owner_pw.iter().map(String::as_str).collect();
                    self.broker
                        .scoped()
                        .approve_edit(token_id, request_id, owner_pw.clone())
                        .await
                        .map_err(|e| {
                            ServiceError::Validation(scrub_msg(&e.to_string(), &forbidden))
                        })?;
                } else {
                    self.broker
                        .scoped()
                        .deny_edit(token_id, request_id)
                        .map_err(map_broker_err)?;
                }
            }
            ParsedReviewId::Usage { ticket_id } => {
                let resolved = self
                    .broker
                    .scoped()
                    .approvals()
                    .resolve(ticket_id, approved);
                if !resolved {
                    return Err(ServiceError::NotFound(format!(
                        "Approval ticket {ticket_id}"
                    )));
                }
            }
        }

        let status = self.get_status().await?;
        let message = if approved {
            format!(
                "Approved {} ({}).",
                pending_item.title, pending_item.identity
            )
        } else {
            format!("Denied {} ({}).", pending_item.title, pending_item.identity)
        };
        Ok(ReviewDecisionOutcome {
            validated,
            status,
            message,
        })
    }

    async fn close_review_modal(&self) -> Result<(), ServiceError> {
        self.modal_guard.lock().close_modal();
        Ok(())
    }

    async fn get_settings(&self) -> Result<AccessSettingsDto, ServiceError> {
        let state = self.broker.scoped().lock_state();
        Ok(self.current_settings_dto(&state))
    }

    async fn update_settings(
        &self,
        patch: SettingsUpdateDto,
    ) -> Result<AccessSettingsDto, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let mut state = self.broker.scoped().lock_state();
        let ws = &mut state.workspace;

        if let Some(popups) = patch.request_popups {
            ws.notifications_store
                .write(popups)
                .map_err(map_policy_err)?;
            self.request_popups.store(popups, Ordering::SeqCst);
        }
        if let Some(val) = patch.review_usage {
            ws.set_review_usage(val).map_err(map_policy_err)?;
        }
        if let Some((key, enabled)) = patch.toggle_review_action {
            ws.set_review_action(&key, !enabled)
                .map_err(map_policy_err)?;
        }
        if let Some((key, enabled)) = patch.toggle_guest_action {
            ws.set_guest_auto_approval(&key, enabled)
                .map_err(map_policy_err)?;
        }
        if let Some((key, enabled)) = patch.toggle_scoped_action {
            ws.set_scoped_auto_approval(&key, enabled)
                .map_err(map_policy_err)?;
        }
        if let Some(ack) = patch.token_auto_approval_acknowledged {
            ws.acknowledge_token_auto_approval(ack)
                .map_err(map_policy_err)?;
        }
        if let Some((key, enabled)) = patch.toggle_token_danger {
            if enabled && !ws.settings.token_auto_approval_acknowledged {
                return Err(ServiceError::Validation(
                    "Accept the I Understand warning before enabling token auto-approval."
                        .to_owned(),
                ));
            }
            ws.set_token_auto_approval(&key, enabled)
                .map_err(map_policy_err)?;
        }
        if let Some(days) = patch.token_lifespan_days {
            ws.set_token_lifespan_days(u32::from(days))
                .map_err(map_policy_err)?;
        }
        if let Some(days) = patch.retention_days {
            if !(MIN_DAYS_SETTING..=MAX_DAYS_SETTING).contains(&days) {
                return Err(ServiceError::Validation(format!(
                    "Choose a history retention period between {MIN_DAYS_SETTING} and {MAX_DAYS_SETTING} days."
                )));
            }
            let mut persisted = ws.access_store.read().map_err(map_policy_err)?;
            persisted.retention_days = u32::from(days);
            ws.access_store.write(&persisted).map_err(map_policy_err)?;
            ws.settings.retention_days = u32::from(days);
        }
        if let Some(val) = patch.start_unlocked {
            let mut persisted = ws.access_store.read().map_err(map_policy_err)?;
            persisted.start_unlocked = val;
            ws.access_store.write(&persisted).map_err(map_policy_err)?;
            ws.settings.start_unlocked = val;
        }
        if let Some(val) = patch.unlock_on_desktop_unlock {
            ws.set_desktop_unlock_policy("unlock_on_desktop_unlock", val)
                .map_err(map_policy_err)?;
        }
        if let Some(val) = patch.resume_on_desktop_unlock {
            ws.set_desktop_unlock_policy("resume_on_desktop_unlock", val)
                .map_err(map_policy_err)?;
        }

        Ok(self.current_settings_dto(&state))
    }

    async fn install_client_integration(
        &self,
        client_id: &str,
    ) -> Result<ClientIntegrationInstallResult, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        install_client_integration(
            client_id,
            self.config.install_dir.as_deref(),
            Some(&self.config.data_dir),
        )
    }

    async fn set_desktop_locked(&self, locked: bool) -> Result<AgentStatusDto, ServiceError> {
        self.desktop_locked.store(locked, Ordering::SeqCst);
        self.modal_guard.lock().set_desktop_locked(locked);
        if locked {
            self.clipboard.clear();
            let _ = self.broker.scoped().set_paused(true, false);
            self.lock_all_vaults().await?;
        } else {
            let (unlock_on_unlock, should_resume) = {
                let state = self.broker.scoped().lock_state();
                let persisted_paused = state
                    .workspace
                    .access_store
                    .read()
                    .map(|s| s.agent_paused)
                    .unwrap_or(state.workspace.settings.agent_paused);
                let should_resume = state.workspace.settings.resume_on_desktop_unlock
                    && !persisted_paused
                    && self.broker_enabled.load(Ordering::SeqCst);
                (
                    state.workspace.settings.unlock_on_desktop_unlock,
                    should_resume,
                )
            };
            if unlock_on_unlock {
                let _ = self.unlock_all_vaults().await;
            }
            if should_resume {
                let _ = self.broker.scoped().set_paused(false, false);
            }
        }
        self.get_status().await
    }

    fn has_active_review_modal(&self) -> bool {
        self.modal_guard.lock().active().is_some()
    }

    fn request_popups_enabled(&self) -> bool {
        self.request_popups.load(Ordering::SeqCst)
    }

    fn state_revision(&self) -> u64 {
        self.broker.scoped().state_revision()
    }

    fn subscribe_state_changes(&self) -> Option<watch::Receiver<u64>> {
        Some(self.broker.scoped().subscribe_changes())
    }
}

/// Handle managing a running [`BrokerServer`] background task.
pub struct RunningBrokerServer {
    endpoint: String,
    shutdown_tx: watch::Sender<bool>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl RunningBrokerServer {
    /// Returns the IPC endpoint this broker server is listening on.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Signals shutdown and awaits the background accept loop.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for RunningBrokerServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Binds the platform-native [`LocalTransportServer`] for `endpoint`.
///
/// - Windows: `WindowsNamedPipeServer` with owner-only SDDL DACL and pre-read SID check.
/// - Non-Windows: `UnixLocalTransportServer` with `SO_PEERCRED` verification.
pub fn bind_default_transport_server(
    endpoint: &str,
) -> Result<Arc<dyn LocalTransportServer>, ServiceError> {
    #[cfg(windows)]
    {
        validate_pipe_path(endpoint)
            .map_err(|e| ServiceError::Validation(format!("Invalid Windows pipe path: {e}")))?;
        let owner_sid = keeper_win_sandbox::current_user_sid()
            .map_err(|e| ServiceError::Conflict(format!("Failed to resolve user SID: {e}")))?;
        let runner_sid = keeper_win_sandbox::paths::KEEPER_RUNNER_SERVICE_SID;
        let sddl = build_broker_pipe_sddl_for_runner(&owner_sid, runner_sid)
            .map_err(|e| ServiceError::Conflict(format!("Failed to build pipe SDDL: {e}")))?;
        let cfg = PipeServerConfig::new(
            endpoint.to_owned(),
            sddl,
            vec![owner_sid, runner_sid.to_owned()],
        )
        .map_err(|e| ServiceError::Conflict(format!("Invalid pipe server config: {e}")))?;
        let server = WindowsNamedPipeServer::bind(cfg)
            .map_err(|e| ServiceError::Conflict(format!("Failed to bind Named Pipe: {e}")))?;
        Ok(Arc::new(server))
    }
    #[cfg(not(windows))]
    {
        let sock_path = Path::new(endpoint);
        if let Some(parent) = sock_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ServiceError::Conflict(format!("Failed to create socket parent directory: {e}"))
            })?;
        }
        let uid = current_effective_uid()
            .map_err(|e| ServiceError::Conflict(format!("Failed to determine process uid: {e}")))?;
        let dummy_sid = format!("S-1-5-21-1000-1000-1000-{uid}");
        let server = UnixLocalTransportServer::bind(sock_path, uid, dummy_sid).map_err(|e| {
            ServiceError::Conflict(format!("Failed to bind Unix broker socket: {e}"))
        })?;
        Ok(Arc::new(server))
    }
}

/// Spawns [`BrokerServer`] over the default platform [`LocalTransportServer`] configured in
/// `service.config().broker_endpoint`.
pub fn start_broker_server(
    service: &LiveWorkspaceService,
) -> Result<RunningBrokerServer, ServiceError> {
    let endpoint = service.config().broker_endpoint.clone();
    let listener = bind_default_transport_server(&endpoint)?;
    Ok(start_broker_server_with_listener(
        service, listener, None, endpoint,
    ))
}

/// Spawns [`BrokerServer`] over an explicit [`LocalTransportServer`] listener (ideal for tests and
/// custom IPC bindings).
pub fn start_broker_server_with_listener(
    service: &LiveWorkspaceService,
    listener: Arc<dyn LocalTransportServer>,
    config: Option<BrokerServerConfig>,
    endpoint: impl Into<String>,
) -> RunningBrokerServer {
    let endpoint = endpoint.into();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = match config {
        Some(cfg) => BrokerServer::with_config(service.broker_service().clone(), cfg),
        None => BrokerServer::new(service.broker_service().clone()),
    };
    let ep_log = endpoint.clone();
    let join_handle = tokio::spawn(async move {
        if let Err(err) = server.serve(listener, shutdown_rx).await {
            tracing::warn!("Keeper broker server exited on {}: {}", ep_log, err);
        }
    });
    RunningBrokerServer {
        endpoint,
        shutdown_tx,
        join_handle: Some(join_handle),
    }
}

fn spawn_mcp_runner_child(
    runner_exe: &Path,
    broker_endpoint: &str,
    project_profiles_dir: &Path,
    connect_endpoint: &str,
) -> std::io::Result<Child> {
    let mut cmd = Command::new(runner_exe);
    cmd.arg("--socket")
        .arg(broker_endpoint)
        .arg("--project-profiles")
        .arg(project_profiles_dir)
        .arg("--connection-profiles")
        .arg("--listen")
        .arg(connect_endpoint)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()
}

/// Handle managing the supervised `keeper-runner` MCP local-IPC bridge process.
pub struct RunningMcpRunner {
    connect_endpoint: String,
    shutdown_signal: Arc<(StdMutex<bool>, Condvar)>,
    child: Arc<StdMutex<Option<Child>>>,
    supervisor: Option<std::thread::JoinHandle<()>>,
}

impl RunningMcpRunner {
    /// Returns the `keeper-connect` IPC endpoint exposed by the bridge.
    pub fn connect_endpoint(&self) -> &str {
        &self.connect_endpoint
    }

    /// Gracefully stops the `keeper-runner` bridge child process and supervisor thread.
    pub fn shutdown(&mut self) {
        let (lock, cvar) = &*self.shutdown_signal;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(handle) = self.supervisor.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RunningMcpRunner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Resolves and launches `keeper-runner` in `--listen` mode alongside the desktop broker so
/// installed `keeper-connect.exe` MCP clients work out of the box.
pub fn start_mcp_connect_bridge(
    service: &LiveWorkspaceService,
) -> Result<RunningMcpRunner, ServiceError> {
    let bin_name = format!("keeper-runner{}", std::env::consts::EXE_SUFFIX);
    let runner_exe = service
        .config()
        .install_dir
        .as_ref()
        .map(|d| d.join(&bin_name))
        .filter(|p| p.is_file())
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(|d| d.join(&bin_name)))
                .filter(|p| p.is_file())
        })
        .ok_or_else(|| {
            ServiceError::NotFound(format!("MCP bridge executable not found: {bin_name}"))
        })?;

    let broker_endpoint = service.config().broker_endpoint.clone();
    let project_profiles_dir = service.config().data_dir.join("project-profiles");
    let connect_endpoint =
        LiveWorkspaceConfig::default_connect_endpoint(&service.config().data_dir)?;

    // When installed via MSI, the OS-isolated `NT SERVICE\KeeperRunner` Windows service owns
    // `\\.\pipe\keeper-connect-<OwnerSID>` and stores per-profile bearer tokens inside a directory
    // inaccessible to standard user-session agents. If the service is installed, wait briefly for
    // its pipe to finish binding and NEVER silently downgrade to a user-session runner that would
    // hijack the pipe name.
    #[cfg(windows)]
    {
        let service_installed = keeper_win_sandbox::service::is_windows_service_installed(
            keeper_win_sandbox::paths::KEEPER_RUNNER_SERVICE_NAME,
        )
        .map_err(|e| {
            ServiceError::Conflict(format!(
                "Failed to verify KeeperRunner Windows service state; refusing to downgrade to user-session runner: {e}"
            ))
        })?;
        if service_installed {
            let mut pipe_ready =
                keeper_win_sandbox::ipc::windows_pipe::named_pipe_exists(&connect_endpoint);
            if !pipe_ready {
                for _ in 0..50 {
                    std::thread::sleep(Duration::from_millis(100));
                    if keeper_win_sandbox::ipc::windows_pipe::named_pipe_exists(&connect_endpoint) {
                        pipe_ready = true;
                        break;
                    }
                }
            }
            if !pipe_ready {
                return Err(ServiceError::Conflict(format!(
                    "KeeperRunner Windows service is installed but connect pipe '{connect_endpoint}' did not become ready within 5s; refusing to downgrade to user-session runner."
                )));
            }
            tracing::info!(
                endpoint = %connect_endpoint,
                "Using OS-isolated KeeperRunner Windows service for MCP connect pipe"
            );
            return Ok(RunningMcpRunner {
                connect_endpoint,
                shutdown_signal: Arc::new((StdMutex::new(false), Condvar::new())),
                child: Arc::new(StdMutex::new(None)),
                supervisor: None,
            });
        }
    }

    start_mcp_connect_bridge_with_paths(
        runner_exe,
        broker_endpoint,
        project_profiles_dir,
        connect_endpoint,
    )
}

/// Launches `keeper-runner` in `--listen` mode with explicit executable, profile, and IPC paths.
pub fn start_mcp_connect_bridge_with_paths(
    runner_exe: PathBuf,
    broker_endpoint: String,
    project_profiles_dir: PathBuf,
    connect_endpoint: String,
) -> Result<RunningMcpRunner, ServiceError> {
    let initial_child = spawn_mcp_runner_child(
        &runner_exe,
        &broker_endpoint,
        &project_profiles_dir,
        &connect_endpoint,
    )
    .map_err(|e| {
        ServiceError::Conflict(format!(
            "Failed to launch MCP bridge {}: {e}",
            runner_exe.display()
        ))
    })?;

    let shutdown_signal = Arc::new((StdMutex::new(false), Condvar::new()));
    let child_slot = Arc::new(StdMutex::new(Some(initial_child)));
    let sig_bg = Arc::clone(&shutdown_signal);
    let child_bg = Arc::clone(&child_slot);
    let ep_bg = connect_endpoint.clone();

    let supervisor = std::thread::Builder::new()
        .name("keeper-mcp-bridge".into())
        .spawn(move || {
            let (lock, cvar) = &*sig_bg;
            loop {
                {
                    let Ok(guard) = lock.lock() else { break };
                    if *guard {
                        break;
                    }
                    let (guard, _) = match cvar.wait_timeout(guard, Duration::from_millis(500)) {
                        Ok(res) => res,
                        Err(e) => e.into_inner(),
                    };
                    if *guard {
                        break;
                    }
                }

                let needs_respawn = if let Ok(mut child_guard) = child_bg.lock() {
                    match child_guard.as_mut() {
                        Some(child) => match child.try_wait() {
                            Ok(Some(status)) => {
                                tracing::warn!(
                                    "keeper-runner exited unexpectedly on {} with status {}; respawning",
                                    ep_bg,
                                    status
                                );
                                *child_guard = None;
                                true
                            }
                            Ok(None) => false,
                            Err(err) => {
                                tracing::warn!("keeper-runner poll error: {err}");
                                false
                            }
                        },
                        None => true,
                    }
                } else {
                    break;
                };

                if needs_respawn {
                    match spawn_mcp_runner_child(
                        &runner_exe,
                        &broker_endpoint,
                        &project_profiles_dir,
                        &ep_bg,
                    ) {
                        Ok(new_child) => {
                            if let Ok(mut child_guard) = child_bg.lock() {
                                *child_guard = Some(new_child);
                            }
                        }
                        Err(err) => {
                            tracing::warn!("keeper-runner respawn failed on {}: {err}", ep_bg);
                        }
                    }
                }
            }
        })
        .map_err(|e| ServiceError::Conflict(format!("Failed to start MCP bridge supervisor: {e}")))?;

    Ok(RunningMcpRunner {
        connect_endpoint,
        shutdown_signal,
        child: child_slot,
        supervisor: Some(supervisor),
    })
}

/// Guard keeping OS session-lock monitoring alive until dropped.
pub struct SessionWatcherHandle {
    shutdown_tx: watch::Sender<bool>,
    #[cfg(windows)]
    _wts_watcher: Option<WtsSessionWatcher>,
    #[cfg(not(windows))]
    _poll_task: tokio::task::JoinHandle<()>,
}

impl SessionWatcherHandle {
    /// Signals background session monitoring tasks to exit.
    pub fn stop(self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for SessionWatcherHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Starts OS session-lock monitoring wired to [`LiveWorkspaceService::set_desktop_locked`].
///
/// On Windows, registers `WtsSessionWatcher` (`WM_WTSSESSION_CHANGE` `WTS_SESSION_LOCK` /
/// `WTS_SESSION_UNLOCK`) and performs immediate clipboard clearing on lock transitions. On
/// non-Windows platforms, polls `service.session_monitor` periodically until dropped.
pub fn spawn_session_lock_watcher(service: Arc<LiveWorkspaceService>) -> SessionWatcherHandle {
    #[cfg(windows)]
    {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let rt_handle = tokio::runtime::Handle::try_current().ok();
        let svc_lock = Arc::clone(&service);
        let rt_lock = rt_handle.clone();
        let svc_unlock = Arc::clone(&service);
        let rt_unlock = rt_handle;

        let wts = WtsSessionWatcher::start(
            move || {
                svc_lock.clear_clipboard_now();
                let s = Arc::clone(&svc_lock);
                if let Some(ref handle) = rt_lock {
                    handle.spawn(async move {
                        let _ = s.set_desktop_locked(true).await;
                    });
                }
            },
            move || {
                let s = Arc::clone(&svc_unlock);
                if let Some(ref handle) = rt_unlock {
                    handle.spawn(async move {
                        let _ = s.set_desktop_locked(false).await;
                    });
                }
            },
        )
        .map_err(|err| {
            tracing::warn!("Failed to start WTS session lock watcher: {err}");
            err
        })
        .ok();

        SessionWatcherHandle {
            shutdown_tx,
            _wts_watcher: wts,
        }
    }

    #[cfg(not(windows))]
    {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let _ = service.sync_session_lock_from_monitor().await;
                    }
                }
            }
        });
        SessionWatcherHandle {
            shutdown_tx,
            _poll_task: task,
        }
    }
}

fn parse_uuid(raw: &str, kind: &str) -> Result<Uuid, ServiceError> {
    Uuid::parse_str(raw.trim()).map_err(|_| ServiceError::NotFound(format!("{kind} {raw}")))
}

fn find_group_node_by_id(nodes: &[GroupNode], id: &str) -> Option<GroupNode> {
    for node in nodes {
        if node.id == id {
            return Some(node.clone());
        }
        if let Some(child) = find_group_node_by_id(&node.children, id) {
            return Some(child);
        }
    }
    None
}

fn clamp_u32_to_u16(val: u32) -> u16 {
    u16::try_from(val).unwrap_or(u16::MAX)
}

fn scrub_msg(text: &str, secrets: &[&str]) -> String {
    let scrubbed = scrub_error_text(text, secrets.iter().copied(), DEFAULT_SCRUB_MAX_LEN);
    if scrubbed.is_empty() {
        "Operation failed.".to_owned()
    } else {
        scrubbed
    }
}

fn map_policy_err(err: PolicyError) -> ServiceError {
    match err {
        PolicyError::Validation(msg) | PolicyError::Settings(msg) => {
            ServiceError::Validation(scrub_msg(&msg, &[]))
        }
        PolicyError::Vault(msg) => {
            if msg.to_ascii_lowercase().contains("unlock") {
                ServiceError::Locked(scrub_msg(&msg, &[]))
            } else {
                ServiceError::Conflict(scrub_msg(&msg, &[]))
            }
        }
        PolicyError::VaultChanged => {
            ServiceError::Conflict("The vault changed while staging the operation.".into())
        }
        PolicyError::Protocol(p) => {
            let msg = scrub_msg(&p.to_string(), &[]);
            match p.error {
                keeper_core::protocol::ErrorCode::Paused => ServiceError::Paused(msg),
                keeper_core::protocol::ErrorCode::InvalidRequest => ServiceError::Validation(msg),
                _ => ServiceError::Conflict(msg),
            }
        }
        PolicyError::Activity(msg) | PolicyError::Keyring(msg) => {
            ServiceError::Conflict(scrub_msg(&msg, &[]))
        }
    }
}

fn map_vault_err(err: &VaultError, secrets: &[&str]) -> ServiceError {
    let cleaned = scrub_msg(&err.to_string(), secrets);
    match err {
        VaultError::NotFound(_) | VaultError::MissingFile(_) => ServiceError::NotFound(cleaned),
        VaultError::InvalidCredentials | VaultError::InvalidInput(_) => {
            ServiceError::Validation(cleaned)
        }
        _ => ServiceError::Conflict(cleaned),
    }
}

fn map_broker_err(err: keeper_broker::error::BrokerError) -> ServiceError {
    let cleaned = scrub_msg(&err.to_string(), &[]);
    ServiceError::Conflict(cleaned)
}

fn compute_totp_code(
    totp_secret: &str,
    settings: Option<&TotpSettings>,
) -> Result<Zeroizing<String>, ServiceError> {
    if let Some(cfg) = settings {
        if !totp_secret
            .trim()
            .to_ascii_lowercase()
            .starts_with("otpauth://")
        {
            let algo = cfg
                .algorithm
                .parse::<TotpAlgorithm>()
                .unwrap_or(TotpAlgorithm::Sha1);
            let now = current_epoch_secs().max(0) as u64;
            let parsed = TotpConfig {
                secret: Zeroizing::new(totp_secret.to_owned()),
                digits: cfg.digits,
                period: cfg.period,
                algorithm: algo,
            };
            if let Ok(code) = generate_totp(&parsed, now) {
                return Ok(code);
            }
            if let Some(raw) = cfg.raw_settings.as_deref() {
                return entry_totp(None, None, Some(totp_secret), Some(raw), None)
                    .map(|(code, _)| code)
                    .map_err(|_| ServiceError::Validation("Invalid TOTP configuration.".into()));
            }
        }
    }
    compute_totp(totp_secret, None)
        .map_err(|_| ServiceError::Validation("Invalid TOTP configuration.".into()))
}

fn build_vault_summary(
    workspace: &Workspace,
    reg: &Registration,
    has_saved_password: bool,
) -> VaultSummary {
    let session = workspace.owner_session(reg.id);
    let locked = session.is_none();
    let (entry_count, group_count, recycle_bin_enabled) = match session {
        Some(snap) => (
            snap.entries.len(),
            snap.groups.len(),
            snap.recycle_bin
                .as_ref()
                .map(|r| r.enabled)
                .unwrap_or(false),
        ),
        None => (0, 0, false),
    };
    VaultSummary {
        id: reg.id.to_string(),
        name: reg.name.clone(),
        database_path: reg.target.database.to_string_lossy().into_owned(),
        key_file_path: reg
            .target
            .key_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        locked,
        has_saved_password,
        entry_count,
        group_count,
        recycle_bin_enabled,
    }
}

fn convert_group_tree_node(
    vault_id: &str,
    node: &GroupTreeNode,
    path: &mut Vec<String>,
) -> GroupNode {
    path.push(node.name.clone());
    let current_path = path.clone();
    let children = node
        .groups
        .iter()
        .map(|child| convert_group_tree_node(vault_id, child, path))
        .collect();
    path.pop();
    GroupNode {
        id: node.id.to_string(),
        vault_id: vault_id.to_owned(),
        parent_id: node.parent.map(|p| p.to_string()),
        name: node.name.clone(),
        path: current_path,
        entry_count: node.entry_ids.len(),
        children,
    }
}

fn collect_entry_actions(
    workspace: &Workspace,
    vault_id: Uuid,
    entry_id: Uuid,
) -> Vec<CredentialActionSummary> {
    let Some(reg) = workspace.registry.get(vault_id) else {
        return Vec::new();
    };
    reg.bindings
        .iter()
        .filter(|b| b.action.entry == entry_id)
        .map(|b| CredentialActionSummary {
            id: b.action.id.clone(),
            name: b.action.name.clone(),
            kind_label: b.action.kind.label().to_owned(),
            destination: b.action.destination_summary(),
            enabled: b.action.enabled,
        })
        .collect()
}

fn map_policy_grant_status(status: PolicyGrantStatus) -> GrantStatus {
    match status {
        PolicyGrantStatus::Pending => GrantStatus::Pending,
        PolicyGrantStatus::Active => GrantStatus::Active,
        PolicyGrantStatus::Disabled => GrantStatus::Disabled,
        PolicyGrantStatus::Expired => GrantStatus::Expired,
        PolicyGrantStatus::Removed => GrantStatus::Removed,
        PolicyGrantStatus::Denied => GrantStatus::Denied,
    }
}

fn map_dto_grant_status(status: GrantStatus) -> Result<PolicyGrantStatus, ServiceError> {
    match status {
        GrantStatus::Active => Ok(PolicyGrantStatus::Active),
        GrantStatus::Disabled => Ok(PolicyGrantStatus::Disabled),
        GrantStatus::Removed => Ok(PolicyGrantStatus::Removed),
        GrantStatus::Pending | GrantStatus::Expired | GrantStatus::Denied => Err(
            ServiceError::Validation(format!("Cannot transition grant directly to {status:?}.")),
        ),
    }
}

fn scope_credential_changed(workspace: &Workspace, grant: &Grant, scope: &Scope) -> bool {
    if scope.uses.is_empty() {
        return false;
    }
    let Some(entry_id) = scope.entry else {
        return false;
    };
    if grant.released_entries.contains(&(scope.vault, entry_id)) {
        return false;
    }
    let Some(current_rev) = workspace.credential_revision(scope.vault, entry_id) else {
        return false;
    };
    scope.use_revision.as_deref() != Some(current_rev.as_str())
}

fn vault_display_name(workspace: &Workspace, vault_id: Uuid) -> String {
    workspace
        .registry
        .get(vault_id)
        .map(|r| r.name.clone())
        .unwrap_or_else(|| vault_id.to_string())
}

fn resolve_scope_path(workspace: &Workspace, scope: &Scope) -> Vec<String> {
    if let Some(session) = workspace.owner_session(scope.vault) {
        if let Some(entry_id) = scope.entry {
            if let Some(entry) = session.entries.iter().find(|e| e.id == entry_id) {
                let mut path = entry.group_path.clone();
                path.push(entry.title.clone());
                return path;
            }
        }
        if let Some(group_id) = scope.group {
            let path = group_location(&session.groups, group_id);
            if !path.is_empty() {
                return path;
            }
        }
    }
    let fallback = scope
        .entry
        .or(scope.group)
        .map(|u| u.to_string())
        .unwrap_or_else(|| scope.vault.to_string());
    vec![fallback]
}

fn format_scope_permissions(scope: &Scope) -> Vec<String> {
    let mut perms = Vec::new();
    if scope.metadata {
        let mut fields = vec!["title".to_owned()];
        if scope.username {
            fields.push("username".to_owned());
        }
        if scope.url {
            fields.push("url".to_owned());
        }
        if scope.notes {
            fields.push("notes".to_owned());
        }
        perms.push(format!("Entry Metadata ({})", fields.join(", ")));
    }
    if let Some(ref action) = scope.action {
        perms.push(format!("Bound Action: {action}"));
    }
    for edit in &scope.edits {
        perms.push(edit.owner_label().to_owned());
    }
    for cred_use in &scope.uses {
        perms.push(cred_use.owner_label().to_owned());
    }
    perms
}

fn format_item_permissions(item: &Item) -> Vec<ReviewPermissionDetailDto> {
    let mut out = Vec::new();
    if item.metadata {
        let mut fields = vec!["title".to_owned()];
        if item.username {
            fields.push("username".to_owned());
        }
        if item.url {
            fields.push("url".to_owned());
        }
        if item.notes {
            fields.push("notes".to_owned());
        }
        out.push(ReviewPermissionDetailDto {
            title: "Entry Metadata".to_owned(),
            detail: Some(fields.join(", ")),
        });
    }
    if let Some(ref action) = item.action {
        out.push(ReviewPermissionDetailDto {
            title: format!("Bound Action ({action})"),
            detail: None,
        });
    }
    for edit in &item.edits {
        out.push(ReviewPermissionDetailDto {
            title: edit.owner_label().to_owned(),
            detail: Some(edit.as_str().to_owned()),
        });
    }
    for cred_use in &item.uses {
        let origin_detail = if cred_use.is_network_use() && !item.origins.is_empty() {
            Some(item.origins.join(", "))
        } else {
            None
        };
        out.push(ReviewPermissionDetailDto {
            title: cred_use.owner_label().to_owned(),
            detail: origin_detail,
        });
    }
    out
}

fn candidate_id_for_choice(resource_idx: usize, choice: &Choice) -> String {
    format!(
        "res:{}:vault:{}:target:{}",
        resource_idx,
        choice.scope.vault,
        choice
            .scope
            .entry
            .or(choice.scope.group)
            .unwrap_or(Uuid::nil())
    )
}

fn locked_vault_names(workspace: &Workspace) -> Vec<String> {
    workspace
        .registry
        .registrations()
        .iter()
        .filter(|r| workspace.owner_session(r.id).is_none())
        .map(|r| r.name.clone())
        .collect()
}

fn build_access_review_item(
    grant: &Grant,
    change: Option<&keeper_policy::PermissionChange>,
    workspace: &Workspace,
    grants: &GrantStore,
    paused: bool,
    can_resume: bool,
    locked_vaults: &[String],
) -> PendingReviewItem {
    let (request_id, kind, title, requested_items, ctx) = match change {
        Some(ch) => (
            format!("change:{}:{}", grant.id, ch.id),
            ReviewKind::PermissionChange,
            "Permission Change Request".to_owned(),
            &ch.items,
            &ch.context,
        ),
        None => (
            format!("grant:{}", grant.id),
            ReviewKind::AccessRequest,
            "Access Request".to_owned(),
            &grant.items,
            &grant.context,
        ),
    };

    let mut resources = Vec::with_capacity(requested_items.len());
    for (idx, item) in requested_items.iter().enumerate() {
        let choices = grants.choices(workspace, item);
        let candidates: Vec<ReviewCandidateDto> = choices
            .iter()
            .map(|ch| ReviewCandidateDto {
                id: candidate_id_for_choice(idx, ch),
                vault_id: ch.scope.vault.to_string(),
                vault_name: ch.vault_name.clone(),
                path: ch.path.clone(),
                username: ch.username.clone(),
                url: ch.url.clone(),
            })
            .collect();
        let selected_candidate_id = if candidates.len() == 1 {
            candidates.first().map(|c| c.id.clone())
        } else {
            None
        };
        let label = item
            .label
            .clone()
            .or_else(|| candidates.first().and_then(|c| c.path.last().cloned()))
            .or_else(|| item.entry.map(|u| u.to_string()))
            .or_else(|| item.group.map(|u| u.to_string()))
            .unwrap_or_else(|| format!("Resource {}", idx + 1));
        let requires_notice = item
            .uses
            .iter()
            .any(|u| matches!(u, CredentialUse::HttpsBody | CredentialUse::SshSudo));
        resources.push(ReviewResourceDto {
            id: format!("resource:{idx}"),
            label,
            target_kind: if item.group.is_some() {
                "group".to_owned()
            } else {
                "entry".to_owned()
            },
            selected_candidate_id,
            candidates,
            permissions: format_item_permissions(item),
            requires_owner_review_notice: requires_notice,
        });
    }

    let diff = change.map(|ch| {
        let old_set: BTreeSet<String> = grant.scope.iter().map(Scope::audit_summary).collect();
        let new_set: BTreeSet<String> = ch
            .items
            .iter()
            .map(|i| {
                format_item_permissions(i)
                    .into_iter()
                    .map(|p| p.title)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .collect();
        PermissionDiffDto {
            added: new_set.difference(&old_set).cloned().collect(),
            removed: old_set.difference(&new_set).cloned().collect(),
            changed: Vec::new(),
            unchanged: old_set.intersection(&new_set).cloned().collect(),
        }
    });

    PendingReviewItem {
        request_id,
        grant_id: Some(grant.id.to_string()),
        kind,
        title,
        subtitle: Some(format!("{} · {}", grant.identity, grant.project)),
        identity: grant.identity.clone(),
        project: grant.project.clone(),
        model: ctx.model.clone(),
        chat: ctx.chat.clone(),
        note: ctx.note.clone(),
        requested_at: grant.requested.round() as i64,
        expires_at_ms: None,
        approve_label: "Approve".to_owned(),
        agent_paused: paused,
        can_resume,
        locked_vaults: locked_vaults.to_vec(),
        resources,
        diff,
        extension_summary: None,
        edit_summary: None,
        usage_summary: None,
        technical_details: vec![
            ("Token ID".to_owned(), grant.id.to_string()),
            ("Project".to_owned(), grant.project.clone()),
        ],
    }
}

fn build_extension_review_item(
    grant: &Grant,
    ext: &keeper_policy::ExtensionRequest,
    paused: bool,
    can_resume: bool,
    now_secs: i64,
    now_f64: f64,
) -> PendingReviewItem {
    let curr_exp = grant.expires_at.map(|ts| ts.round() as i64);
    let (current_lifespan, _) = format_lifespan(curr_exp, now_secs);
    let target_exp = GrantStore::extension_target(grant, ext.days, now_f64).round() as i64;
    let (new_expiration, _) = format_lifespan(Some(target_exp), now_secs);

    PendingReviewItem {
        request_id: format!("extension:{}:{}", grant.id, ext.id),
        grant_id: Some(grant.id.to_string()),
        kind: ReviewKind::ExtensionRequest,
        title: "Token Extension Request".to_owned(),
        subtitle: Some(format!("{} · +{}d", grant.identity, ext.days)),
        identity: grant.identity.clone(),
        project: grant.project.clone(),
        model: ext.context.model.clone(),
        chat: ext.context.chat.clone(),
        note: ext.context.note.clone(),
        requested_at: ext.requested.round() as i64,
        expires_at_ms: None,
        approve_label: "Extend Token".to_owned(),
        agent_paused: paused,
        can_resume,
        locked_vaults: Vec::new(),
        resources: Vec::new(),
        diff: None,
        extension_summary: Some(ExtensionSummaryDto {
            current_lifespan,
            requested_days: clamp_u32_to_u16(ext.days),
            new_expiration,
        }),
        edit_summary: None,
        usage_summary: None,
        technical_details: vec![
            ("Token ID".to_owned(), grant.id.to_string()),
            ("Extension ID".to_owned(), ext.id.to_string()),
        ],
    }
}

fn build_edit_review_item(
    rec: &EditRecord,
    workspace: &Workspace,
    activity: &ActivityStore,
    paused: bool,
    can_resume: bool,
) -> PendingReviewItem {
    let op_label = rec.request.operation.owner_label().to_owned();
    let preview_res: Result<EditPreview, _> =
        EditPolicy::preview(workspace, activity, rec.token_id, rec.request.id);
    let vault_name = vault_display_name(workspace, rec.request.vault);
    let mut locked_vaults = Vec::new();
    let edit_summary = match preview_res {
        Ok(prev) => {
            let fields = pair_edit_preview_fields(&prev);
            EditSummaryDto {
                operation_label: op_label.clone(),
                vault_name: prev.vault_name,
                target_path: prev.target_path,
                destination_path: prev.destination_path,
                requires_owner_password: matches!(
                    rec.request.password_source,
                    Some(PasswordSource::Owner)
                ),
                password_generated: matches!(
                    rec.request.password_source,
                    Some(PasswordSource::Generate)
                ),
                fields,
            }
        }
        Err(_) => {
            if workspace.owner_session(rec.request.vault).is_none() {
                locked_vaults.push(vault_name.clone());
            }
            EditSummaryDto {
                operation_label: op_label.clone(),
                vault_name,
                target_path: Vec::new(),
                destination_path: None,
                requires_owner_password: matches!(
                    rec.request.password_source,
                    Some(PasswordSource::Owner)
                ),
                password_generated: matches!(
                    rec.request.password_source,
                    Some(PasswordSource::Generate)
                ),
                fields: rec
                    .request
                    .fields
                    .iter()
                    .map(|(k, v)| EditFieldDiffDto {
                        field_label: k.clone(),
                        current_value: None,
                        proposed_value: v.clone(),
                    })
                    .collect(),
            }
        }
    };

    let ctx = rec.context.as_ref();
    PendingReviewItem {
        request_id: format!("edit:{}:{}", rec.token_id, rec.request.id),
        grant_id: Some(rec.token_id.to_string()),
        kind: ReviewKind::EditRequest,
        title: format!("Edit Request · {op_label}"),
        subtitle: Some(format!("{} · {}", rec.identity, rec.project)),
        identity: rec.identity.clone(),
        project: rec.project.clone(),
        model: ctx.and_then(|c| c.model.clone()),
        chat: ctx.and_then(|c| c.chat.clone()),
        note: ctx.and_then(|c| c.note.clone()),
        requested_at: rec.requested.round() as i64,
        expires_at_ms: None,
        approve_label: "Apply Edit".to_owned(),
        agent_paused: paused,
        can_resume,
        locked_vaults,
        resources: Vec::new(),
        diff: None,
        extension_summary: None,
        edit_summary: Some(edit_summary),
        usage_summary: None,
        technical_details: vec![
            ("Token ID".to_owned(), rec.token_id.to_string()),
            ("Edit Request ID".to_owned(), rec.request.id.to_string()),
        ],
    }
}

fn pair_edit_preview_fields(prev: &EditPreview) -> Vec<EditFieldDiffDto> {
    let mut old_map: HashMap<&str, &str> = HashMap::new();
    for (k, v) in &prev.old {
        old_map.insert(k.as_str(), v.as_str());
    }
    prev.new
        .iter()
        .map(|(k, v)| EditFieldDiffDto {
            field_label: k.clone(),
            current_value: old_map.get(k.as_str()).map(|s| (*s).to_owned()),
            proposed_value: v.clone(),
        })
        .collect()
}

fn build_usage_review_item(
    ticket: &Approval,
    paused: bool,
    can_resume: bool,
    now_secs: i64,
    now_ms: i64,
) -> PendingReviewItem {
    let remaining_ms = ticket
        .expires_at
        .saturating_duration_since(Instant::now())
        .as_millis() as i64;
    let remaining_secs = (remaining_ms.max(0) as u64) / 1000;
    let expires_at_ms = Some(now_ms + remaining_ms);
    let approve_label = if ticket.write_once {
        "Approve Write Once"
    } else if ticket.trusts_certificate {
        "Trust & Approve"
    } else {
        "Approve"
    }
    .to_owned();

    let requested_at = if ticket.requested > 0.0 {
        ticket.requested.round() as i64
    } else {
        now_secs
    };

    PendingReviewItem {
        request_id: format!("usage:{}", ticket.id),
        grant_id: None,
        kind: ReviewKind::UsageApproval,
        title: ticket.action.clone(),
        subtitle: ticket.destination.clone(),
        identity: ticket.identity.clone(),
        project: ticket.project.clone(),
        model: ticket.context.model.clone(),
        chat: ticket.context.chat.clone(),
        note: ticket.context.note.clone(),
        requested_at,
        expires_at_ms,
        approve_label,
        agent_paused: paused,
        can_resume,
        locked_vaults: Vec::new(),
        resources: Vec::new(),
        diff: None,
        extension_summary: None,
        edit_summary: None,
        usage_summary: Some(UsageSummaryDto {
            action: ticket.action.clone(),
            destination: ticket.destination.clone().unwrap_or_default(),
            scope: ticket.scope.clone(),
            caption: if ticket.write_once {
                "Approval applies to this one-time write operation only.".to_owned()
            } else {
                "Approval applies to this operation only.".to_owned()
            },
            trusts_certificate: ticket.trusts_certificate,
            write_once: ticket.write_once,
            ssh_operation: ticket.ssh_operation,
            reuse_minutes: if ticket.reuse_minutes > 0 {
                Some(clamp_u32_to_u16(ticket.reuse_minutes))
            } else {
                None
            },
            expires_in_seconds: remaining_secs,
        }),
        technical_details: vec![("Ticket ID".to_owned(), ticket.id.to_string())],
    }
}

enum ParsedReviewId {
    Grant { token_id: Uuid },
    Change { token_id: Uuid, change_id: Uuid },
    Extension { token_id: Uuid, extension_id: Uuid },
    Edit { token_id: Uuid, request_id: Uuid },
    Usage { ticket_id: i64 },
}

fn parse_review_request_id(request_id: &str) -> Result<ParsedReviewId, ServiceError> {
    let parts: Vec<&str> = request_id.split(':').collect();
    match parts.as_slice() {
        ["grant", tid] => Ok(ParsedReviewId::Grant {
            token_id: parse_uuid(tid, "Grant")?,
        }),
        ["change", tid, cid] => Ok(ParsedReviewId::Change {
            token_id: parse_uuid(tid, "Grant")?,
            change_id: parse_uuid(cid, "Permission change")?,
        }),
        ["extension", tid, eid] => Ok(ParsedReviewId::Extension {
            token_id: parse_uuid(tid, "Grant")?,
            extension_id: parse_uuid(eid, "Extension")?,
        }),
        ["edit", tid, rid] => Ok(ParsedReviewId::Edit {
            token_id: parse_uuid(tid, "Grant")?,
            request_id: parse_uuid(rid, "Edit request")?,
        }),
        ["usage", id_str] => {
            let ticket_id = id_str
                .parse::<i64>()
                .map_err(|_| ServiceError::NotFound(format!("Approval ticket {request_id}")))?;
            Ok(ParsedReviewId::Usage { ticket_id })
        }
        _ => Err(ServiceError::NotFound(format!(
            "Pending review {request_id}"
        ))),
    }
}

fn resolve_grant_choices(
    workspace: &Workspace,
    grants: &GrantStore,
    token_id: Uuid,
    change_id: Option<Uuid>,
    selected_resource_ids: &[String],
) -> Result<Vec<Choice>, ServiceError> {
    let record = grants
        .get(token_id)
        .ok_or_else(|| ServiceError::NotFound(format!("Grant {token_id}")))?;
    let items = match change_id {
        Some(cid) => {
            &record
                .change
                .as_ref()
                .filter(|ch| ch.id == cid && ch.status == ChangeStatus::Pending)
                .ok_or_else(|| ServiceError::NotFound(format!("Permission change {cid}")))?
                .items
        }
        None => &record.items,
    };

    let all_candidates: Vec<Vec<(String, Choice)>> = items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            grants
                .choices(workspace, item)
                .into_iter()
                .map(|ch| (candidate_id_for_choice(idx, &ch), ch))
                .collect()
        })
        .collect();

    for selected_id in selected_resource_ids {
        let valid = all_candidates
            .iter()
            .any(|group| group.iter().any(|(id, _)| id == selected_id));
        if !valid {
            return Err(ServiceError::Validation(format!(
                "Selected resource candidate `{selected_id}` does not match any pending candidate."
            )));
        }
    }

    let mut chosen = Vec::with_capacity(items.len());
    for (idx, group) in all_candidates.into_iter().enumerate() {
        if group.is_empty() {
            return Err(ServiceError::Conflict(
                "Unlock the target vault so requested resources can be resolved before approving."
                    .into(),
            ));
        }
        let prefix = format!("res:{idx}:");
        let requested_for_idx = selected_resource_ids
            .iter()
            .find(|id| id.starts_with(&prefix));
        let picked = if let Some(sel) = requested_for_idx {
            group
                .into_iter()
                .find(|(id, _)| id == sel)
                .map(|(_, ch)| ch)
                .ok_or_else(|| {
                    ServiceError::Validation(format!(
                        "Selected resource candidate `{sel}` is invalid."
                    ))
                })?
        } else if group.len() == 1 {
            group.into_iter().next().expect("checked non-empty").1
        } else {
            return Err(ServiceError::Validation(
                "Choose a matching entry or group for each ambiguous resource before approving."
                    .into(),
            ));
        };
        chosen.push(picked);
    }
    Ok(chosen)
}

fn matches_opt(needle: &Option<String>, candidates: &[Option<&str>]) -> bool {
    let Some(q) = needle.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let q = q.to_ascii_lowercase();
    candidates
        .iter()
        .flatten()
        .any(|val| val.to_ascii_lowercase().contains(&q))
}

const EDIT_ACTIVITY_STAGES: [&str; 4] = ["Request edit", "Apply edit", "Deny edit", "Cancel edit"];

const TOKEN_LIFECYCLE_EVENTS: [&str; 12] = [
    "Request token",
    "Approve token",
    "Deny token",
    "Disable token",
    "Re-enable token",
    "Remove token",
    "Request token permissions",
    "Approve token permissions",
    "Deny token permissions",
    "Request token extension",
    "Extend token",
    "Deny token extension",
];

fn edit_reference_from_scope<'a>(scope: Option<&'a str>, prefix: &str) -> Option<&'a str> {
    for part in scope?.split(" · ") {
        if let Some(rest) = part.strip_prefix(prefix) {
            let trimmed = rest.trim();
            if Uuid::parse_str(trimmed).is_ok() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn classify_activity_group(row: &keeper_policy::ActivityRow) -> (String, String) {
    let (stage, operation) = match row.action.split_once(" · ") {
        Some((s, op)) => (s, op),
        None => (row.action.as_str(), ""),
    };

    if let Some(tok) = row.token.as_deref().filter(|s| !s.is_empty()) {
        if let Some(wf) = row.workflow_id.as_deref().filter(|s| !s.is_empty()) {
            return (format!("workflow:{tok}:{wf}"), "Workflow".to_owned());
        }
        if EDIT_ACTIVITY_STAGES.contains(&stage) || row.edit_request_id.is_some() {
            if let Some(edit_id) = row
                .edit_request_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| edit_reference_from_scope(row.scope.as_deref(), "Edit request "))
            {
                let title = if !operation.is_empty() {
                    operation.to_owned()
                } else {
                    "Edit request".to_owned()
                };
                return (format!("edit:{tok}:{edit_id}"), title);
            }
        }
        if TOKEN_LIFECYCLE_EVENTS.contains(&row.action.as_str()) {
            return (format!("token:{tok}"), "Access token".to_owned());
        }
    }

    let comparable = row.action == "Discover resources"
        || (row.token.as_deref().is_some_and(|s| !s.is_empty())
            && (row.action == "List vaults"
                || (row.action == "List entries" && row.vault_id.is_some())
                || (stage == "Use password"
                    && row.vault_id.is_some()
                    && row.entry.is_some()
                    && row.destination.is_some())));
    if comparable {
        let key = format!(
            "operation:{}:{}:{}:{}:{}",
            row.token.as_deref().unwrap_or(""),
            row.action,
            row.vault_id.as_deref().unwrap_or(""),
            row.entry.as_deref().unwrap_or(""),
            row.destination.as_deref().unwrap_or(""),
        );
        return (key, row.action.clone());
    }

    (format!("event:{}", row.id), row.action.clone())
}

fn map_policy_activity_row(row: keeper_policy::ActivityRow, workspace: &Workspace) -> ActivityRow {
    let vault_id_str = row.vault_id.clone();
    let vault_name = row.vault.clone().or_else(|| {
        vault_id_str
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .and_then(|u| workspace.registry.get(u))
            .map(|r| r.name.clone())
    });

    let outcome_lower = row.outcome.to_ascii_lowercase();
    let outcome_tone = if matches!(
        outcome_lower.as_str(),
        "approved" | "succeeded" | "active" | "completed"
    ) {
        "success"
    } else if matches!(
        outcome_lower.as_str(),
        "denied" | "failed" | "error" | "blocked" | "revoked"
    ) {
        "failure"
    } else if matches!(outcome_lower.as_str(), "pending" | "dispatched") {
        "warning"
    } else {
        "muted"
    }
    .to_owned();

    let (group_key, group_title) = classify_activity_group(&row);

    ActivityRow {
        id: row.id,
        group_key,
        group_title,
        requested_at: row.requested.round() as i64,
        decided_at: row.decided.map(|ts| ts.round() as i64),
        completed_at: row.completed.map(|ts| ts.round() as i64),
        action: row.action,
        outcome: row.outcome,
        outcome_tone,
        identity: row.agent,
        project: row.project,
        model: row.model,
        chat: row.chat,
        chat_id: Some(row.chat_id),
        vault_id: vault_id_str,
        vault_name,
        group_id: row.group_id,
        group_name: row.folder,
        entry_id: row.entry,
        entry_title: row.entry_title,
        destination: row.destination,
        decision: row.decision,
        detail: row.detail,
        note: row.note,
        token_id: row.token,
        scope: row.scope,
        http_status: row.status.and_then(|s| u16::try_from(s).ok()),
        workflow_step: row.workflow_step,
        edit_request_id: row.edit_request_id,
    }
}

#[cfg(not(windows))]
fn current_effective_uid() -> std::io::Result<u32> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        return Ok(std::fs::metadata("/proc/self")?.uid());
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn live_config_defaults_and_error_scrubbing_hold() {
        let cfg = LiveWorkspaceConfig::default();
        #[cfg(windows)]
        assert!(cfg.broker_endpoint.starts_with(r"\\.\pipe\keeper-broker-"));
        #[cfg(not(windows))]
        assert!(cfg.broker_endpoint.ends_with("keeper-agent.sock"));

        let dir = tempdir().expect("tempdir");
        let custom = LiveWorkspaceConfig::for_data_dir(dir.path());
        assert_eq!(custom.data_dir, dir.path());
        #[cfg(windows)]
        assert_eq!(
            custom.broker_endpoint,
            LiveWorkspaceConfig::default_broker_endpoint(dir.path())
        );
        #[cfg(not(windows))]
        assert_eq!(
            custom.broker_endpoint,
            dir.path().join("keeper-agent.sock").to_string_lossy()
        );

        let cleaned = scrub_msg(
            "unlock failed for secret S3cr3t!Pass#123",
            &["S3cr3t!Pass#123"],
        );
        assert!(!cleaned.contains("S3cr3t!Pass#123"));
        assert!(cleaned.contains("[REDACTED]"));
    }
}
