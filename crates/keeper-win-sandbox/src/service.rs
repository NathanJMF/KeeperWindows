//! Windows service (`KeeperConnectService` / `KeeperBrokerService`) dispatcher
//! and privileged WFP Named Pipe server (`\\.\pipe\keeper-wfp-<OwnerSID>`).
//!
//! Enforces strict peer-SID verification (`caller SID == OwnerSID`) prior to
//! installing bounded `<= 30s` dynamic WFP ALE filters, with automatic timer-based
//! lease revocation and `FWPM_SESSION_FLAG_DYNAMIC` session cleanup on stop/crash.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;

use crate::ipc::{
    is_sid_allowed, validate_windows_sid, LocalConnection, LocalTransportServer, PipeServerConfig,
};
use crate::wfp::{
    build_wfp_pipe_sddl, read_wfp_request_line, wfp_pipe_path, WfpBackend, WfpFilterPlan,
    WfpHelperResponse,
};
use crate::{Result, SandboxError};

/// Windows service name for the unprivileged broker / MCP Named Pipe host.
pub const KEEPER_CONNECT_SERVICE_NAME: &str = "KeeperConnectService";

/// Windows service name for the privileged dynamic WFP ALE helper service.
pub const KEEPER_BROKER_SERVICE_NAME: &str = "KeeperBrokerService";

/// Supported Keeper Windows service personalities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeeperServiceKind {
    /// `KeeperConnectService`: MCP/broker connection service.
    Connect,
    /// `KeeperBrokerService`: privileged WFP ALE helper service.
    Broker,
}

impl KeeperServiceKind {
    /// Returns the canonical Windows SCM service name.
    pub const fn service_name(self) -> &'static str {
        match self {
            Self::Connect => KEEPER_CONNECT_SERVICE_NAME,
            Self::Broker => KEEPER_BROKER_SERVICE_NAME,
        }
    }
}

impl FromStr for KeeperServiceKind {
    type Err = SandboxError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            KEEPER_CONNECT_SERVICE_NAME => Ok(Self::Connect),
            KEEPER_BROKER_SERVICE_NAME | "KeeperWfpHelper" => Ok(Self::Broker),
            other => Err(SandboxError::Service(format!(
                "unknown Windows service name: {other}"
            ))),
        }
    }
}

/// Platform-independent Windows Service Control Manager lifecycle state tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceLifecycleState {
    Stopped,
    StartPending,
    Running,
    StopPending,
}

/// Thread-safe SCM state transition tracker with shutdown broadcast channel.
pub struct ServiceLifecycle {
    kind: KeeperServiceKind,
    state: Mutex<ServiceLifecycleState>,
    shutdown_tx: watch::Sender<bool>,
}

impl ServiceLifecycle {
    /// Creates a new service lifecycle controller in `Stopped` state.
    pub fn new(kind: KeeperServiceKind) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            kind,
            state: Mutex::new(ServiceLifecycleState::Stopped),
            shutdown_tx,
        }
    }

    /// Returns which Keeper service this controller tracks.
    pub fn kind(&self) -> KeeperServiceKind {
        self.kind
    }

    /// Returns the current lifecycle state.
    pub fn state(&self) -> ServiceLifecycleState {
        *self.state.lock()
    }

    /// Transitions to `StartPending`.
    pub fn mark_starting(&self) {
        *self.state.lock() = ServiceLifecycleState::StartPending;
    }

    /// Transitions to `Running`.
    pub fn mark_running(&self) {
        *self.state.lock() = ServiceLifecycleState::Running;
    }

    /// Requests shutdown and transitions to `StopPending`.
    pub fn request_stop(&self) {
        *self.state.lock() = ServiceLifecycleState::StopPending;
        let _ = self.shutdown_tx.send(true);
    }

    /// Marks the service completely stopped.
    pub fn mark_stopped(&self) {
        *self.state.lock() = ServiceLifecycleState::Stopped;
    }

    /// Subscribes to shutdown notifications.
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }
}

/// Builds the hardened [`PipeServerConfig`] for `\\.\pipe\keeper-wfp-<OwnerSID>`,
/// permitting ONLY `owner_sid` as a connected client and `SYSTEM` as pipe owner.
pub fn wfp_pipe_server_config(owner_sid: &str) -> Result<PipeServerConfig> {
    let owner = validate_windows_sid(owner_sid)?;
    let path = wfp_pipe_path(owner)?;
    let sddl = build_wfp_pipe_sddl(owner)?;
    PipeServerConfig::new(path, sddl, vec![owner.to_owned()])
}

/// Async WFP helper Named Pipe server enforcing `caller SID == OwnerSID` and `<= 30s` leases.
pub struct WfpPipeServer<T: LocalTransportServer, B: WfpBackend + 'static> {
    owner_sid: String,
    transport: Arc<T>,
    backend: Arc<B>,
}

impl<T: LocalTransportServer, B: WfpBackend + 'static> WfpPipeServer<T, B> {
    /// Creates a new WFP pipe server bound to `owner_sid`.
    pub fn new(owner_sid: impl Into<String>, transport: Arc<T>, backend: Arc<B>) -> Result<Self> {
        let owner_sid = owner_sid.into();
        validate_windows_sid(&owner_sid)?;
        Ok(Self {
            owner_sid,
            transport,
            backend,
        })
    }

    /// Returns the expected owner SID enforced on every connection.
    pub fn owner_sid(&self) -> &str {
        &self.owner_sid
    }

    /// Returns the transport endpoint (`\\.\pipe\keeper-wfp-<OwnerSID>` or Unix socket).
    pub fn endpoint(&self) -> &str {
        self.transport.endpoint()
    }

    /// Accepts and handles a single client connection, returning [`SandboxError::UnauthorizedClient`]
    /// before reading any payload bytes if the OS peer SID does not match `OwnerSID`.
    pub async fn serve_one(&self) -> Result<()> {
        self.backend.reap_expired();
        let conn = self.transport.accept().await?;
        self.handle_connection(conn).await
    }

    /// Runs the WFP pipe server accept loop until `shutdown_rx` becomes `true`.
    ///
    /// Joins all active keepalive connection handlers before returning so controlled SCM shutdown
    /// closes every keepalive pipe and gives the broker's watcher time to terminate sandboxed
    /// AppContainer jobs before the dynamic WFP session is torn down.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) -> Result<()> {
        let mut handlers = tokio::task::JoinSet::new();
        loop {
            while handlers.try_join_next().is_some() {}
            self.backend.reap_expired();
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = self.transport.accept() => {
                    match accepted {
                        Ok(conn) => {
                            let owner_sid = self.owner_sid.clone();
                            let backend = Arc::clone(&self.backend);
                            let conn_shutdown = shutdown_rx.clone();
                            handlers.spawn(async move {
                                if let Err(err) =
                                    handle_wfp_connection(&owner_sid, &backend, conn, Some(conn_shutdown)).await
                                {
                                    tracing::warn!(error = %err, "WFP helper request rejected");
                                }
                            });
                        }
                        Err(SandboxError::UnauthorizedClient { pid, sid }) => {
                            tracing::warn!(pid, %sid, "rejected unauthorized WFP pipe client");
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "transient WFP pipe accept failure");
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    }
                }
            }
        }
        // Drain active keepalive handlers before dropping the dynamic WFP session so each
        // handler closes its keepalive pipe and waits its grace window prior to filter teardown.
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while handlers.join_next().await.is_some() {}
        })
        .await;
        Ok(())
    }

    async fn handle_connection(&self, conn: LocalConnection) -> Result<()> {
        handle_wfp_connection(&self.owner_sid, &self.backend, conn, None).await
    }
}

async fn handle_wfp_connection<B: WfpBackend + 'static>(
    owner_sid: &str,
    backend: &Arc<B>,
    mut conn: LocalConnection,
    mut shutdown_rx: Option<watch::Receiver<bool>>,
) -> Result<()> {
    // Defense-in-depth: re-verify OS-authenticated peer SID equals `OwnerSID`.
    if !is_sid_allowed(&conn.peer.sid, &[owner_sid.to_owned()])? {
        return Err(SandboxError::UnauthorizedClient {
            pid: conn.peer.pid,
            sid: conn.peer.sid,
        });
    }

    let req = match read_wfp_request_line(&mut conn).await {
        Ok(req) => req,
        Err(err) => {
            let _ = write_response(&mut conn, &WfpHelperResponse::failure(err.to_string())).await;
            return Err(err);
        }
    };

    if let Err(err) = req.validate(&conn.peer, owner_sid) {
        let _ = write_response(&mut conn, &WfpHelperResponse::failure(err.to_string())).await;
        return Err(err);
    }

    if let Some(lease_id) = req.revoke_lease_id.as_deref() {
        let resp = match backend.revoke_lease(lease_id) {
            Ok(()) => WfpHelperResponse::success(lease_id.to_owned(), Vec::new(), 0),
            Err(err) => WfpHelperResponse::failure(err.to_string()),
        };
        write_response(&mut conn, &resp).await?;
        return Ok(());
    }

    let plan = match WfpFilterPlan::new(&req.app_container_sid, req.relay_port, req.lifetime_sec) {
        Ok(plan) => plan,
        Err(err) => {
            let _ = write_response(&mut conn, &WfpHelperResponse::failure(err.to_string())).await;
            return Err(err);
        }
    };

    match backend.install_filters(&plan) {
        Ok(lease) => {
            let lease_id = lease.lease_id.clone();
            let ttl = Duration::from_secs(lease.lifetime_sec as u64);
            let resp =
                WfpHelperResponse::success(lease.lease_id, lease.filter_ids, lease.lifetime_sec);

            if req.keepalive {
                // Write response WITHOUT closing the pipe; hold the pipe open until the broker
                // disconnects (normal completion or broker crash), TTL expires, or service stops.
                let wire = resp.to_wire_line()?;
                conn.write_all(&wire).await?;
                conn.flush().await?;

                let mut probe = [0u8; 16];
                let wait_eof = async {
                    loop {
                        match tokio::io::AsyncReadExt::read(&mut conn, &mut probe).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => continue,
                        }
                    }
                };
                let keepalive_ttl = ttl.saturating_sub(Duration::from_millis(250));
                let broker_closed = if let Some(ref mut rx) = shutdown_rx {
                    if *rx.borrow() {
                        false
                    } else {
                        tokio::select! {
                            _ = wait_eof => true,
                            _ = tokio::time::sleep(keepalive_ttl) => false,
                            _ = rx.changed() => false,
                        }
                    }
                } else {
                    tokio::select! {
                        _ = wait_eof => true,
                        _ = tokio::time::sleep(keepalive_ttl) => false,
                    }
                };
                // Close/drop the keepalive pipe BEFORE revoking WFP filters on TTL expiry or
                // service shutdown so the broker's watcher detects EOF and terminates the
                // AppContainer Job Object before any filter is lifted (and strictly before
                // `reap_expired()` can delete the lease at `ttl`).
                let _ = conn.shutdown().await;
                drop(conn);
                if !broker_closed {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                let _ = backend.revoke_lease(&lease_id);
                Ok(())
            } else {
                // Schedule automatic lease revocation after bounded lifetime.
                let backend_bg = Arc::clone(backend);
                tokio::spawn(async move {
                    tokio::time::sleep(ttl).await;
                    let _ = backend_bg.revoke_lease(&lease_id);
                });
                write_response(&mut conn, &resp).await?;
                Ok(())
            }
        }
        Err(err) => {
            let _ = write_response(&mut conn, &WfpHelperResponse::failure(err.to_string())).await;
            Err(err)
        }
    }
}

async fn write_response(conn: &mut LocalConnection, resp: &WfpHelperResponse) -> Result<()> {
    let wire = resp.to_wire_line()?;
    conn.write_all(&wire).await?;
    conn.flush().await?;
    let _ = conn.shutdown().await;
    Ok(())
}

#[cfg(windows)]
pub mod windows_scm {
    //! Win32 Service Control Manager (`advapi32.dll`) dispatcher for `KeeperConnectService`
    //! and `KeeperBrokerService`.

    use std::ffi::c_void;
    use std::sync::{Arc, OnceLock};

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    use super::{wfp_pipe_server_config, KeeperServiceKind, ServiceLifecycle, WfpPipeServer};
    use crate::ipc::windows_pipe::WindowsNamedPipeServer;
    use crate::wfp::windows_wfp::WindowsWfpManager;
    use crate::{Result, SandboxError};

    struct ScmContext {
        lifecycle: Arc<ServiceLifecycle>,
        service_name: String,
        owner_sid: String,
        status_handle: parking_lot::Mutex<Option<usize>>,
    }

    static ACTIVE_SCM: OnceLock<Arc<ScmContext>> = OnceLock::new();

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn report_status(
        handle: SERVICE_STATUS_HANDLE,
        state: SERVICE_STATUS_CURRENT_STATE,
        exit_code: u32,
        wait_hint_ms: u32,
    ) {
        let accepted = if state == SERVICE_START_PENDING || state == SERVICE_STOPPED {
            0
        } else {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint_ms,
        };
        unsafe {
            let _ = SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        dwcontrol: u32,
        _dweventtype: u32,
        _lpeventdata: *mut c_void,
        lpcontext: *mut c_void,
    ) -> u32 {
        if lpcontext.is_null() {
            return NO_ERROR.0;
        }
        let ctx = &*(lpcontext as *const ScmContext);
        if matches!(dwcontrol, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN) {
            ctx.lifecycle.request_stop();
            if let Some(raw_handle) = *ctx.status_handle.lock() {
                report_status(
                    SERVICE_STATUS_HANDLE(raw_handle as *mut c_void),
                    SERVICE_STOP_PENDING,
                    0,
                    3_000,
                );
            }
        }
        NO_ERROR.0
    }

    unsafe extern "system" fn service_main(
        _dwnumservicesargs: u32,
        _lpserviceargvectors: *mut PWSTR,
    ) {
        let Some(ctx) = ACTIVE_SCM.get().cloned() else {
            return;
        };
        let name_w = to_wide_null(&ctx.service_name);
        let Ok(status_handle) = RegisterServiceCtrlHandlerExW(
            PCWSTR(name_w.as_ptr()),
            Some(service_ctrl_handler),
            Some(Arc::as_ptr(&ctx).cast()),
        ) else {
            return;
        };
        *ctx.status_handle.lock() = Some(status_handle.0 as usize);

        ctx.lifecycle.mark_starting();
        report_status(status_handle, SERVICE_START_PENDING, 0, 3_000);

        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(_) => {
                ctx.lifecycle.mark_stopped();
                report_status(status_handle, SERVICE_STOPPED, 1, 0);
                return;
            }
        };

        let exit_code = rt.block_on(async {
            let shutdown_rx = ctx.lifecycle.subscribe_shutdown();
            match ctx.lifecycle.kind() {
                KeeperServiceKind::Broker => {
                    let Ok(pipe_cfg) = wfp_pipe_server_config(&ctx.owner_sid) else {
                        return 1;
                    };
                    let Ok(pipe_srv) = WindowsNamedPipeServer::bind(pipe_cfg) else {
                        return 1;
                    };
                    let Ok(wfp_mgr) = WindowsWfpManager::open_dynamic() else {
                        return 1;
                    };
                    let server = match WfpPipeServer::new(
                        ctx.owner_sid.clone(),
                        Arc::new(pipe_srv),
                        Arc::new(wfp_mgr),
                    ) {
                        Ok(s) => s,
                        Err(_) => return 1,
                    };
                    ctx.lifecycle.mark_running();
                    report_status(status_handle, SERVICE_RUNNING, 0, 0);
                    if server.run(shutdown_rx).await.is_err() {
                        return 1;
                    }
                    0
                }
                KeeperServiceKind::Connect => {
                    ctx.lifecycle.mark_running();
                    report_status(status_handle, SERVICE_RUNNING, 0, 0);
                    let mut rx = shutdown_rx;
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                    0
                }
            }
        });

        ctx.lifecycle.mark_stopped();
        report_status(status_handle, SERVICE_STOPPED, exit_code, 0);
    }

    /// Registers and runs the Windows Service Control Manager dispatch loop for `kind`
    /// using its canonical SCM service name.
    pub fn run_windows_service_dispatcher(
        kind: KeeperServiceKind,
        owner_sid: String,
    ) -> Result<()> {
        run_windows_service_dispatcher_named(kind, kind.service_name().to_owned(), owner_sid)
    }

    /// Registers and runs the Windows Service Control Manager dispatch loop for `kind`
    /// using the exact SCM `service_name` registered with Windows (e.g. `KeeperWfpHelper`).
    pub fn run_windows_service_dispatcher_named(
        kind: KeeperServiceKind,
        service_name: String,
        owner_sid: String,
    ) -> Result<()> {
        crate::ipc::validate_windows_sid(&owner_sid)?;
        if service_name.trim().is_empty() || service_name.contains('\0') {
            return Err(SandboxError::Service("invalid Windows service name".into()));
        }
        let ctx = Arc::new(ScmContext {
            lifecycle: Arc::new(ServiceLifecycle::new(kind)),
            service_name: service_name.clone(),
            owner_sid,
            status_handle: parking_lot::Mutex::new(None),
        });
        ACTIVE_SCM
            .set(ctx)
            .map_err(|_| SandboxError::Service("SCM dispatcher already initialized".into()))?;

        let mut name_w = to_wide_null(&service_name);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(name_w.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];

        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
            .map_err(|e| SandboxError::Service(format!("StartServiceCtrlDispatcherW failed: {e}")))
    }

    type GenericServiceFn = Box<dyn FnOnce(tokio::sync::watch::Receiver<bool>) -> u32 + Send>;

    struct GenericScmContext {
        service_name: String,
        shutdown_tx: tokio::sync::watch::Sender<bool>,
        status_handle: parking_lot::Mutex<Option<usize>>,
        runner: parking_lot::Mutex<Option<GenericServiceFn>>,
    }

    static ACTIVE_GENERIC_SCM: OnceLock<Arc<GenericScmContext>> = OnceLock::new();

    unsafe extern "system" fn generic_service_ctrl_handler(
        dwcontrol: u32,
        _dweventtype: u32,
        _lpeventdata: *mut c_void,
        lpcontext: *mut c_void,
    ) -> u32 {
        if lpcontext.is_null() {
            return NO_ERROR.0;
        }
        let ctx = &*(lpcontext as *const GenericScmContext);
        if matches!(dwcontrol, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN) {
            let _ = ctx.shutdown_tx.send(true);
            if let Some(raw_handle) = *ctx.status_handle.lock() {
                report_status(
                    SERVICE_STATUS_HANDLE(raw_handle as *mut c_void),
                    SERVICE_STOP_PENDING,
                    0,
                    3_000,
                );
            }
        }
        NO_ERROR.0
    }

    unsafe extern "system" fn generic_service_main(
        _dwnumservicesargs: u32,
        _lpserviceargvectors: *mut PWSTR,
    ) {
        let Some(ctx) = ACTIVE_GENERIC_SCM.get().cloned() else {
            return;
        };
        let name_w = to_wide_null(&ctx.service_name);
        let Ok(status_handle) = RegisterServiceCtrlHandlerExW(
            PCWSTR(name_w.as_ptr()),
            Some(generic_service_ctrl_handler),
            Some(Arc::as_ptr(&ctx).cast()),
        ) else {
            return;
        };
        *ctx.status_handle.lock() = Some(status_handle.0 as usize);
        report_status(status_handle, SERVICE_START_PENDING, 0, 3_000);
        report_status(status_handle, SERVICE_RUNNING, 0, 0);

        let rx = ctx.shutdown_tx.subscribe();
        let exit_code = match ctx.runner.lock().take() {
            Some(f) => f(rx),
            None => 1,
        };
        report_status(status_handle, SERVICE_STOPPED, exit_code, 0);
    }

    /// Runs an arbitrary blocking/Tokio service callback under Windows Service Control Manager
    /// (used by `keeper-runner.exe --service KeeperRunner` under `NT SERVICE\KeeperRunner`).
    pub fn run_windows_service_callback<F>(service_name: String, run_fn: F) -> Result<()>
    where
        F: FnOnce(tokio::sync::watch::Receiver<bool>) -> u32 + Send + 'static,
    {
        if service_name.trim().is_empty() || service_name.contains('\0') {
            return Err(SandboxError::Service("invalid Windows service name".into()));
        }
        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        let ctx = Arc::new(GenericScmContext {
            service_name: service_name.clone(),
            shutdown_tx,
            status_handle: parking_lot::Mutex::new(None),
            runner: parking_lot::Mutex::new(Some(Box::new(run_fn))),
        });
        ACTIVE_GENERIC_SCM.set(ctx).map_err(|_| {
            SandboxError::Service("generic SCM dispatcher already initialized".into())
        })?;

        let mut name_w = to_wide_null(&service_name);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(name_w.as_mut_ptr()),
                lpServiceProc: Some(generic_service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
            .map_err(|e| SandboxError::Service(format!("StartServiceCtrlDispatcherW failed: {e}")))
    }
}

/// Queries Windows Service Control Manager directly via native Win32 `OpenSCManagerW` +
/// `OpenServiceW` (no subprocess or environment variable lookup) to distinguish unambiguously
/// between an installed service (`Ok(true)`), a non-existent service
/// (`ERROR_SERVICE_DOES_NOT_EXIST` -> `Ok(false)`), and an unexpected SCM error (`Err(...)`),
/// so callers never silently downgrade on SCM failures or env spoofing.
#[cfg(windows)]
pub fn is_windows_service_installed(service_name: &str) -> Result<bool> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, WIN32_ERROR};
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
    };

    if service_name.trim().is_empty() || service_name.contains('\0') {
        return Err(SandboxError::Service("invalid Windows service name".into()));
    }
    let name_w: Vec<u16> = service_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| {
            SandboxError::Service(format!(
                "OpenSCManagerW failed while checking service '{service_name}': {e}"
            ))
        })?;
    let result = match unsafe { OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_STATUS) } {
        Ok(svc) => {
            let _ = unsafe { CloseServiceHandle(svc) };
            Ok(true)
        }
        Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
            Ok(false)
        }
        Err(err) => Err(SandboxError::Service(format!(
            "OpenServiceW failed for '{service_name}': {err}"
        ))),
    };
    let _ = unsafe { CloseServiceHandle(scm) };
    result
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::ipc::mock_pipe::MockPipeServer;
    use crate::ipc::LocalTransportClient;
    use crate::wfp::{MockWfpBackend, WfpHelperClient, WfpHelperRequest};

    const OWNER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";
    const EVIL_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-9999";
    const APP_SID: &str = "S-1-15-2-10-20-30-40-50-60-70";

    #[test]
    fn service_kind_names_and_lifecycle_transitions() {
        assert_eq!(
            KeeperServiceKind::from_str("KeeperConnectService").unwrap(),
            KeeperServiceKind::Connect
        );
        assert_eq!(
            KeeperServiceKind::from_str("KeeperBrokerService").unwrap(),
            KeeperServiceKind::Broker
        );
        assert_eq!(
            KeeperServiceKind::from_str("KeeperWfpHelper").unwrap(),
            KeeperServiceKind::Broker
        );
        assert!(KeeperServiceKind::from_str("OtherService").is_err());

        let lc = ServiceLifecycle::new(KeeperServiceKind::Broker);
        assert_eq!(lc.state(), ServiceLifecycleState::Stopped);
        let rx = lc.subscribe_shutdown();
        assert!(!*rx.borrow());
        lc.mark_starting();
        lc.mark_running();
        assert_eq!(lc.state(), ServiceLifecycleState::Running);
        lc.request_stop();
        assert!(*rx.borrow());
        assert_eq!(lc.state(), ServiceLifecycleState::StopPending);
        lc.mark_stopped();
        assert_eq!(lc.state(), ServiceLifecycleState::Stopped);
    }

    #[tokio::test]
    async fn wfp_pipe_server_validates_owner_sid_installs_bounded_filters_and_auto_expires() {
        let pipe_cfg = wfp_pipe_server_config(OWNER_SID).unwrap();
        let transport = Arc::new(MockPipeServer::bind(pipe_cfg));
        let backend = Arc::new(MockWfpBackend::new());
        let server = Arc::new(
            WfpPipeServer::new(OWNER_SID, Arc::clone(&transport), Arc::clone(&backend)).unwrap(),
        );

        // 1. Unauthorized caller SID must fail BEFORE reading any bytes.
        let evil_client = transport.client_for_peer(777, EVIL_SID);
        let _evil_stream = evil_client.connect(server.endpoint()).await.unwrap();
        let err = server.serve_one().await.unwrap_err();
        assert!(matches!(
            err,
            SandboxError::UnauthorizedClient { pid: 777, .. }
        ));
        assert_eq!(transport.bytes_read_from_rejected(), 0);
        assert_eq!(backend.active_lease_count(), 0);

        // 2. Authorized owner SID receives 4 dynamic filters with bounded <= 30s lifetime.
        let owner_client = transport.client_for_peer(888, OWNER_SID);
        let helper = WfpHelperClient::new(owner_client.clone(), server.endpoint());
        let req = WfpHelperRequest::new_install(APP_SID, 49333, 1, 888, OWNER_SID);

        let srv_one = {
            let server = Arc::clone(&server);
            tokio::spawn(async move { server.serve_one().await })
        };
        let resp = helper.send_request(&req).await.unwrap();
        srv_one.await.unwrap().unwrap();

        assert!(resp.ok);
        assert_eq!(resp.filter_ids.len(), 4);
        assert_eq!(resp.lifetime_sec, 1);
        assert_eq!(backend.active_lease_count(), 1);

        // 3. Over-limit lifetime (> 30s) is rejected cleanly.
        let bad_req = WfpHelperRequest::new_install(APP_SID, 49333, 31, 888, OWNER_SID);
        let srv_two = {
            let server = Arc::clone(&server);
            tokio::spawn(async move { server.serve_one().await })
        };
        assert!(helper.send_request(&bad_req).await.is_err());
        assert!(srv_two.await.unwrap().is_err());

        // 4. Auto-expiration revokes the 1s lease cleanly.
        tokio::time::sleep(Duration::from_millis(1150)).await;
        assert_eq!(backend.active_lease_count(), 0);
    }

    #[tokio::test]
    async fn wfp_pipe_server_shutdown_closes_keepalive_pipe_and_joins_handler() {
        let pipe_cfg = wfp_pipe_server_config(OWNER_SID).unwrap();
        let transport = Arc::new(MockPipeServer::bind(pipe_cfg));
        let backend = Arc::new(MockWfpBackend::new());
        let server = Arc::new(
            WfpPipeServer::new(OWNER_SID, Arc::clone(&transport), Arc::clone(&backend)).unwrap(),
        );
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let srv_task = {
            let server = Arc::clone(&server);
            tokio::spawn(async move { server.run(shutdown_rx).await })
        };

        let owner_client = transport.client_for_peer(889, OWNER_SID);
        let helper = WfpHelperClient::new(owner_client, server.endpoint());
        let req = WfpHelperRequest::new_install(APP_SID, 49334, 15, 889, OWNER_SID);
        let (resp, mut monitor) = helper.install_lease_monitored(&req).await.unwrap();
        assert!(resp.ok);
        assert_eq!(backend.active_lease_count(), 1);

        // Trigger controlled service shutdown: handler must close the keepalive pipe FIRST,
        // wait its grace pause, revoke the lease, and be joined before `server.run()` returns.
        shutdown_tx.send(true).unwrap();

        tokio::time::timeout(Duration::from_secs(1), monitor.wait_for_helper_exit())
            .await
            .expect("broker watcher must observe keepalive EOF immediately on service shutdown");
        srv_task
            .await
            .expect("server task should not panic")
            .expect("server shutdown should succeed");
        assert_eq!(backend.active_lease_count(), 0);
    }
}
