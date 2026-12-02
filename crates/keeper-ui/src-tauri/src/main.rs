//! Tauri v2 desktop host for KeeperWindows (`keeper.exe`).
//!
//! Enforces strict WebView2 boundaries:
//! - Content Security Policy locked to `'self'` in `tauri.conf.json`
//! - External `on_navigation` and `on_new_window` blocked across all windows
//! - Single-instance activation via `tauri-plugin-single-instance`
//! - System tray (`Status`, `Open Keeper`, `Pause/Resume Agent Access`, `Quit`)
//! - Pre-warmed, reused `review` modal window backed by `keeper_ui::require_mouse_decisions`

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use keeper_ui::{
    is_allowed_navigation_url, spawn_session_lock_watcher, start_broker_server,
    start_mcp_connect_bridge, AccessSettingsDto, ActivityFilter, ActivityRow, AgentStatusDto,
    ClientIntegrationInstallResult, ClipboardCopyReceipt, CreateEntryInput, CreateGroupInput,
    EntryDetail, EntryRow, GrantRow, GrantStatus, GroupNode, LiveWorkspaceConfig,
    LiveWorkspaceService, MockWorkspaceService, PendingReviewItem, ReviewDecisionInput,
    ReviewDecisionOutcome, RunningBrokerServer, RunningMcpRunner, SessionWatcherHandle,
    SettingsUpdateDto, UpdateApplyOutcome, UpdateCheckOutcome, UpdateEntryInput, VaultSummary,
    WorkspaceService,
};
use parking_lot::Mutex;
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
    webview::NewWindowResponse,
    AppHandle, Emitter, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

struct TrayMenuHandles {
    status_item: MenuItem<tauri::Wry>,
    toggle_pause_item: MenuItem<tauri::Wry>,
}

struct AppState {
    service: Arc<dyn WorkspaceService>,
    live_service: Option<Arc<LiveWorkspaceService>>,
    broker_server: Mutex<Option<RunningBrokerServer>>,
    mcp_runner: Mutex<Option<RunningMcpRunner>>,
    session_watcher: Mutex<Option<SessionWatcherHandle>>,
    poller_stop: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    tray_handles: Mutex<Option<TrayMenuHandles>>,
}

impl AppState {
    fn new(
        service: Arc<dyn WorkspaceService>,
        live_service: Option<Arc<LiveWorkspaceService>>,
    ) -> Self {
        Self {
            service,
            live_service,
            broker_server: Mutex::new(None),
            mcp_runner: Mutex::new(None),
            session_watcher: Mutex::new(None),
            poller_stop: Mutex::new(None),
            tray_handles: Mutex::new(None),
        }
    }
}

fn is_demo_mode_requested() -> bool {
    let cli_demo = std::env::args()
        .skip(1)
        .any(|arg| arg == "--demo" || arg == "--mock");
    let env_demo = std::env::var("KEEPER_UI_DEMO").ok().as_deref() == Some("1");
    cli_demo || env_demo
}

fn map_err(err: keeper_ui::ServiceError) -> String {
    err.to_string()
}

fn sync_tray_from_status(app: &AppHandle, state: &AppState, status: &AgentStatusDto) {
    if let Some(handles) = state.tray_handles.lock().as_ref() {
        let status_label = if status.desktop_locked {
            "Status: Desktop Locked".to_string()
        } else if status.agent_paused {
            if status.pending_count > 0 {
                format!("Status: Paused · {} pending", status.pending_count)
            } else {
                "Status: Agent Access Paused".to_string()
            }
        } else if status.pending_count > 0 {
            format!("Status: Active · {} pending", status.pending_count)
        } else {
            "Status: Agent Access Active".to_string()
        };
        let pause_label = if status.agent_paused {
            "Resume Agent Access"
        } else {
            "Pause Agent Access"
        };
        let _ = handles.status_item.set_text(status_label);
        let _ = handles.toggle_pause_item.set_text(pause_label);
        let _ = handles
            .toggle_pause_item
            .set_enabled(status.broker_enabled && !status.desktop_locked);
    }
    if let Some(tray) = app.tray_by_id("keeper-tray") {
        let _ = tray.set_tooltip(Some(&status.tray_tooltip));
    }
    let _ = app.emit("workspace:status", status);
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[tauri::command]
async fn get_status(state: State<'_, AppState>) -> Result<AgentStatusDto, String> {
    state.service.get_status().await.map_err(map_err)
}

#[tauri::command]
async fn list_vaults(state: State<'_, AppState>) -> Result<Vec<VaultSummary>, String> {
    state.service.list_vaults().await.map_err(map_err)
}

#[tauri::command]
async fn list_groups(
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<Vec<GroupNode>, String> {
    state.service.list_groups(&vault_id).await.map_err(map_err)
}

#[tauri::command]
async fn list_entries(
    state: State<'_, AppState>,
    vault_id: String,
    group_id: Option<String>,
    query: Option<String>,
) -> Result<Vec<EntryRow>, String> {
    state
        .service
        .list_entries(&vault_id, group_id.as_deref(), query.as_deref())
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn get_entry_detail(
    state: State<'_, AppState>,
    vault_id: String,
    entry_id: String,
) -> Result<EntryDetail, String> {
    state
        .service
        .get_entry_detail(&vault_id, &entry_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn copy_entry_password(
    state: State<'_, AppState>,
    vault_id: String,
    entry_id: String,
) -> Result<ClipboardCopyReceipt, String> {
    state
        .service
        .copy_entry_password(&vault_id, &entry_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn copy_entry_totp(
    state: State<'_, AppState>,
    vault_id: String,
    entry_id: String,
) -> Result<ClipboardCopyReceipt, String> {
    state
        .service
        .copy_entry_totp(&vault_id, &entry_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn unlock_vault(
    state: State<'_, AppState>,
    vault_id: String,
    password: Option<String>,
    remember: bool,
) -> Result<VaultSummary, String> {
    state
        .service
        .unlock_vault(&vault_id, password, remember)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn lock_vault(state: State<'_, AppState>, vault_id: String) -> Result<VaultSummary, String> {
    state.service.lock_vault(&vault_id).await.map_err(map_err)
}

#[tauri::command]
async fn forget_saved_password(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<VaultSummary, String> {
    let summary = state
        .service
        .forget_saved_password(&vault_id)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(summary)
}

#[tauri::command]
async fn lock_all_vaults(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    state.service.lock_all_vaults().await.map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    Ok(())
}

#[tauri::command]
async fn unlock_all_vaults(state: State<'_, AppState>) -> Result<Vec<VaultSummary>, String> {
    state.service.unlock_all_vaults().await.map_err(map_err)
}

#[tauri::command]
async fn add_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    name: Option<String>,
    database_path: String,
    key_file_path: Option<String>,
) -> Result<VaultSummary, String> {
    let summary = state
        .service
        .add_vault(name, database_path, key_file_path)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(summary)
}

#[tauri::command]
async fn remove_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<(), String> {
    state
        .service
        .remove_vault(&vault_id)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    let _ = app.emit("workspace:refresh", &());
    Ok(())
}

#[tauri::command]
async fn create_entry(
    app: AppHandle,
    state: State<'_, AppState>,
    input: CreateEntryInput,
) -> Result<EntryDetail, String> {
    let detail = state.service.create_entry(input).await.map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(detail)
}

#[tauri::command]
async fn update_entry(
    app: AppHandle,
    state: State<'_, AppState>,
    input: UpdateEntryInput,
) -> Result<EntryDetail, String> {
    let detail = state.service.update_entry(input).await.map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(detail)
}

#[tauri::command]
async fn delete_entry(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    entry_id: String,
) -> Result<(), String> {
    state
        .service
        .delete_entry(&vault_id, &entry_id)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(())
}

#[tauri::command]
async fn create_group(
    app: AppHandle,
    state: State<'_, AppState>,
    input: CreateGroupInput,
) -> Result<GroupNode, String> {
    let node = state.service.create_group(input).await.map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(node)
}

#[tauri::command]
async fn delete_group(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: String,
    group_id: String,
) -> Result<(), String> {
    state
        .service
        .delete_group(&vault_id, &group_id)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(())
}

#[tauri::command]
async fn check_for_updates(state: State<'_, AppState>) -> Result<UpdateCheckOutcome, String> {
    state.service.check_for_updates().await.map_err(map_err)
}

#[tauri::command]
async fn apply_update(
    state: State<'_, AppState>,
    download_url: String,
    expected_sha256: Option<String>,
) -> Result<UpdateApplyOutcome, String> {
    state
        .service
        .apply_update(download_url, expected_sha256)
        .await
        .map_err(map_err)
}

#[cfg(windows)]
fn open_windows_file_picker(
    title: Option<String>,
    filter_name: Option<String>,
    filter_pattern: Option<String>,
) -> Result<Option<String>, String> {
    use std::ffi::c_void;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct OpenFileNameW {
        lStructSize: u32,
        hwndOwner: *mut c_void,
        hInstance: *mut c_void,
        lpstrFilter: *const u16,
        lpstrCustomFilter: *mut u16,
        nMaxCustFilter: u32,
        nFilterIndex: u32,
        lpstrFile: *mut u16,
        nMaxFile: u32,
        lpstrFileTitle: *mut c_void,
        nMaxFileTitle: u32,
        lpstrInitialDir: *const u16,
        lpstrTitle: *const u16,
        Flags: u32,
        nFileOffset: u16,
        nFileExtension: u16,
        lpstrDefExt: *const u16,
        lCustData: isize,
        lpfnHook: *const c_void,
        lpTemplateName: *const u16,
        pvReserved: *mut c_void,
        dwReserved: u32,
        FlagsEx: u32,
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
        fn CommDlgExtendedError() -> u32;
    }

    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;

    let label = filter_name.unwrap_or_else(|| "KeePass Databases (*.kdbx)".to_owned());
    let pattern = filter_pattern.unwrap_or_else(|| "*.kdbx".to_owned());
    let filter_str = format!("{label}\0{pattern}\0All Files (*.*)\0*.*\0\0");
    let filter_w: Vec<u16> = filter_str.encode_utf16().collect();

    let title_str = title.unwrap_or_else(|| "Select KeePass File".to_owned());
    let title_w: Vec<u16> = title_str.encode_utf16().chain(std::iter::once(0)).collect();

    let mut file_buf = vec![0u16; 4096];
    let mut ofn = OpenFileNameW {
        lStructSize: std::mem::size_of::<OpenFileNameW>() as u32,
        hwndOwner: std::ptr::null_mut(),
        hInstance: std::ptr::null_mut(),
        lpstrFilter: filter_w.as_ptr(),
        lpstrCustomFilter: std::ptr::null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buf.as_mut_ptr(),
        nMaxFile: file_buf.len() as u32,
        lpstrFileTitle: std::ptr::null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: std::ptr::null(),
        lpstrTitle: title_w.as_ptr(),
        Flags: OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: std::ptr::null(),
        lCustData: 0,
        lpfnHook: std::ptr::null(),
        lpTemplateName: std::ptr::null(),
        pvReserved: std::ptr::null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok != 0 {
        let nul = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        let selected = String::from_utf16_lossy(&file_buf[..nul]);
        if selected.trim().is_empty() {
            Ok(None)
        } else {
            Ok(Some(selected))
        }
    } else {
        let err = unsafe { CommDlgExtendedError() };
        if err == 0 {
            Ok(None)
        } else {
            Err(format!("Windows file picker failed (code 0x{err:04X})"))
        }
    }
}

#[tauri::command]
async fn pick_file(
    title: Option<String>,
    filter_name: Option<String>,
    filter_pattern: Option<String>,
) -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(move || {
            open_windows_file_picker(title, filter_name, filter_pattern)
        })
        .await
        .map_err(|e| format!("File picker task failed: {e}"))?
    }
    #[cfg(not(windows))]
    {
        let _ = (title, filter_name, filter_pattern);
        Ok(None)
    }
}

#[tauri::command]
async fn set_agent_paused(
    app: AppHandle,
    state: State<'_, AppState>,
    paused: bool,
) -> Result<AgentStatusDto, String> {
    let status = state
        .service
        .set_agent_paused(paused)
        .await
        .map_err(map_err)?;
    sync_tray_from_status(&app, &state, &status);
    Ok(status)
}

#[tauri::command]
async fn list_grants(
    state: State<'_, AppState>,
    query: Option<String>,
) -> Result<Vec<GrantRow>, String> {
    state
        .service
        .list_grants(query.as_deref())
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn extend_grant(
    state: State<'_, AppState>,
    grant_id: String,
    days: Option<u16>,
) -> Result<GrantRow, String> {
    state
        .service
        .extend_grant(&grant_id, days)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn set_grant_status(
    state: State<'_, AppState>,
    grant_id: String,
    status: GrantStatus,
) -> Result<GrantRow, String> {
    state
        .service
        .set_grant_status(&grant_id, status)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn reapprove_grant_credentials(
    state: State<'_, AppState>,
    grant_id: String,
) -> Result<GrantRow, String> {
    state
        .service
        .reapprove_grant_credentials(&grant_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn list_activity(
    state: State<'_, AppState>,
    filter: ActivityFilter,
) -> Result<Vec<ActivityRow>, String> {
    state.service.list_activity(&filter).await.map_err(map_err)
}

#[tauri::command]
async fn list_pending_reviews(
    state: State<'_, AppState>,
) -> Result<Vec<PendingReviewItem>, String> {
    state.service.list_pending_reviews().await.map_err(map_err)
}

#[tauri::command]
async fn open_review_modal(
    state: State<'_, AppState>,
    request_id: String,
) -> Result<PendingReviewItem, String> {
    state
        .service
        .open_review_modal(&request_id)
        .await
        .map_err(map_err)
}

fn push_review_window(app: &AppHandle, item: &PendingReviewItem) {
    if let Some(review_win) = app.get_webview_window("review") {
        let _ = review_win.emit("review:load", item);
        let _ = review_win.show();
        let _ = review_win.set_focus();
    }
}

#[tauri::command]
async fn open_review_window(
    app: AppHandle,
    state: State<'_, AppState>,
    request_id: String,
) -> Result<PendingReviewItem, String> {
    let item = state
        .service
        .open_review_modal(&request_id)
        .await
        .map_err(map_err)?;
    push_review_window(&app, &item);
    Ok(item)
}

#[tauri::command]
async fn submit_review_decision(
    app: AppHandle,
    state: State<'_, AppState>,
    input: ReviewDecisionInput,
) -> Result<ReviewDecisionOutcome, String> {
    let outcome = state
        .service
        .submit_review_decision(input)
        .await
        .map_err(map_err)?;
    if let Some(review_win) = app.get_webview_window("review") {
        let _ = review_win.hide();
    }
    sync_tray_from_status(&app, &state, &outcome.status);
    let _ = app.emit("workspace:refresh", &outcome);
    Ok(outcome)
}

#[tauri::command]
async fn close_review_modal(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    state.service.close_review_modal().await.map_err(map_err)?;
    if let Some(review_win) = app.get_webview_window("review") {
        let _ = review_win.hide();
    }
    Ok(())
}

#[tauri::command]
async fn get_settings(state: State<'_, AppState>) -> Result<AccessSettingsDto, String> {
    state.service.get_settings().await.map_err(map_err)
}

#[tauri::command]
async fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    patch: SettingsUpdateDto,
) -> Result<AccessSettingsDto, String> {
    let updated = state
        .service
        .update_settings(patch)
        .await
        .map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    Ok(updated)
}

#[tauri::command]
async fn install_client_integration(
    app: AppHandle,
    state: State<'_, AppState>,
    client_id: String,
) -> Result<ClientIntegrationInstallResult, String> {
    let result = state
        .service
        .install_client_integration(&client_id)
        .await
        .map_err(map_err)?;
    let _ = app.emit("workspace:refresh", &());
    Ok(result)
}

#[tauri::command]
async fn set_desktop_locked(
    app: AppHandle,
    state: State<'_, AppState>,
    locked: bool,
) -> Result<AgentStatusDto, String> {
    let status = state
        .service
        .set_desktop_locked(locked)
        .await
        .map_err(map_err)?;
    if locked {
        if let Some(review_win) = app.get_webview_window("review") {
            let _ = review_win.hide();
        }
    }
    sync_tray_from_status(&app, &state, &status);
    Ok(status)
}

fn navigation_guard_plugin() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri::plugin::Builder::new("keeper-navigation-guard")
        .on_navigation(|_webview, url| {
            let allowed = is_allowed_navigation_url(url.as_str(), cfg!(debug_assertions));
            if !allowed {
                tracing::warn!(%url, "Blocked disallowed WebView navigation");
            }
            allowed
        })
        .build()
}

fn prewarm_review_window(app: &AppHandle) -> tauri::Result<()> {
    if app.get_webview_window("review").is_some() {
        return Ok(());
    }
    let review_win = WebviewWindowBuilder::new(
        app,
        "review",
        WebviewUrl::App("index.html?mode=review".into()),
    )
    .title("Review Agent Request")
    .inner_size(640.0, 680.0)
    .resizable(true)
    .center()
    .always_on_top(true)
    .visible(false)
    .on_navigation(|url| {
        let allowed = is_allowed_navigation_url(url.as_str(), cfg!(debug_assertions));
        if !allowed {
            tracing::warn!(%url, "Blocked disallowed review modal navigation");
        }
        allowed
    })
    .on_new_window(|url, _features| {
        tracing::warn!(%url, "Blocked new window request from review modal");
        NewWindowResponse::Deny
    })
    .build()?;

    let app_handle = app.clone();
    review_win.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            // Keep the hardened review modal window pre-warmed and reusable.
            api.prevent_close();
            if let Some(win) = app_handle.get_webview_window("review") {
                let _ = win.hide();
            }
            let state = app_handle.state::<AppState>();
            let service = Arc::clone(&state.service);
            tauri::async_runtime::spawn(async move {
                let _ = service.close_review_modal().await;
            });
        }
    });

    Ok(())
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let status_item =
        MenuItem::with_id(app, "status", "Status: Initializing…", false, None::<&str>)?;
    let open_item = MenuItem::with_id(app, "open", "Open Keeper", true, None::<&str>)?;
    let pause_item = MenuItem::with_id(
        app,
        "toggle_pause",
        "Pause Agent Access",
        true,
        None::<&str>,
    )?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &sep1,
            &open_item,
            &pause_item,
            &sep2,
            &quit_item,
        ],
    )?;

    {
        let state = app.state::<AppState>();
        *state.tray_handles.lock() = Some(TrayMenuHandles {
            status_item,
            toggle_pause_item: pause_item,
        });
    }

    let mut tray_builder = TrayIconBuilder::with_id("keeper-tray")
        .menu(&menu)
        .tooltip("Keeper")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main_window(app),
            "toggle_pause" => {
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let state = app_handle.state::<AppState>();
                    if let Ok(current) = state.service.get_status().await {
                        if let Ok(next) =
                            state.service.set_agent_paused(!current.agent_paused).await
                        {
                            sync_tray_from_status(&app_handle, &state, &next);
                        }
                    }
                });
            }
            "quit" => {
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    shutdown_backend(&app_handle).await;
                    app_handle.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let tauri::tray::TrayIconEvent::DoubleClick { .. } = event {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        tray_builder = tray_builder.icon(icon);
    }
    tray_builder.build(app)?;

    Ok(())
}

async fn shutdown_backend(app: &AppHandle) {
    let state = app.state::<AppState>();
    if let Some(stop_tx) = state.poller_stop.lock().take() {
        let _ = stop_tx.send(true);
    }
    let runner = state.mcp_runner.lock().take();
    if let Some(mut runner) = runner {
        let _ = tokio::task::spawn_blocking(move || runner.shutdown()).await;
    }
    let _ = state.service.lock_all_vaults().await;
    let watcher = state.session_watcher.lock().take();
    if let Some(w) = watcher {
        w.stop();
    }
    let broker = state.broker_server.lock().take();
    if let Some(srv) = broker {
        srv.shutdown().await;
    }
}

fn next_popup_review_id(
    review_ids: &[String],
    seen_reviews: &mut HashSet<String>,
    popups_enabled: bool,
    desktop_locked: bool,
    modal_active: bool,
) -> Option<String> {
    if !popups_enabled {
        for id in review_ids {
            seen_reviews.insert(id.clone());
        }
        return None;
    }
    if desktop_locked || modal_active {
        return None;
    }
    review_ids
        .iter()
        .find(|id| !seen_reviews.contains(*id))
        .cloned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkspacePollSnapshot {
    pending_count: usize,
    desktop_locked: bool,
    agent_paused: bool,
    active_token_count: usize,
    unlocked_vault_count: usize,
    total_vault_count: usize,
    state_revision: u64,
    review_ids: Vec<String>,
}

impl WorkspacePollSnapshot {
    fn from_state(
        status: &AgentStatusDto,
        state_revision: u64,
        review_ids: Vec<String>,
    ) -> Self {
        Self {
            pending_count: status.pending_count,
            desktop_locked: status.desktop_locked,
            agent_paused: status.agent_paused,
            active_token_count: status.active_token_count,
            unlocked_vault_count: status.unlocked_vault_count,
            total_vault_count: status.total_vault_count,
            state_revision,
            review_ids,
        }
    }
}

fn spawn_workspace_poller(app: AppHandle) -> tokio::sync::watch::Sender<bool> {
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    tauri::async_runtime::spawn(async move {
        let mut seen_reviews: HashSet<String> = HashSet::new();
        let mut last_snapshot: Option<WorkspacePollSnapshot> = None;
        let mut change_rx = app.state::<AppState>().service.subscribe_state_changes();

        loop {
            if *stop_rx.borrow() {
                break;
            }

            // Mark the watch receiver seen before reading state so any mutation arriving while
            // we collect the snapshot triggers another immediate wakeup on the next loop pass.
            if let Some(rx) = change_rx.as_mut() {
                let _ = *rx.borrow_and_update();
            }

            let state = app.state::<AppState>();
            if let Ok(status) = state.service.get_status().await {
                let reviews_opt = if status.pending_count == 0 {
                    Some(Vec::new())
                } else {
                    state.service.list_pending_reviews().await.ok()
                };
                if let Some(reviews) = reviews_opt {
                    let review_ids: Vec<String> =
                        reviews.iter().map(|r| r.request_id.clone()).collect();
                    let current_ids: HashSet<String> = review_ids.iter().cloned().collect();
                    seen_reviews.retain(|id| current_ids.contains(id));

                    let state_revision = state.service.state_revision();
                    let snapshot = WorkspacePollSnapshot::from_state(
                        &status,
                        state_revision,
                        review_ids.clone(),
                    );
                    if last_snapshot.as_ref() != Some(&snapshot) {
                        sync_tray_from_status(&app, &state, &status);
                        if last_snapshot.is_some() {
                            let _ = app.emit("workspace:refresh", &());
                        }
                        last_snapshot = Some(snapshot);
                    }

                    let popups_enabled = state.service.request_popups_enabled();
                    let modal_active = state.service.has_active_review_modal();
                    if let Some(request_id) = next_popup_review_id(
                        &review_ids,
                        &mut seen_reviews,
                        popups_enabled,
                        status.desktop_locked,
                        modal_active,
                    ) {
                        if let Ok(opened) = state.service.open_review_modal(&request_id).await {
                            seen_reviews.insert(request_id);
                            push_review_window(&app, &opened);
                        }
                    }
                }
            }

            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                _ = async {
                    if let Some(rx) = change_rx.as_mut() {
                        let _ = rx.changed().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
        }
    });
    stop_tx
}

fn report_fatal_startup_error(title: &str, detail: &str) {
    tracing::error!("{title}: {detail}");
    eprintln!("{title}: {detail}");
    #[cfg(windows)]
    {
        use std::ffi::c_void;

        const MB_OK: u32 = 0x0000_0000;
        const MB_ICONERROR: u32 = 0x0000_0010;

        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(
                hwnd: *mut c_void,
                text: *const u16,
                caption: *const u16,
                utype: u32,
            ) -> i32;
        }

        let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        let detail_w: Vec<u16> = detail.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                detail_w.as_ptr(),
                title_w.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let (service, live_service): (Arc<dyn WorkspaceService>, Option<Arc<LiveWorkspaceService>>) =
        if is_demo_mode_requested() {
            tracing::info!("Starting Keeper desktop shell in explicit demo/mock mode.");
            (Arc::new(MockWorkspaceService::new()), None)
        } else {
            let mut config = LiveWorkspaceConfig::default();
            if config.install_dir.is_none() {
                config.install_dir = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()));
            }
            let live = match LiveWorkspaceService::open(config) {
                Ok(svc) => Arc::new(svc),
                Err(err) => {
                    report_fatal_startup_error(
                        "Keeper Failed to Start",
                        &format!(
                            "Keeper could not initialize its local workspace:\n\n{err}\n\nCheck permissions on your local Keeper data folder and try again."
                        ),
                    );
                    std::process::exit(1);
                }
            };
            let svc: Arc<dyn WorkspaceService> = live.clone();
            (svc, Some(live))
        };
    let app_state = AppState::new(service, live_service);

    let app = match tauri::Builder::default()
        .manage(app_state)
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            show_main_window(app);
        }))
        .plugin(navigation_guard_plugin())
        .setup(|app| {
            let handle = app.handle();
            prewarm_review_window(handle)?;
            setup_tray(handle)?;

            if let Some(main_win) = handle.get_webview_window("main") {
                let app_for_close = handle.clone();
                main_win.on_window_event(move |event| {
                    if let WindowEvent::CloseRequested { api, .. } = event {
                        // Hide to tray while Keeper stays resident; Quit menu exits cleanly.
                        api.prevent_close();
                        if let Some(win) = app_for_close.get_webview_window("main") {
                            let _ = win.hide();
                        }
                    }
                });
            }

            let app_for_init = handle.clone();
            tauri::async_runtime::spawn(async move {
                let state = app_for_init.state::<AppState>();
                if let Some(live) = state.live_service.as_ref().map(Arc::clone) {
                    match start_broker_server(&live) {
                        Ok(srv) => {
                            tracing::info!(
                                endpoint = srv.endpoint(),
                                "Keeper broker IPC server started."
                            );
                            *state.broker_server.lock() = Some(srv);
                        }
                        Err(err) => {
                            tracing::error!("Failed to bind Keeper broker IPC server: {err}");
                        }
                    }
                    let live_for_mcp = Arc::clone(&live);
                    let mcp_result = tauri::async_runtime::spawn_blocking(move || {
                        start_mcp_connect_bridge(&live_for_mcp)
                    })
                    .await;
                    match mcp_result {
                        Ok(Ok(runner)) => {
                            tracing::info!(
                                endpoint = runner.connect_endpoint(),
                                "Keeper MCP connect bridge started."
                            );
                            *state.mcp_runner.lock() = Some(runner);
                        }
                        Ok(Err(err)) => {
                            tracing::warn!("Keeper MCP connect bridge not started: {err}");
                        }
                        Err(err) => {
                            tracing::warn!(
                                "Keeper MCP connect bridge startup task panicked: {err}"
                            );
                        }
                    }
                    let watcher = spawn_session_lock_watcher(live.clone());
                    *state.session_watcher.lock() = Some(watcher);

                    if let (Ok(settings), Ok(status)) =
                        (live.get_settings().await, live.get_status().await)
                    {
                        if settings.start_unlocked && !status.desktop_locked {
                            match live.unlock_all_vaults().await {
                                Ok(_) => {
                                    let _ = app_for_init.emit("workspace:refresh", &());
                                }
                                Err(err) => {
                                    tracing::warn!("Start unlocked failed cleanly: {err}");
                                }
                            }
                        }
                    }
                }
                if let Ok(status) = state.service.get_status().await {
                    sync_tray_from_status(&app_for_init, &state, &status);
                }
                let stop_tx = spawn_workspace_poller(app_for_init.clone());
                *state.poller_stop.lock() = Some(stop_tx);
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            list_vaults,
            list_groups,
            list_entries,
            get_entry_detail,
            copy_entry_password,
            copy_entry_totp,
            unlock_vault,
            lock_vault,
            forget_saved_password,
            lock_all_vaults,
            unlock_all_vaults,
            add_vault,
            remove_vault,
            create_entry,
            update_entry,
            delete_entry,
            create_group,
            delete_group,
            check_for_updates,
            apply_update,
            pick_file,
            set_agent_paused,
            list_grants,
            extend_grant,
            set_grant_status,
            reapprove_grant_credentials,
            list_activity,
            list_pending_reviews,
            open_review_modal,
            open_review_window,
            submit_review_decision,
            close_review_modal,
            get_settings,
            update_settings,
            install_client_integration,
            set_desktop_locked,
        ])
        .build(tauri::generate_context!())
    {
        Ok(app) => app,
        Err(err) => {
            report_fatal_startup_error(
                "Keeper Desktop Initialization Error",
                &format!("Keeper could not initialize its desktop runtime (WebView2):\n\n{err}"),
            );
            std::process::exit(1);
        }
    };

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            tauri::async_runtime::block_on(shutdown_backend(app_handle));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poller_queues_simultaneous_reviews_and_respects_active_modal_and_lock() {
        let mut seen = HashSet::new();
        let reviews = vec!["usage:1".to_owned(), "usage:2".to_owned()];

        // Desktop locked: never pops and never drops reviews into `seen`.
        assert_eq!(
            next_popup_review_id(&reviews, &mut seen, true, true, false),
            None
        );
        assert!(seen.is_empty());

        // Unlocked and no active modal: pops ONLY the first review.
        let first = next_popup_review_id(&reviews, &mut seen, true, false, false);
        assert_eq!(first.as_deref(), Some("usage:1"));
        // Caller marks seen only after opening modal succeeds.
        seen.insert(first.unwrap());

        // While first modal is active: second review must NOT clobber it and must NOT be dropped.
        assert_eq!(
            next_popup_review_id(&reviews, &mut seen, true, false, true),
            None
        );
        assert!(!seen.contains("usage:2"));

        // Once first modal closes: second simultaneous review pops immediately!
        let second = next_popup_review_id(&reviews, &mut seen, true, false, false);
        assert_eq!(second.as_deref(), Some("usage:2"));
        seen.insert(second.unwrap());

        // Nothing left unseen.
        assert_eq!(
            next_popup_review_id(&reviews, &mut seen, true, false, false),
            None
        );
    }

    #[test]
    fn poller_marks_reviews_seen_when_popups_disabled() {
        let mut seen = HashSet::new();
        let reviews = vec!["grant:1".to_owned(), "grant:2".to_owned()];
        assert_eq!(
            next_popup_review_id(&reviews, &mut seen, false, false, false),
            None
        );
        assert!(seen.contains("grant:1"));
        assert!(seen.contains("grant:2"));
    }

    #[test]
    fn poller_snapshot_detects_broker_state_revision_changes_without_pending_reviews() {
        let status = AgentStatusDto {
            agent_paused: false,
            broker_enabled: true,
            desktop_locked: false,
            auto_approve_enabled: true,
            pending_count: 0,
            active_token_count: 1,
            unlocked_vault_count: 1,
            total_vault_count: 1,
            clipboard_clear_in_secs: None,
            notice: None,
            tray_tooltip: "Keeper — Agent access active".to_owned(),
        };
        let before = WorkspacePollSnapshot::from_state(&status, 4, Vec::new());
        let after = WorkspacePollSnapshot::from_state(&status, 5, Vec::new());
        assert_ne!(
            before, after,
            "broker vault edits must change poll snapshot even when status counters are unchanged"
        );
    }
}
