//! Tauri v2 desktop host for KeeperWindows (`keeper.exe`).
//!
//! Enforces strict WebView2 boundaries:
//! - Content Security Policy locked to `'self'` in `tauri.conf.json`
//! - External `on_navigation` and `on_new_window` blocked across all windows
//! - Single-instance activation via `tauri-plugin-single-instance`
//! - System tray (`Status`, `Open Keeper`, `Pause/Resume Agent Access`, `Quit`)
//! - Pre-warmed, reused `review` modal window backed by `keeper_ui::require_mouse_decisions`

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;

use keeper_ui::{
    is_allowed_navigation_url, spawn_session_lock_watcher, start_broker_server, AccessSettingsDto,
    ActivityFilter, ActivityRow, AgentStatusDto, ClipboardCopyReceipt, EntryDetail, EntryRow,
    GrantRow, GrantStatus, GroupNode, LiveWorkspaceConfig, LiveWorkspaceService,
    MockWorkspaceService, PendingReviewItem, ReviewDecisionInput, ReviewDecisionOutcome,
    RunningBrokerServer, SessionWatcherHandle, SettingsUpdateDto, VaultSummary, WorkspaceService,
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
    session_watcher: Mutex<Option<SessionWatcherHandle>>,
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
            session_watcher: Mutex::new(None),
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
async fn lock_vault(
    state: State<'_, AppState>,
    vault_id: String,
) -> Result<VaultSummary, String> {
    state.service.lock_vault(&vault_id).await.map_err(map_err)
}

#[tauri::command]
async fn lock_all_vaults(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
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
async fn set_agent_paused(
    app: AppHandle,
    state: State<'_, AppState>,
    paused: bool,
) -> Result<AgentStatusDto, String> {
    let status = state.service.set_agent_paused(paused).await.map_err(map_err)?;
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
    if let Some(review_win) = app.get_webview_window("review") {
        let _ = review_win.emit("review:load", &item);
        let _ = review_win.show();
        let _ = review_win.set_focus();
    }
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
async fn close_review_modal(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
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
    let updated = state.service.update_settings(patch).await.map_err(map_err)?;
    if let Ok(status) = state.service.get_status().await {
        sync_tray_from_status(&app, &state, &status);
    }
    Ok(updated)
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
    let status_item = MenuItem::with_id(app, "status", "Status: Initializing…", false, None::<&str>)?;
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
        &[&status_item, &sep1, &open_item, &pause_item, &sep2, &quit_item],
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
                        if let Ok(next) = state.service.set_agent_paused(!current.agent_paused).await {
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

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let (service, live_service): (Arc<dyn WorkspaceService>, Option<Arc<LiveWorkspaceService>>) =
        if is_demo_mode_requested() {
            tracing::info!("Starting Keeper desktop shell in explicit demo/mock mode.");
            (Arc::new(MockWorkspaceService::new()), None)
        } else {
            let live = Arc::new(
                LiveWorkspaceService::open(LiveWorkspaceConfig::default())
                    .expect("failed to initialize live Keeper workspace"),
            );
            let svc: Arc<dyn WorkspaceService> = live.clone();
            (svc, Some(live))
        };
    let app_state = AppState::new(service, live_service);

    let app = tauri::Builder::default()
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
                    let watcher = spawn_session_lock_watcher(live);
                    *state.session_watcher.lock() = Some(watcher);
                }
                if let Ok(status) = state.service.get_status().await {
                    sync_tray_from_status(&app_for_init, &state, &status);
                }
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
            lock_all_vaults,
            unlock_all_vaults,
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
            set_desktop_locked,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Keeper Tauri desktop application");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            tauri::async_runtime::block_on(shutdown_backend(app_handle));
        }
    });
}
