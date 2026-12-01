//! Windows desktop session lock monitoring (fail-closed) and temporary protected
//! password clipboard management with 30s expiration and sequence-number tracking.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use zeroize::Zeroizing;

use crate::Result;

/// Default password clipboard auto-clear timeout (`30s`, matching Linux `workspace_clipboard.py`).
pub const PASSWORD_CLIPBOARD_TIMEOUT: Duration = Duration::from_secs(30);

/// Windows clipboard exclusion format names preventing clipboard history, cloud sync, and monitors.
pub const CLIPBOARD_FMT_EXCLUDE_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";
pub const CLIPBOARD_FMT_CAN_INCLUDE_HISTORY: &str = "CanIncludeInClipboardHistory";
pub const CLIPBOARD_FMT_CAN_UPLOAD_CLOUD: &str = "CanUploadClipboardDataToCloud";

/// Observed desktop session lock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLockState {
    /// Interactive desktop is confirmed unlocked and active.
    Unlocked,
    /// Session is locked, disconnected, or on a secure desktop.
    Locked,
    /// State could not be determined; fails closed (`is_locked() == true`).
    Unknown,
}

impl SessionLockState {
    /// Fail-closed lock check: returns `true` unless the session is confirmed `Unlocked`.
    pub fn is_locked(self) -> bool {
        !matches!(self, Self::Unlocked)
    }
}

/// Combines independent session lock probes (`WTSQuerySessionInformationW` and `OpenInputDesktop`),
/// failing closed whenever either probe indicates `Locked` or `Unknown`.
pub fn combine_lock_states(wts: SessionLockState, desktop: SessionLockState) -> SessionLockState {
    match (wts, desktop) {
        (SessionLockState::Locked, _) | (_, SessionLockState::Locked) => SessionLockState::Locked,
        (SessionLockState::Unknown, _) | (_, SessionLockState::Unknown) => {
            SessionLockState::Unknown
        }
        (SessionLockState::Unlocked, SessionLockState::Unlocked) => SessionLockState::Unlocked,
    }
}

/// Cross-platform desktop lock state monitor abstraction.
pub trait SessionLockMonitor: Send + Sync {
    /// Probes the current lock state, failing closed if unknown.
    fn probe_state(&self) -> SessionLockState;

    /// Returns `true` if locked or unknown (fail-closed).
    fn is_locked(&self) -> bool {
        self.probe_state().is_locked()
    }
}

/// Controllable mock session lock monitor for cross-platform unit tests.
/// Starts in `SessionLockState::Unknown` (fail-closed) until explicitly updated.
#[derive(Debug)]
pub struct MockSessionLockMonitor {
    state: Mutex<SessionLockState>,
}

impl Default for MockSessionLockMonitor {
    fn default() -> Self {
        Self::new(SessionLockState::Unknown)
    }
}

impl MockSessionLockMonitor {
    /// Creates a mock monitor with the given initial state.
    pub fn new(initial: SessionLockState) -> Self {
        Self {
            state: Mutex::new(initial),
        }
    }

    /// Updates the simulated session lock state.
    pub fn set_state(&self, next: SessionLockState) {
        *self.state.lock() = next;
    }
}

impl SessionLockMonitor for MockSessionLockMonitor {
    fn probe_state(&self) -> SessionLockState {
        *self.state.lock()
    }
}

/// Callback interface for clipboard clear notifications.
pub type ClearCallback = Arc<dyn Fn() + Send + Sync>;

/// Predicate checking whether the copied secret is still permitted to remain on the clipboard.
pub type IsCurrentFn = Box<dyn Fn() -> bool + Send + Sync>;

/// Platform backend for setting and clearing protected clipboard text.
pub trait ClipboardBackend: Send + Sync {
    /// Writes `text` to the clipboard with OS privacy/exclusion markers and returns
    /// the post-write clipboard sequence number.
    fn set_protected_text(&self, text: &str) -> Result<u32>;

    /// Returns the current OS clipboard sequence number.
    fn sequence_number(&self) -> u32;

    /// Clears the OS clipboard only if the current sequence number still equals `expected_seq`.
    /// Returns `true` if the clipboard was cleared, `false` if another owner already replaced it.
    fn clear_if_sequence(&self, expected_seq: u32) -> Result<bool>;

    /// Unconditionally clears the clipboard.
    fn clear(&self) -> Result<()>;
}

#[derive(Default)]
struct ClipboardState {
    owned_sequence: Option<u32>,
    copied_at: Option<Instant>,
    is_current: Option<IsCurrentFn>,
    timer_handle: Option<tokio::task::AbortHandle>,
    generation: u64,
}

/// Temporary clipboard ownership for passwords copied by the desktop user.
///
/// Mirrors Linux `PasswordClipboard` (`workspace_clipboard.py`): clears after 30 seconds,
/// if another application changes the clipboard (sequence number mismatch), or when `is_current`
/// becomes `false` (e.g. vault locked / session locked).
pub struct PasswordClipboard<B: ClipboardBackend + 'static> {
    backend: Arc<B>,
    ttl: Duration,
    state: Arc<Mutex<ClipboardState>>,
    on_clear: Option<ClearCallback>,
    next_generation: AtomicU64,
}

impl<B: ClipboardBackend + 'static> PasswordClipboard<B> {
    /// Creates a [`PasswordClipboard`] with the standard 30-second TTL.
    pub fn new(backend: Arc<B>, on_clear: Option<ClearCallback>) -> Self {
        Self::with_timeout(backend, PASSWORD_CLIPBOARD_TIMEOUT, on_clear)
    }

    /// Creates a [`PasswordClipboard`] with a custom TTL (useful for deterministic tests).
    pub fn with_timeout(backend: Arc<B>, ttl: Duration, on_clear: Option<ClearCallback>) -> Self {
        Self {
            backend,
            ttl,
            state: Arc::new(Mutex::new(ClipboardState::default())),
            on_clear,
            next_generation: AtomicU64::new(1),
        }
    }

    /// Copies `text` to the clipboard with OS exclusion flags and arms the expiration timer.
    pub fn copy<F>(&self, text: &str, is_current: F) -> Result<bool>
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        self.clear();

        let seq = match self.backend.set_protected_text(text) {
            Ok(seq) => seq,
            Err(_) => {
                let _ = self.backend.clear();
                return Ok(false);
            }
        };

        let gen = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let abort_handle = self.spawn_expiration_timer(gen);

        let mut guard = self.state.lock();
        guard.owned_sequence = Some(seq);
        guard.copied_at = Some(Instant::now());
        guard.is_current = Some(Box::new(is_current));
        guard.timer_handle = abort_handle;
        guard.generation = gen;
        Ok(true)
    }

    fn spawn_expiration_timer(&self, generation: u64) -> Option<tokio::task::AbortHandle> {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return None;
        };
        let ttl = self.ttl;
        let state = Arc::clone(&self.state);
        let backend = Arc::clone(&self.backend);
        let on_clear = self.on_clear.clone();
        let join = handle.spawn(async move {
            tokio::time::sleep(ttl).await;
            Self::clear_matching_generation(&state, &*backend, on_clear.as_ref(), Some(generation));
        });
        Some(join.abort_handle())
    }

    /// Checks TTL expiration, clipboard sequence ownership, and the `is_current` predicate.
    /// Clears the clipboard automatically if any invariant no longer holds.
    pub fn check(&self) {
        let should_clear = {
            let guard = self.state.lock();
            let Some(owned_seq) = guard.owned_sequence else {
                return;
            };
            let expired = guard
                .copied_at
                .map(|at| Instant::now().saturating_duration_since(at) >= self.ttl)
                .unwrap_or(true);
            let seq_changed = self.backend.sequence_number() != owned_seq;
            let predicate_false = guard
                .is_current
                .as_ref()
                .map(|pred| !pred())
                .unwrap_or(true);
            expired || seq_changed || predicate_false
        };

        if should_clear {
            self.clear();
        }
    }

    /// Returns `true` if Keeper currently believes it owns an unexpired clipboard copy.
    pub fn has_active_copy(&self) -> bool {
        self.state.lock().owned_sequence.is_some()
    }

    /// Returns remaining TTL if an active copy exists.
    pub fn remaining_ttl(&self) -> Option<Duration> {
        let guard = self.state.lock();
        let at = guard.copied_at?;
        Some(
            self.ttl
                .saturating_sub(Instant::now().saturating_duration_since(at)),
        )
    }

    /// Clears the owned clipboard entry (without clobbering unrelated newer clipboard contents).
    pub fn clear(&self) {
        Self::clear_matching_generation(&self.state, &*self.backend, self.on_clear.as_ref(), None);
    }

    fn clear_matching_generation(
        state: &Mutex<ClipboardState>,
        backend: &B,
        on_clear: Option<&ClearCallback>,
        expected_gen: Option<u64>,
    ) {
        let (had_copy, owned_seq, abort_handle) = {
            let mut guard = state.lock();
            if let Some(gen) = expected_gen {
                if guard.generation != gen {
                    return;
                }
            }
            let had_copy = guard.owned_sequence.is_some()
                || guard.is_current.is_some()
                || guard.timer_handle.is_some();
            let seq = guard.owned_sequence.take();
            guard.copied_at = None;
            guard.is_current = None;
            let handle = guard.timer_handle.take();
            (had_copy, seq, handle)
        };

        if let Some(handle) = abort_handle {
            handle.abort();
        }
        if let Some(seq) = owned_seq {
            let _ = backend.clear_if_sequence(seq);
        }
        if had_copy {
            if let Some(cb) = on_clear {
                cb();
            }
        }
    }
}

impl<B: ClipboardBackend + 'static> Drop for PasswordClipboard<B> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// In-memory mock [`ClipboardBackend`] verifying sequence-number tracking and Windows privacy flags.
#[derive(Debug)]
pub struct MockClipboardBackend {
    inner: Mutex<MockClipboardInner>,
}

#[derive(Debug)]
struct MockClipboardInner {
    text: Option<Zeroizing<String>>,
    seq: u32,
    exclude_from_monitor: bool,
    can_include_in_history: Option<u32>,
    can_upload_to_cloud: Option<u32>,
    clear_calls: usize,
}

impl Default for MockClipboardBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockClipboardBackend {
    /// Creates a clean mock clipboard starting at sequence number 1.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MockClipboardInner {
                text: None,
                seq: 1,
                exclude_from_monitor: false,
                can_include_in_history: None,
                can_upload_to_cloud: None,
                clear_calls: 0,
            }),
        }
    }

    /// Simulates an external application replacing the clipboard content and bumping sequence number.
    pub fn simulate_external_copy(&self, text: &str) -> u32 {
        let mut guard = self.inner.lock();
        guard.seq = guard.seq.wrapping_add(1);
        guard.text = Some(Zeroizing::new(text.to_owned()));
        guard.exclude_from_monitor = false;
        guard.can_include_in_history = Some(1);
        guard.can_upload_to_cloud = Some(1);
        guard.seq
    }

    /// Returns the current stored text (for test assertions).
    pub fn current_text(&self) -> Option<String> {
        self.inner
            .lock()
            .text
            .as_ref()
            .map(|s| s.as_str().to_owned())
    }

    /// Returns recorded Windows clipboard exclusion flags `(exclude_monitor, history_flag, cloud_flag)`.
    pub fn privacy_flags(&self) -> (bool, Option<u32>, Option<u32>) {
        let guard = self.inner.lock();
        (
            guard.exclude_from_monitor,
            guard.can_include_in_history,
            guard.can_upload_to_cloud,
        )
    }

    /// Returns how many times the clipboard was actually cleared.
    pub fn clear_calls(&self) -> usize {
        self.inner.lock().clear_calls
    }
}

impl ClipboardBackend for MockClipboardBackend {
    fn set_protected_text(&self, text: &str) -> Result<u32> {
        let mut guard = self.inner.lock();
        guard.seq = guard.seq.wrapping_add(1);
        guard.text = Some(Zeroizing::new(text.to_owned()));
        guard.exclude_from_monitor = true;
        guard.can_include_in_history = Some(0);
        guard.can_upload_to_cloud = Some(0);
        Ok(guard.seq)
    }

    fn sequence_number(&self) -> u32 {
        self.inner.lock().seq
    }

    fn clear_if_sequence(&self, expected_seq: u32) -> Result<bool> {
        let mut guard = self.inner.lock();
        if guard.seq != expected_seq {
            return Ok(false);
        }
        guard.seq = guard.seq.wrapping_add(1);
        guard.text = None;
        guard.exclude_from_monitor = false;
        guard.can_include_in_history = None;
        guard.can_upload_to_cloud = None;
        guard.clear_calls += 1;
        Ok(true)
    }

    fn clear(&self) -> Result<()> {
        let mut guard = self.inner.lock();
        guard.seq = guard.seq.wrapping_add(1);
        guard.text = None;
        guard.exclude_from_monitor = false;
        guard.can_include_in_history = None;
        guard.can_upload_to_cloud = None;
        guard.clear_calls += 1;
        Ok(())
    }
}

/// Helper used on all platforms to track sequence-based lock events cleanly.
#[derive(Debug, Default)]
pub struct AtomicLockTracker {
    locked: AtomicBool,
    transitions: AtomicU32,
}

impl AtomicLockTracker {
    /// Starts locked (fail-closed).
    pub fn new() -> Self {
        Self {
            locked: AtomicBool::new(true),
            transitions: AtomicU32::new(0),
        }
    }

    /// Records a lock/unlock state transition.
    pub fn set_locked(&self, locked: bool) {
        let prev = self.locked.swap(locked, Ordering::SeqCst);
        if prev != locked {
            self.transitions.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Returns whether the tracker currently reports locked.
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::SeqCst)
    }

    /// Returns number of state transitions observed.
    pub fn transitions(&self) -> u32 {
        self.transitions.load(Ordering::SeqCst)
    }
}

#[cfg(windows)]
pub mod windows_session {
    //! Win32 `WTSRegisterSessionNotification`, `WTSQuerySessionInformationW`, `OpenInputDesktop`,
    //! and `Win32ClipboardBackend` (`OpenClipboard` / `SetClipboardData` / `GetClipboardSequenceNumber`).

    use std::ffi::c_void;
    use std::sync::{Arc, OnceLock};

    use parking_lot::Mutex;
    use windows::core::{w, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        GlobalFree, SetLastError, ERROR_SUCCESS, HANDLE, HGLOBAL, HINSTANCE, HWND, LPARAM, LRESULT,
        WPARAM,
    };
    use windows::Win32::Graphics::Gdi::HBRUSH;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
        RegisterClipboardFormatW, SetClipboardData,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT,
    };
    use windows::Win32::System::Ole::CF_UNICODETEXT;
    use windows::Win32::System::RemoteDesktop::{
        WTSActive, WTSFreeMemory, WTSQuerySessionInformationW, WTSRegisterSessionNotification,
        WTSSessionInfoEx, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION, WTSINFOEXW,
        WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK,
        WTS_SESSIONSTATE_UNLOCK,
    };
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_CONTROL_FLAGS,
        DESKTOP_READOBJECTS, HDESK, UOI_NAME,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetWindowLongPtrW, PostMessageW, PostQuitMessage, RegisterClassW, SetWindowLongPtrW,
        GWLP_USERDATA, HCURSOR, HICON, HMENU, HWND_MESSAGE, MSG, WINDOW_EX_STYLE, WINDOW_STYLE,
        WM_CLOSE, WM_DESTROY, WM_WTSSESSION_CHANGE, WNDCLASSW, WNDCLASS_STYLES, WTS_SESSION_LOCK,
        WTS_SESSION_UNLOCK,
    };
    use zeroize::Zeroize;

    use super::{
        combine_lock_states, ClipboardBackend, SessionLockMonitor, SessionLockState,
        CLIPBOARD_FMT_CAN_INCLUDE_HISTORY, CLIPBOARD_FMT_CAN_UPLOAD_CLOUD,
        CLIPBOARD_FMT_EXCLUDE_MONITOR,
    };
    use crate::{Result, SandboxError};

    struct WtsMemoryGuard(*mut c_void);
    impl Drop for WtsMemoryGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WTSFreeMemory(self.0);
                }
            }
        }
    }

    struct DesktopGuard(HDESK);
    impl Drop for DesktopGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseDesktop(self.0);
                }
            }
        }
    }

    /// Queries Windows Terminal Services session state (`WTSSessionInfoEx`), failing closed if unknown.
    pub fn probe_wts_session_state() -> SessionLockState {
        let mut buffer = PWSTR::null();
        let mut bytes_returned: u32 = 0;

        let res = unsafe {
            WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                WTS_CURRENT_SESSION,
                WTSSessionInfoEx,
                &mut buffer,
                &mut bytes_returned,
            )
        };
        if res.is_err() || buffer.is_null() {
            return SessionLockState::Unknown;
        }
        let _guard = WtsMemoryGuard(buffer.0.cast::<c_void>());
        if (bytes_returned as usize) < std::mem::size_of::<WTSINFOEXW>() {
            return SessionLockState::Unknown;
        }

        let info = unsafe { &*(buffer.0 as *const WTSINFOEXW) };
        if info.Level != 1 {
            return SessionLockState::Unknown;
        }
        let level1 = unsafe { &info.Data.WTSInfoExLevel1 };
        if level1.SessionState != WTSActive {
            return SessionLockState::Locked;
        }

        let flags = level1.SessionFlags as u32;
        if flags == WTS_SESSIONSTATE_UNLOCK {
            SessionLockState::Unlocked
        } else if flags == WTS_SESSIONSTATE_LOCK {
            SessionLockState::Locked
        } else {
            SessionLockState::Unknown
        }
    }

    /// Probes whether the current interactive input desktop is accessible and named `"Default"`.
    /// When the workstation is locked or on Winlogon secure desktop, `OpenInputDesktop` fails or
    /// returns `"Winlogon"`, which fails closed as `Locked`.
    pub fn probe_input_desktop() -> SessionLockState {
        let Ok(hdesk) =
            (unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS) })
        else {
            return SessionLockState::Locked;
        };
        let _guard = DesktopGuard(hdesk);

        let mut name_buf = [0u16; 128];
        let mut needed: u32 = 0;
        let ok = unsafe {
            GetUserObjectInformationW(
                HANDLE(hdesk.0),
                UOI_NAME,
                Some(name_buf.as_mut_ptr().cast::<c_void>()),
                (name_buf.len() * std::mem::size_of::<u16>()) as u32,
                Some(&mut needed),
            )
        };
        if ok.is_err() {
            return SessionLockState::Unknown;
        }
        let wide_len = name_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(name_buf.len());
        let Ok(name) = String::from_utf16(&name_buf[..wide_len]) else {
            return SessionLockState::Unknown;
        };
        if name.eq_ignore_ascii_case("Default") {
            SessionLockState::Unlocked
        } else {
            SessionLockState::Locked
        }
    }

    /// Combines WTS session state and `OpenInputDesktop` into a fail-closed lock probe.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinSessionLockProbe;

    impl SessionLockMonitor for WinSessionLockProbe {
        fn probe_state(&self) -> SessionLockState {
            combine_lock_states(probe_wts_session_state(), probe_input_desktop())
        }
    }

    struct WatcherCallbacks {
        on_lock: Arc<dyn Fn() + Send + Sync>,
        on_unlock: Arc<dyn Fn() + Send + Sync>,
        cached_state: Mutex<SessionLockState>,
    }

    /// Background message-only window registering `WTSRegisterSessionNotification`
    /// to deliver `WM_WTSSESSION_CHANGE` (`WTS_SESSION_LOCK` / `WTS_SESSION_UNLOCK`).
    pub struct WtsSessionWatcher {
        hwnd_raw: usize,
        thread: Option<std::thread::JoinHandle<()>>,
        callbacks: Arc<WatcherCallbacks>,
    }

    impl WtsSessionWatcher {
        /// Starts the hidden message-only WTS notification window on a dedicated thread.
        pub fn start<L, U>(on_lock: L, on_unlock: U) -> Result<Self>
        where
            L: Fn() + Send + Sync + 'static,
            U: Fn() + Send + Sync + 'static,
        {
            let initial = WinSessionLockProbe.probe_state();
            let callbacks = Arc::new(WatcherCallbacks {
                on_lock: Arc::new(on_lock),
                on_unlock: Arc::new(on_unlock),
                cached_state: Mutex::new(initial),
            });
            let callbacks_bg = Arc::clone(&callbacks);
            let (tx, rx) = std::sync::mpsc::sync_channel::<Result<usize>>(1);

            let thread = std::thread::Builder::new()
                .name("keeper-wts-session".into())
                .spawn(move || Self::run_message_loop(callbacks_bg, tx))
                .map_err(|e| SandboxError::Session(format!("spawn WTS thread failed: {e}")))?;

            let hwnd_raw = rx.recv().map_err(|_| {
                SandboxError::Session("WTS watcher thread exited before registering window".into())
            })??;

            Ok(Self {
                hwnd_raw,
                thread: Some(thread),
                callbacks,
            })
        }

        fn run_message_loop(
            callbacks: Arc<WatcherCallbacks>,
            ready_tx: std::sync::mpsc::SyncSender<Result<usize>>,
        ) {
            let class_name = w!("KeeperWtsSessionMonitorClass");
            let hmodule = match unsafe { GetModuleHandleW(PCWSTR::null()) } {
                Ok(m) => m,
                Err(err) => {
                    let _ = ready_tx.send(Err(SandboxError::Session(format!(
                        "GetModuleHandleW failed: {err}"
                    ))));
                    return;
                }
            };
            let hinstance = HINSTANCE(hmodule.0);

            let wc = WNDCLASSW {
                style: WNDCLASS_STYLES(0),
                lpfnWndProc: Some(Self::wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: HICON::default(),
                hCursor: HCURSOR::default(),
                hbrBackground: HBRUSH::default(),
                lpszMenuName: PCWSTR::null(),
                lpszClassName: class_name,
            };
            // RegisterClassW may return 0 if already registered in this process; CreateWindowExW checks.
            let _ = unsafe { RegisterClassW(&wc) };

            let hwnd = match unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class_name,
                    w!("KeeperWtsSessionMonitor"),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    HMENU::default(),
                    hinstance,
                    None,
                )
            } {
                Ok(hwnd) => hwnd,
                Err(err) => {
                    let _ = ready_tx.send(Err(SandboxError::Session(format!(
                        "CreateWindowExW failed: {err}"
                    ))));
                    return;
                }
            };

            let state_ptr = Arc::into_raw(callbacks) as isize;
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr);
            }

            if let Err(err) =
                unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) }
            {
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    drop(Arc::from_raw(state_ptr as *const WatcherCallbacks));
                    let _ = DestroyWindow(hwnd);
                }
                let _ = ready_tx.send(Err(SandboxError::Session(format!(
                    "WTSRegisterSessionNotification failed: {err}"
                ))));
                return;
            }

            let _ = ready_tx.send(Ok(hwnd.0 as usize));

            let mut msg = MSG::default();
            while unsafe { GetMessageW(&mut msg, HWND::default(), 0, 0) }.0 > 0 {
                unsafe {
                    DispatchMessageW(&msg);
                }
            }
        }

        unsafe extern "system" fn wnd_proc(
            hwnd: HWND,
            msg: u32,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            match msg {
                WM_WTSSESSION_CHANGE => {
                    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WatcherCallbacks;
                    if !ptr.is_null() {
                        let cb = &*ptr;
                        let event = wparam.0 as u32;
                        if event == WTS_SESSION_LOCK {
                            *cb.cached_state.lock() = SessionLockState::Locked;
                            (cb.on_lock)();
                        } else if event == WTS_SESSION_UNLOCK {
                            let verified = WinSessionLockProbe.probe_state();
                            *cb.cached_state.lock() = verified;
                            if !verified.is_locked() {
                                (cb.on_unlock)();
                            }
                        }
                    }
                    LRESULT(0)
                }
                WM_CLOSE => {
                    let _ = DestroyWindow(hwnd);
                    LRESULT(0)
                }
                WM_DESTROY => {
                    let _ = WTSUnRegisterSessionNotification(hwnd);
                    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WatcherCallbacks;
                    if !ptr.is_null() {
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                        drop(Arc::from_raw(ptr));
                    }
                    PostQuitMessage(0);
                    LRESULT(0)
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }
    }

    impl SessionLockMonitor for WtsSessionWatcher {
        fn probe_state(&self) -> SessionLockState {
            let live = WinSessionLockProbe.probe_state();
            *self.callbacks.cached_state.lock() = live;
            live
        }
    }

    impl Drop for WtsSessionWatcher {
        fn drop(&mut self) {
            if self.hwnd_raw != 0 {
                let hwnd = HWND(self.hwnd_raw as *mut c_void);
                unsafe {
                    let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
                }
            }
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    struct ClipboardFormats {
        exclude_monitor: u32,
        can_include_history: u32,
        can_upload_cloud: u32,
    }

    fn clipboard_formats() -> Result<&'static ClipboardFormats> {
        static FORMATS: OnceLock<Result<ClipboardFormats>> = OnceLock::new();
        let res = FORMATS.get_or_init(|| {
            let register = |name: &str| -> Result<u32> {
                let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
                let id = unsafe { RegisterClipboardFormatW(PCWSTR(wide.as_ptr())) };
                if id == 0 {
                    let err = windows::core::Error::from_win32();
                    return Err(SandboxError::Clipboard(format!(
                        "RegisterClipboardFormatW({name}) failed: {err}"
                    )));
                }
                Ok(id)
            };
            Ok(ClipboardFormats {
                exclude_monitor: register(CLIPBOARD_FMT_EXCLUDE_MONITOR)?,
                can_include_history: register(CLIPBOARD_FMT_CAN_INCLUDE_HISTORY)?,
                can_upload_cloud: register(CLIPBOARD_FMT_CAN_UPLOAD_CLOUD)?,
            })
        });
        match res {
            Ok(fmts) => Ok(fmts),
            Err(err) => Err(SandboxError::Clipboard(err.to_string())),
        }
    }

    fn alloc_hglobal_bytes(bytes: &[u8]) -> Result<HGLOBAL> {
        let hglobal = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len()) }
            .map_err(|e| SandboxError::Clipboard(format!("GlobalAlloc failed: {e}")))?;

        let ptr = unsafe { GlobalLock(hglobal) };
        if ptr.is_null() {
            let err = windows::core::Error::from_win32();
            unsafe {
                let _ = GlobalFree(hglobal);
            }
            return Err(SandboxError::Clipboard(format!("GlobalLock failed: {err}")));
        }

        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
            SetLastError(ERROR_SUCCESS);
            if let Err(err) = GlobalUnlock(hglobal) {
                if err.code().is_err() {
                    let _ = GlobalFree(hglobal);
                    return Err(SandboxError::Clipboard(format!(
                        "GlobalUnlock failed: {err}"
                    )));
                }
            }
        }
        Ok(hglobal)
    }

    fn set_clipboard_hglobal(format_id: u32, hglobal: HGLOBAL) -> Result<()> {
        match unsafe { SetClipboardData(format_id, HANDLE(hglobal.0)) } {
            Ok(_) => Ok(()),
            Err(err) => {
                unsafe {
                    let _ = GlobalFree(hglobal);
                }
                Err(SandboxError::Clipboard(format!(
                    "SetClipboardData({format_id}) failed: {err}"
                )))
            }
        }
    }

    /// Win32 clipboard backend setting `CF_UNICODETEXT` alongside Windows privacy markers
    /// (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`,
    /// and `CanUploadClipboardDataToCloud = 0`).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct Win32ClipboardBackend;

    impl ClipboardBackend for Win32ClipboardBackend {
        fn set_protected_text(&self, text: &str) -> Result<u32> {
            let formats = clipboard_formats()?;
            let mut wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
            let byte_len = wide
                .len()
                .checked_mul(std::mem::size_of::<u16>())
                .ok_or_else(|| SandboxError::Clipboard("clipboard text size overflow".into()))?;
            let text_bytes =
                unsafe { std::slice::from_raw_parts(wide.as_ptr().cast::<u8>(), byte_len) };

            let htext = alloc_hglobal_bytes(text_bytes);
            wide.zeroize();
            let htext = htext?;

            let zero_dword = 0u32.to_ne_bytes();
            let hexclude = match alloc_hglobal_bytes(&zero_dword) {
                Ok(h) => h,
                Err(e) => {
                    unsafe {
                        let _ = GlobalFree(htext);
                    }
                    return Err(e);
                }
            };
            let hhistory = match alloc_hglobal_bytes(&zero_dword) {
                Ok(h) => h,
                Err(e) => {
                    unsafe {
                        let _ = GlobalFree(htext);
                        let _ = GlobalFree(hexclude);
                    }
                    return Err(e);
                }
            };
            let hcloud = match alloc_hglobal_bytes(&zero_dword) {
                Ok(h) => h,
                Err(e) => {
                    unsafe {
                        let _ = GlobalFree(htext);
                        let _ = GlobalFree(hexclude);
                        let _ = GlobalFree(hhistory);
                    }
                    return Err(e);
                }
            };

            if let Err(err) = unsafe { OpenClipboard(HWND::default()) } {
                unsafe {
                    let _ = GlobalFree(htext);
                    let _ = GlobalFree(hexclude);
                    let _ = GlobalFree(hhistory);
                    let _ = GlobalFree(hcloud);
                }
                return Err(SandboxError::Clipboard(format!(
                    "OpenClipboard failed: {err}"
                )));
            }
            let clip_guard = ClipboardGuard;

            if let Err(err) = unsafe { EmptyClipboard() } {
                unsafe {
                    let _ = GlobalFree(htext);
                    let _ = GlobalFree(hexclude);
                    let _ = GlobalFree(hhistory);
                    let _ = GlobalFree(hcloud);
                }
                return Err(SandboxError::Clipboard(format!(
                    "EmptyClipboard failed: {err}"
                )));
            }

            if let Err(err) = set_clipboard_hglobal(CF_UNICODETEXT.0 as u32, htext) {
                unsafe {
                    let _ = GlobalFree(hexclude);
                    let _ = GlobalFree(hhistory);
                    let _ = GlobalFree(hcloud);
                }
                return Err(err);
            }
            if let Err(err) = set_clipboard_hglobal(formats.exclude_monitor, hexclude) {
                unsafe {
                    let _ = GlobalFree(hhistory);
                    let _ = GlobalFree(hcloud);
                }
                return Err(err);
            }
            if let Err(err) = set_clipboard_hglobal(formats.can_include_history, hhistory) {
                unsafe {
                    let _ = GlobalFree(hcloud);
                }
                return Err(err);
            }
            set_clipboard_hglobal(formats.can_upload_cloud, hcloud)?;

            // CloseClipboard() performs OS format synthesis that increments the clipboard
            // sequence number, so read GetClipboardSequenceNumber() after closing.
            drop(clip_guard);
            let seq = unsafe { GetClipboardSequenceNumber() };
            Ok(seq)
        }

        fn sequence_number(&self) -> u32 {
            unsafe { GetClipboardSequenceNumber() }
        }

        fn clear_if_sequence(&self, expected_seq: u32) -> Result<bool> {
            unsafe { OpenClipboard(HWND::default()) }
                .map_err(|e| SandboxError::Clipboard(format!("OpenClipboard failed: {e}")))?;
            let _clip_guard = ClipboardGuard;

            if unsafe { GetClipboardSequenceNumber() } != expected_seq {
                return Ok(false);
            }
            unsafe { EmptyClipboard() }
                .map_err(|e| SandboxError::Clipboard(format!("EmptyClipboard failed: {e}")))?;
            Ok(true)
        }

        fn clear(&self) -> Result<()> {
            unsafe { OpenClipboard(HWND::default()) }
                .map_err(|e| SandboxError::Clipboard(format!("OpenClipboard failed: {e}")))?;
            let _clip_guard = ClipboardGuard;
            unsafe { EmptyClipboard() }
                .map_err(|e| SandboxError::Clipboard(format!("EmptyClipboard failed: {e}")))?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn session_lock_fails_closed_when_unknown_or_disagreeing() {
        assert!(SessionLockState::Locked.is_locked());
        assert!(SessionLockState::Unknown.is_locked());
        assert!(!SessionLockState::Unlocked.is_locked());

        for wts in [
            SessionLockState::Unlocked,
            SessionLockState::Locked,
            SessionLockState::Unknown,
        ] {
            for desktop in [
                SessionLockState::Unlocked,
                SessionLockState::Locked,
                SessionLockState::Unknown,
            ] {
                let combined = combine_lock_states(wts, desktop);
                let expected_unlocked =
                    wts == SessionLockState::Unlocked && desktop == SessionLockState::Unlocked;
                assert_eq!(!combined.is_locked(), expected_unlocked);
            }
        }

        let monitor = MockSessionLockMonitor::default();
        assert!(monitor.is_locked());
        monitor.set_state(SessionLockState::Unlocked);
        assert!(!monitor.is_locked());
        monitor.set_state(SessionLockState::Locked);
        assert!(monitor.is_locked());
    }

    #[test]
    fn clipboard_sets_privacy_flags_and_tracks_sequence_number() {
        let backend = Arc::new(MockClipboardBackend::new());
        let clears = Arc::new(AtomicUsize::new(0));
        let clears_cb = Arc::clone(&clears);
        let clipboard = PasswordClipboard::with_timeout(
            Arc::clone(&backend),
            Duration::from_secs(30),
            Some(Arc::new(move || {
                clears_cb.fetch_add(1, Ordering::SeqCst);
            })),
        );

        assert!(clipboard.copy("pw-secret-1", || true).unwrap());
        assert!(clipboard.has_active_copy());
        assert_eq!(backend.current_text().as_deref(), Some("pw-secret-1"));
        assert_eq!(backend.privacy_flags(), (true, Some(0), Some(0)));

        // External overwrite updates sequence number; check() must drop ownership WITHOUT wiping user data.
        backend.simulate_external_copy("user-other-text");
        clipboard.check();
        assert!(!clipboard.has_active_copy());
        assert_eq!(backend.current_text().as_deref(), Some("user-other-text"));
        assert_eq!(clears.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn clipboard_clears_when_is_current_becomes_false() {
        let backend = Arc::new(MockClipboardBackend::new());
        let valid = Arc::new(AtomicBool::new(true));
        let valid_pred = Arc::clone(&valid);
        let clipboard =
            PasswordClipboard::with_timeout(Arc::clone(&backend), Duration::from_secs(30), None);

        assert!(clipboard
            .copy("pw-secret-2", move || valid_pred.load(Ordering::SeqCst))
            .unwrap());
        clipboard.check();
        assert!(clipboard.has_active_copy());
        assert_eq!(backend.current_text().as_deref(), Some("pw-secret-2"));

        valid.store(false, Ordering::SeqCst);
        clipboard.check();
        assert!(!clipboard.has_active_copy());
        assert!(backend.current_text().is_none());
        assert_eq!(backend.clear_calls(), 1);
    }

    #[tokio::test]
    async fn clipboard_auto_expires_after_ttl() {
        let backend = Arc::new(MockClipboardBackend::new());
        let clears = Arc::new(AtomicUsize::new(0));
        let clears_cb = Arc::clone(&clears);
        let clipboard = PasswordClipboard::with_timeout(
            Arc::clone(&backend),
            Duration::from_millis(40),
            Some(Arc::new(move || {
                clears_cb.fetch_add(1, Ordering::SeqCst);
            })),
        );

        assert!(clipboard.copy("ephemeral-pw", || true).unwrap());
        assert!(clipboard.has_active_copy());
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!clipboard.has_active_copy());
        assert!(backend.current_text().is_none());
        assert_eq!(clears.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn newer_copy_cancels_older_timer() {
        let backend = Arc::new(MockClipboardBackend::new());
        let clipboard =
            PasswordClipboard::with_timeout(Arc::clone(&backend), Duration::from_millis(80), None);

        assert!(clipboard.copy("first-pw", || true).unwrap());
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(clipboard.copy("second-pw", || true).unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
        // First timer would have fired at 80ms, but second copy should still be active until ~120ms.
        assert!(clipboard.has_active_copy());
        assert_eq!(backend.current_text().as_deref(), Some("second-pw"));

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(!clipboard.has_active_copy());
        assert!(backend.current_text().is_none());
    }
}
