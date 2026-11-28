//! Tells the app when the screen is locked and when the computer goes to sleep or wakes up
//! (L-8), so the vault can lock. What to do with an event is decided in `autolock::lock_for`.
//!
//! * Windows: a hidden window of our own, on its own thread, registered for session changes
//!   (`WTSRegisterSessionNotification`: `WTS_SESSION_LOCK`) and for suspend and resume
//!   (`RegisterSuspendResumeNotification`: `WM_POWERBROADCAST`). It is never shown.
//! * Linux: logind on the system bus (through the `zbus` that `ashpd` brings along):
//!   `PrepareForSleep` on the manager, and `Lock` and `LockedHint` on this session (GNOME sets
//!   `LockedHint` when its own screen lock comes up; `loginctl lock-session` sends `Lock`).
//!
//! Events are only logged by kind, never with anything from the vault.

use std::sync::Arc;

use crate::autolock::SessionEvent;

pub type Handler = Arc<dyn Fn(SessionEvent) + Send + Sync>;

/// Starts watching in the background. Failing to watch is logged; the idle timer (which counts
/// suspended time) still applies.
pub fn start(handler: Handler) {
    imp::start(handler);
}

#[cfg(windows)]
mod imp {
    use std::sync::OnceLock;
    use std::time::Duration;

    use tracing::{info, warn};
    use windows::Win32::Foundation::{HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Power::RegisterSuspendResumeNotification;
    use windows::Win32::System::RemoteDesktop::{
        NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DEVICE_NOTIFY_WINDOW_HANDLE, DefWindowProcW, DispatchMessageW,
        GetMessageW, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
        RegisterClassExW, TranslateMessage, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSEXW,
        WS_EX_TOOLWINDOW, WS_POPUP, WTS_SESSION_LOCK,
    };
    use windows::core::{PCWSTR, w};

    use super::{Handler, SessionEvent};

    static HANDLER: OnceLock<Handler> = OnceLock::new();

    fn notify(event: SessionEvent) {
        info!(?event, "session event");
        if let Some(handler) = HANDLER.get() {
            handler(event);
        }
    }

    unsafe extern "system" fn watch_proc(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        match msg {
            WM_WTSSESSION_CHANGE if w.0 as u32 == WTS_SESSION_LOCK => notify(SessionEvent::Locked),
            WM_POWERBROADCAST => match w.0 as u32 {
                PBT_APMSUSPEND => notify(SessionEvent::Suspending),
                PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => notify(SessionEvent::Resumed),
                _ => {}
            },
            _ => {}
        }
        // SAFETY: forwards the message we were given.
        unsafe { DefWindowProcW(h, msg, w, l) }
    }

    pub fn start(handler: Handler) {
        if HANDLER.set(handler).is_err() {
            return;
        }
        let spawned = std::thread::Builder::new()
            .name("lp-session-watch".into())
            .spawn(run);
        if let Err(e) = spawned {
            warn!(error = %e, "session watch: could not start");
        }
    }

    fn run() {
        let class = w!("LocalPassSessionWatch");
        // SAFETY: standard window class and window creation on this thread, which then runs the
        // window's message loop for the life of the process.
        unsafe {
            let Ok(module) = GetModuleHandleW(PCWSTR::null()) else {
                warn!("session watch: no module handle");
                return;
            };
            let instance = HINSTANCE(module.0);
            let class_info = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(watch_proc),
                hInstance: instance,
                lpszClassName: class,
                ..Default::default()
            };
            RegisterClassExW(&class_info);
            // A top-level window (message-only windows get no power broadcasts) that is never
            // shown: no taskbar button, not in Alt+Tab.
            let h = match CreateWindowExW(
                WS_EX_TOOLWINDOW,
                class,
                w!("LocalPass session watch"),
                WS_POPUP,
                0,
                0,
                0,
                0,
                None,
                None,
                Some(instance),
                None,
            ) {
                Ok(h) => h,
                Err(e) => {
                    warn!(error = %e, "session watch: could not create its window");
                    return;
                }
            };
            // Right after login the session service may not be ready yet: try for a minute.
            let mut registered = false;
            for _ in 0..30 {
                match WTSRegisterSessionNotification(h, NOTIFY_FOR_THIS_SESSION) {
                    Ok(()) => {
                        registered = true;
                        break;
                    }
                    Err(_) => std::thread::sleep(Duration::from_secs(2)),
                }
            }
            if !registered {
                warn!("session watch: screen lock notifications are unavailable");
            }
            // Top-level windows get `WM_POWERBROADCAST` anyway; this also covers Modern Standby.
            if let Err(e) =
                RegisterSuspendResumeNotification(HANDLE(h.0), DEVICE_NOTIFY_WINDOW_HANDLE)
            {
                warn!(error = %e, "session watch: suspend notifications are unavailable");
            }
            info!(screen_lock = registered, "session watch started");
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::pin::Pin;

    use ashpd::zbus;
    use tracing::{info, warn};
    use zbus::export::futures_core::Stream;
    use zbus::zvariant::OwnedObjectPath;

    use super::{Handler, SessionEvent};

    const LOGIND: &str = "org.freedesktop.login1";

    pub fn start(handler: Handler) {
        tauri::async_runtime::spawn(async move {
            if let Err(e) = watch(handler).await {
                warn!(error = %e, "session watch: logind is unavailable");
            }
        });
    }

    async fn next<S: Stream + Unpin>(stream: &mut S) -> Option<S::Item> {
        std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await
    }

    fn notify(handler: &Handler, event: SessionEvent) {
        info!(?event, "session event");
        handler(event);
    }

    async fn watch(handler: Handler) -> zbus::Result<()> {
        let conn = zbus::Connection::system().await?;
        let manager = zbus::Proxy::new(
            &conn,
            LOGIND,
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await?;

        // Sleep and wake: `PrepareForSleep(true)` before, `(false)` after.
        let mut sleep = manager.receive_signal("PrepareForSleep").await?;
        let on_sleep = handler.clone();
        tauri::async_runtime::spawn(async move {
            while let Some(msg) = next(&mut sleep).await {
                match msg.body().deserialize::<bool>() {
                    Ok(true) => notify(&on_sleep, SessionEvent::Suspending),
                    Ok(false) => notify(&on_sleep, SessionEvent::Resumed),
                    Err(e) => warn!(error = %e, "session watch: odd PrepareForSleep"),
                }
            }
        });

        // This session. Signals come from its real object path, not from the `auto` alias.
        let auto = zbus::Proxy::new(
            &conn,
            LOGIND,
            "/org/freedesktop/login1/session/auto",
            "org.freedesktop.login1.Session",
        )
        .await?;
        let id: String = auto.get_property("Id").await?;
        let path: OwnedObjectPath = manager.call("GetSession", &(id.as_str(),)).await?;
        let session =
            zbus::Proxy::new_owned(conn.clone(), LOGIND, path, "org.freedesktop.login1.Session")
                .await?;

        let mut lock = session.receive_signal("Lock").await?;
        let on_lock = handler.clone();
        tauri::async_runtime::spawn(async move {
            while next(&mut lock).await.is_some() {
                notify(&on_lock, SessionEvent::Locked);
            }
        });

        let mut hint = session.receive_property_changed::<bool>("LockedHint").await;
        info!("session watch started");
        while let Some(change) = next(&mut hint).await {
            if change.get().await.unwrap_or(false) {
                notify(&handler, SessionEvent::Locked);
            }
        }
        Ok(())
    }
}
