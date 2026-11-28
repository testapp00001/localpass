//! LocalPass app shell: wires the engine into Tauri (commands, events, tray,
//! auto-lock). Sync starts at launch and keeps running while locked.

#[cfg(target_os = "android")]
mod android;
#[cfg(desktop)]
mod applog;
mod autolock;
mod broker;
mod clipboard;
mod commands;
mod file_selections;
#[cfg(windows)]
mod focus;
#[cfg(windows)]
mod hello;
#[cfg(target_os = "android")]
mod mobile;
pub mod native_host;
#[cfg(any(windows, target_os = "linux"))]
mod native_messaging;
#[cfg(target_os = "linux")]
mod prompt_window;
#[cfg(desktop)]
mod qr;
#[cfg(any(windows, target_os = "linux"))]
mod session_watch;
mod settings;
mod windows_passkeys;

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use lp_engine::{Engine, EngineEvent, PairingRequest, VaultStatus};
use lp_sync::service::SyncEvent;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};
use tracing::{info, warn};

pub use settings::Settings;

pub struct AppState {
    pub engine: Engine,
    pub data_dir: PathBuf,
    pub settings: Mutex<Settings>,
    pub last_activity: Mutex<autolock::Activity>,
}

impl AppState {
    /// Something the user did, or an unlock of any kind: the idle time starts again.
    pub fn touch(&self) {
        *self.last_activity.lock().expect("activity") = autolock::Activity::now();
    }

    /// Time since [`AppState::touch`], suspended time included (see `autolock.rs`).
    pub fn idle(&self) -> Duration {
        self.last_activity.lock().expect("activity").idle()
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().expect("settings").clone()
    }
}

/// Events pushed to the UI on the `lp-event` channel.
#[derive(Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum UiEvent {
    Status {
        status: VaultStatus,
    },
    VaultChanged,
    SyncCompleted {
        peer: String,
        received: usize,
        sent: usize,
        clock_skew_ms: i64,
    },
    SyncFailed {
        addr: String,
        error: String,
    },
    PeerDiscovered {
        device: Option<String>,
    },
    NetworkChanged,
    PairingRequest(PairingRequest),
    PairingFinished {
        device: Option<String>,
        error: Option<String>,
    },
    InviteWrongCode {
        attempts_left: u32,
    },
    ForkDetected,
    /// A browser extension (or the Windows passkey provider) wants to connect.
    ExtensionPairing {
        request_id: u64,
        name: String,
        code: String,
        /// `extension` or `provider`, so the dialog can say who is asking.
        kind: lp_broker::ClientKind,
    },
    /// The client withdrew that request (it disconnected): close the dialog.
    ExtensionPairingCancelled {
        request_id: u64,
    },
    /// The pairing window for browsers and the Windows provider opened, closed, or a client
    /// started pairing in it (who, and the code both sides show). 9.3c.
    BrokerPairingWindow {
        status: lp_broker::PairingStatus,
    },
    /// A browser or the Windows provider wants to replace something saved (a login's password, a
    /// passkey for the same account). Nothing changes unless the user agrees.
    ConfirmOverwrite {
        request_id: u64,
        kind: lp_broker::OverwriteKind,
        title: String,
        username: String,
        /// The site the request comes from.
        site: String,
        /// For a login: the address it is saved for.
        saved_for: Option<String>,
        /// For a login: the request comes from that very host (otherwise another address of
        /// the same site).
        same_host: bool,
    },
    /// The client withdrew that question: close the dialog.
    ConfirmOverwriteCancelled {
        request_id: u64,
    },
    /// A browser asks the user to prove it is them (Linux: type the master password). `reason`
    /// is the cleaned text of what for, for example "Sign in to example.com". Windows uses Hello instead.
    #[cfg(not(windows))]
    VerifyUser {
        request_id: u64,
        reason: String,
        /// Who asks and for what, from the checked site (9.3b).
        what: String,
    },
    /// The client withdrew that check (or it ended): close the dialog.
    #[cfg(not(windows))]
    VerifyUserCancelled {
        request_id: u64,
    },
    /// The user opened the window (tray icon or starting the app again). The unlock screen
    /// then offers Windows Hello if it had held back while the window was hidden.
    #[cfg(desktop)]
    WindowShown,
    /// Which browser (broker client) is waiting for an unlock, for the unlock screen; `None`
    /// once none is. `version` grows with every change (the screen also asks on its own).
    UnlockWaiting {
        version: u64,
        name: Option<String>,
        /// What the waiting request would do, for example "Chrome extension wants to sign in to
        /// example.com with a passkey" (only the checked site; 9.3b).
        what: Option<String>,
    },
    /// Windows Hello is checking the user for a browser or the provider: what for (`Some`, shown
    /// in the window while it lasts; Hello itself shows no text), or `None` once it ended.
    #[cfg(windows)]
    UserCheck {
        request_id: u64,
        what: Option<String>,
    },
    /// How the browser connection (named pipe, Linux socket) stands (L-11).
    #[cfg(any(windows, target_os = "linux"))]
    BrokerStatus {
        status: lp_broker::startup::ListenerStatus,
    },
    /// A recovery (or a rejoin) replaced the vault (vault ids in hex). `Status` and
    /// `VaultChanged` follow; browser and provider sessions were closed and the old quick-unlock
    /// credential removed (the UI may offer to turn quick unlock on again).
    VaultReplaced {
        old_vault: String,
        new_vault: String,
    },
}

fn ui_event(ev: EngineEvent) -> Option<UiEvent> {
    Some(match ev {
        EngineEvent::Status(status) => UiEvent::Status { status },
        EngineEvent::VaultChanged => UiEvent::VaultChanged,
        EngineEvent::PairingRequest(r) => UiEvent::PairingRequest(r),
        EngineEvent::PairingFinished { device, error } => {
            UiEvent::PairingFinished { device, error }
        }
        // `Status` and `VaultChanged` follow it.
        EngineEvent::VaultReplaced {
            old_vault,
            new_vault,
            ..
        } => UiEvent::VaultReplaced {
            old_vault,
            new_vault,
        },
        EngineEvent::Sync(s) => match s {
            SyncEvent::SyncCompleted {
                peer,
                received,
                sent,
                clock_skew_ms,
                ..
            } => UiEvent::SyncCompleted {
                peer: peer.to_hex(),
                received,
                sent,
                clock_skew_ms,
            },
            SyncEvent::SyncFailed { addr, error, .. } => UiEvent::SyncFailed {
                addr: addr.to_string(),
                error,
            },
            SyncEvent::PeerDiscovered { device, .. } => UiEvent::PeerDiscovered {
                device: device.map(|d| d.to_hex()),
            },
            SyncEvent::NetworkChanged { .. } => UiEvent::NetworkChanged,
            SyncEvent::InviteWrongCode { attempts_left } => {
                UiEvent::InviteWrongCode { attempts_left }
            }
            SyncEvent::ForkDetected { .. } => UiEvent::ForkDetected,
            SyncEvent::Listening { .. } | SyncEvent::InviteFinished { .. } => return None,
        },
    })
}

fn data_dir(app: &AppHandle) -> PathBuf {
    #[cfg(target_os = "android")]
    if let Some((dir, _)) = android::boot() {
        return dir;
    }
    let base = app.path().app_data_dir().expect("app data dir");
    match std::env::var("LOCALPASS_PROFILE") {
        Ok(p) if !p.trim().is_empty() => base.join("profiles").join(p.trim()),
        _ => base,
    }
}

/// How files that only this user may read back are protected: DPAPI on Windows, a key in the system
/// keyring on Linux (one entry per `LOCALPASS_PROFILE`), nothing extra elsewhere (Android hands the
/// engine its Keystore secret instead).
fn local_protector(dir: &std::path::Path) -> std::sync::Arc<dyn lp_engine::LocalProtect> {
    #[cfg(target_os = "linux")]
    {
        let profile = std::env::var("LOCALPASS_PROFILE")
            .ok()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());
        std::sync::Arc::new(lp_engine::KeyedProtector::new(
            lp_engine::SecretServiceKeys::new(profile.as_deref())
                .guarding([dir.join("device.key"), dir.join("broker-clients.bin")]),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        lp_engine::platform_protector()
    }
}

/// The engine's platform label on desktop (Android opens its engine in `android::open_engine`).
#[cfg(not(target_os = "android"))]
fn platform() -> &'static str {
    std::env::consts::OS
}

pub(crate) fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        #[cfg(desktop)]
        let _ = w.unminimize();
        let _ = w.show();
        // Not implemented on Android (it logs a warning).
        #[cfg(desktop)]
        let _ = w.set_focus();
        // Windows refuses `set_focus` while another program has the foreground (a browser asked
        // us for something): the steps in `focus.rs` win it back, and log what happened.
        #[cfg(windows)]
        if let Ok(hwnd) = w.hwnd() {
            focus::raise_when_shown(hwnd.0 as isize, "open the LocalPass window");
        }
    }
}

/// Shows the window because the user asked to (tray icon, starting the app again), and tells
/// the unlock screen, which may have held back its Windows Hello offer while hidden.
#[cfg(desktop)]
fn show_main_for_user(app: &AppHandle) {
    // Noted before the window is shown: the prompts a browser raised then leave it open.
    #[cfg(target_os = "linux")]
    if let Some(broker) = app.try_state::<broker::BrokerState>() {
        broker.host.window_opened_by_user();
    }
    show_main(app);
    let _ = app.emit("lp-event", UiEvent::WindowShown);
}

/// Whether the window is on screen (shown and not minimized).
#[cfg(desktop)]
pub(crate) fn main_window_showing(app: &AppHandle) -> bool {
    app.get_webview_window("main")
        .is_some_and(|w| w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(false))
}

/// Drops what belonged to a vault that a recovery or rejoin replaced: every browser and provider
/// session closes (the clients stay paired and reconnect with a fresh handshake, so nothing
/// keeps answering for the old vault), and the old quick-unlock credential goes (the engine
/// already turned quick unlock off): Windows Hello's key is named after the old device id,
/// Android keeps a biometric blob. Best effort, logged.
fn vault_replaced(app: &AppHandle, old_device: &str) {
    if let Some(broker) = app.try_state::<broker::BrokerState>() {
        broker.broker.close_all();
        info!("vault replaced: browser and provider sessions closed");
    }
    #[cfg(windows)]
    {
        let old = old_device.to_string();
        tauri::async_runtime::spawn_blocking(move || match hello::try_delete(&old) {
            Ok(()) => info!("vault replaced: the old Windows Hello key was removed"),
            Err(e) => info!(error = %e, "vault replaced: no old Windows Hello key removed"),
        });
    }
    #[cfg(target_os = "android")]
    if let Some(state) = app.try_state::<AppState>() {
        match std::fs::remove_file(commands::biometric_blob_path(&state)) {
            Ok(()) => info!("vault replaced: the old biometric unlock was removed"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn!(error = %e, "vault replaced: the old biometric unlock stays"),
        }
    }
    #[cfg(not(windows))]
    let _ = old_device;
}

fn start_background(app: &AppHandle, engine: Engine) {
    // Forward engine events to the UI.
    let handle = app.clone();
    let mut rx = engine.subscribe();
    tauri::async_runtime::spawn(async move {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if let EngineEvent::VaultReplaced { old_device, .. } = &ev {
                        vault_replaced(&handle, old_device);
                    }
                    if let EngineEvent::Status(status) = &ev {
                        vault_status_changed(&handle, *status);
                    }
                    if let Some(ui) = ui_event(ev) {
                        let _ = handle.emit("lp-event", ui);
                    }
                }
                Err(RecvError::Lagged(_)) => {
                    let _ = handle.emit("lp-event", UiEvent::VaultChanged);
                }
                Err(RecvError::Closed) => break,
            }
        }
    });

    // Sync runs whenever a vault exists, locked or not.
    let sync_engine = engine.clone();
    tauri::async_runtime::spawn(async move {
        // A vault waiting for its format upgrade does not sync (the UI says so); don't try.
        if sync_engine.status() != VaultStatus::NoVault
            && sync_engine.format_state().is_none_or(|f| f.is_current())
            && let Err(e) = sync_engine.start_sync().await
        {
            warn!(error = %e, "sync did not start");
        }
    });

    // Auto-lock after inactivity (suspended time counts, see autolock.rs).
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut was_unlocked = handle.state::<AppState>().engine.status() == VaultStatus::Unlocked;
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let state = handle.state::<AppState>();
            let unlocked = state.engine.status() == VaultStatus::Unlocked;
            let minutes = state.settings().auto_lock_minutes;
            match autolock::tick(unlocked, was_unlocked, minutes, state.idle()) {
                autolock::Tick::Nothing => {}
                autolock::Tick::CountUnlock => state.touch(),
                autolock::Tick::Lock => {
                    info!("auto-locking after inactivity");
                    state.engine.lock();
                }
            }
            was_unlocked = state.engine.status() == VaultStatus::Unlocked;
            // As before: only with an auto-lock time ("Never" keeps the vault open in the
            // background too).
            #[cfg(target_os = "android")]
            if was_unlocked
                && minutes != 0
                && android::background_for().is_some_and(|d| d >= android::BACKGROUND_LOCK)
            {
                info!("locking: app is in the background");
                state.engine.lock();
            }
        }
    });
}

/// Every change of the vault's status, from any path (the unlock screen, a browser's Windows Hello
/// unlock, the tray, auto-lock, screen lock, a recovery):
/// * an unlock counts as activity, so the idle timer starts from it (B-2);
/// * a lock clears what LocalPass copied, if it is still on the clipboard (L-16).
fn vault_status_changed(app: &AppHandle, status: VaultStatus) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    if status == VaultStatus::Unlocked {
        state.touch();
    } else if state.engine.status() != VaultStatus::Unlocked {
        // Checked again: an unlock (and a new copy) may have followed this event already.
        clipboard::clear_ours_now();
    }
}

/// The screen was locked, or the computer goes to sleep or woke up (desktop, L-8).
#[cfg(any(windows, target_os = "linux"))]
fn session_event(app: &AppHandle, event: autolock::SessionEvent) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let unlocked = state.engine.status() == VaultStatus::Unlocked;
    let minutes = state.settings().auto_lock_minutes;
    if autolock::lock_for(event, unlocked, minutes, state.idle()) {
        info!(?event, "locking the vault");
        state.engine.lock();
        // Now, not only from the status event: the computer may be asleep before that runs.
        clipboard::clear_ours_now();
    }
}

#[cfg(desktop)]
fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let open = MenuItem::with_id(app, "open", "Open LocalPass", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?;
    let sync = MenuItem::with_id(app, "sync", "Sync now", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit LocalPass", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &lock, &sync, &sep, &quit])?;
    let icon = app.default_window_icon().cloned().expect("bundled icon");
    TrayIconBuilder::with_id("main")
        .icon(icon)
        .tooltip("LocalPass")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| {
            let state = app.state::<AppState>();
            match event.id.as_ref() {
                "open" => show_main_for_user(app),
                "lock" => state.engine.lock(),
                "sync" => {
                    let engine = state.engine.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = engine.sync_now().await;
                    });
                }
                "quit" => {
                    state.engine.stop_sync();
                    app.exit(0);
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_for_user(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    {
        use tracing_subscriber::Layer;
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;
        let console = tracing_subscriber::fmt::layer()
            .with_target(false)
            // logcat shows escape codes as junk.
            .with_ansi(!cfg!(target_os = "android"))
            .with_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            );
        let registry = tracing_subscriber::registry().with(console);
        // The release app has no console, so the prompt log also goes to a file (see applog.rs).
        #[cfg(desktop)]
        let registry = registry.with(applog::layer());
        registry.init();
    }

    let profile = std::env::var("LOCALPASS_PROFILE")
        .ok()
        .filter(|p| !p.trim().is_empty());
    let mut builder = tauri::Builder::default();
    #[cfg(desktop)]
    {
        // Separate dev profiles may run side by side; the real app is single-instance.
        if profile.is_none() {
            builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
                show_main_for_user(app)
            }));
        }
        builder = builder.plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ));
    }
    let _ = &profile;
    #[cfg(target_os = "android")]
    {
        builder = builder
            .plugin(mobile::init())
            .plugin(tauri_plugin_fs::init());
    }
    #[cfg(mobile)]
    {
        builder = builder.plugin(tauri_plugin_barcode_scanner::init());
    }

    builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(file_selections::FileSelections::default())
        .setup(|app| {
            let handle = app.handle().clone();
            let dir = data_dir(&handle);
            std::fs::create_dir_all(&dir)?;
            // The vault file holds the wrapped keys and the KDF salt: on Linux other local users must not read the folder
            // (Windows keeps it under the user's profile ACL).
            #[cfg(all(unix, not(target_os = "android")))]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            }
            #[cfg(desktop)]
            applog::open(&dir);
            let protector = local_protector(&dir);
            // On Android the process may already have opened the engine for a credential
            // service or the sync worker; share it.
            #[cfg(target_os = "android")]
            let engine = {
                let (_, key) =
                    android::boot().ok_or("MainActivity did not provide the device secret")?;
                android::mark_ui_started();
                android::open_engine(&dir, key)?
            };
            #[cfg(not(target_os = "android"))]
            let engine = {
                let config = lp_engine::EngineConfig::new(&dir, platform());
                let secrets: std::sync::Arc<dyn lp_engine::DeviceSecretStore> =
                    std::sync::Arc::new(lp_engine::FileSecretStore::with_protector(
                        dir.join("device.key"),
                        protector.clone(),
                    ));
                Engine::open(config, secrets)?
            };
            info!(status = ?engine.status(), "LocalPass starting");
            let loaded = settings::load(&dir);
            #[cfg(target_os = "android")]
            android::set_lock_when_away(loaded.auto_lock_minutes != 0);
            // A biometric blob without quick unlock (a recovery turned it off, maybe while the
            // app was not there to see it) can no longer unlock anything: remove it.
            #[cfg(target_os = "android")]
            {
                let blob = dir.join("biometric.blob");
                if !engine.quick_unlock_enabled() && blob.exists() {
                    match std::fs::remove_file(&blob) {
                        Ok(()) => info!("removed a biometric unlock that no longer applies"),
                        Err(e) => warn!(error = %e, "could not remove a stale biometric unlock"),
                    }
                }
            }
            let broker_dir = dir.clone();
            app.manage(AppState {
                engine: engine.clone(),
                settings: Mutex::new(loaded),
                data_dir: dir,
                last_activity: Mutex::new(autolock::Activity::now()),
            });
            broker::start(&handle, engine.clone(), &broker_dir, protector);
            #[cfg(windows)]
            windows_passkeys::start(&handle, engine.clone());
            start_background(&handle, engine);
            #[cfg(any(windows, target_os = "linux"))]
            {
                let app = handle.clone();
                session_watch::start(std::sync::Arc::new(move |event| session_event(&app, event)));
            }
            #[cfg(desktop)]
            setup_tray(app)?;
            if !std::env::args().any(|a| a == "--minimized") {
                #[cfg(desktop)]
                show_main_for_user(&handle);
                #[cfg(not(desktop))]
                show_main(&handle);
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if matches!(event, WindowEvent::Destroyed) {
                window
                    .state::<file_selections::FileSelections>()
                    .discard_window(window.label());
            }
            #[cfg(desktop)]
            if let WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, position }) = event
                && let Some(path) = paths.first()
                && let Some(state) = window.try_state::<AppState>()
                && let Ok(generation) =
                    file_selections::unlocked_session(&state.engine, window.label())
                && let Ok(token) = window.state::<file_selections::FileSelections>().issue(
                    window.label(),
                    generation,
                    file_selections::FilePurpose::TotpQr,
                    tauri_plugin_dialog::FilePath::Path(path.clone()),
                )
            {
                let _ = window.emit_to(
                    tauri::EventTarget::webview_window(window.label()),
                    "lp-qr-file-drop",
                    serde_json::json!({ "token": token, "position": position }),
                );
            }
            // The focus log for the measurement of browser prompts (prompt_window.rs).
            #[cfg(target_os = "linux")]
            if let WindowEvent::Focused(focused) = event
                && window.label() == "main"
                && let Some(broker) = window.try_state::<broker::BrokerState>()
            {
                broker.host.window_focus_changed(*focused);
            }
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                if cfg!(desktop) && state.settings().close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::touch,
            commands::password_strength,
            commands::create_vault,
            commands::join_vault,
            commands::unlock,
            commands::unlock_quick,
            commands::lock,
            commands::quick_unlock_enable,
            commands::quick_unlock_disable,
            commands::change_password,
            commands::list_items,
            commands::find_duplicates,
            commands::get_item,
            commands::reveal_item_secret,
            commands::save_item,
            commands::patch_item,
            commands::trash_item,
            commands::restore_item,
            commands::purge_item,
            commands::empty_trash,
            commands::set_favorite,
            commands::resolve_conflict,
            commands::copy_field,
            commands::copy_text,
            commands::totp_code,
            #[cfg(desktop)]
            commands::totp_qr_from_clipboard,
            #[cfg(desktop)]
            commands::totp_qr_from_file,
            #[cfg(desktop)]
            commands::totp_qr_from_screen,
            commands::generate_password,
            commands::folders,
            commands::save_folder,
            commands::delete_folder,
            commands::devices,
            commands::rename_device,
            commands::revoke_device,
            commands::invite_start,
            commands::invite_cancel,
            commands::invite_respond,
            commands::sync_status,
            commands::sync_now,
            commands::add_peer,
            commands::select_file,
            commands::discard_file_selection,
            commands::import_file,
            commands::export_backup,
            commands::export_json,
            commands::get_settings,
            commands::save_settings,
            commands::leave_vault,
            commands::recovery_preview,
            commands::recovery_commit,
            commands::recovery_cancel,
            commands::recovery_status,
            commands::recovery_delete_archive,
            commands::survivor_join,
            commands::survivor_commit,
            commands::survivor_cancel,
            commands::browser_status,
            commands::browser_install,
            commands::browser_remove,
            commands::browser_client_remove,
            commands::broker_respond,
            commands::broker_pairing_open,
            commands::broker_pairing_close,
            commands::broker_pairing_status,
            commands::broker_retry,
            commands::broker_unlock_waiting,
            #[cfg(all(desktop, not(windows)))]
            commands::broker_verify,
            commands::open_extension_folder,
            commands::open_firefox_addon,
            commands::windows_passkeys_status,
            commands::windows_passkeys_setup,
            commands::windows_passkeys_pair,
            commands::windows_passkeys_remove,
            commands::windows_passkeys_open_settings,
            commands::android_setup_status,
            commands::android_open_setup,
        ])
        .build(tauri::generate_context!())
        .expect("error while building LocalPass")
        .run(|app, event| match event {
            RunEvent::ExitRequested { api, code, .. } => {
                // Keep running in the tray when the last window closes; explicit quit passes a code.
                if code.is_none()
                    && app.state::<AppState>().settings().close_to_tray
                    && cfg!(desktop)
                {
                    api.prevent_exit();
                }
            }
            // Every orderly quit (tray Quit, the last window closed without close-to-tray) ends
            // here: what LocalPass copied does not outlive it (L-16).
            RunEvent::Exit => {
                clipboard::clear_ours_now();
            }
            _ => {}
        });
}
