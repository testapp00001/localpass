//! Commands invoked by the UI. Secrets are copied from Rust; list views never
//! receive passwords. Argon2-heavy calls run on blocking threads.

use std::time::Duration;

use lp_core::passgen::PasswordOptions;
use lp_engine::{
    DeviceInfo, DuplicateGroup, Engine, FolderView, FormatState, ImportReport, InviteInfo,
    ItemDetail, ItemInput, ItemPatch, ItemQuery, ItemSecret, ItemSummary, RecoveryPreview,
    RecoveryReport, RecoveryStatus, SurvivorPreview, SurvivorReport, SyncStatus, TotpCode,
    VaultStatus,
};
use serde::Serialize;
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::{
    AppState, Settings, clipboard,
    file_selections::{self, FilePurpose, FileSelection, FileSelections},
    settings,
};

type CmdResult<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> CmdResult<T> + Send + 'static,
) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(err)?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickUnlockInfo {
    /// "windowsHello", "biometric" or "none".
    kind: &'static str,
    available: bool,
    enabled: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    status: VaultStatus,
    /// The vault is in an older format: read-only and no sync until it is upgraded.
    migration_required: bool,
    /// The vault was made by a newer LocalPass: this version does not open it.
    unsupported_format: bool,
    device_name: Option<String>,
    device_id: Option<String>,
    suggested_device_name: String,
    platform: &'static str,
    version: &'static str,
    quick_unlock: QuickUnlockInfo,
    settings: Settings,
}

fn quick_unlock_info(app: &AppHandle, engine: &Engine) -> QuickUnlockInfo {
    let enabled = engine.quick_unlock_enabled();
    #[cfg(windows)]
    {
        let _ = app;
        QuickUnlockInfo {
            kind: "windowsHello",
            available: crate::hello::available(),
            enabled,
        }
    }
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        let available = app
            .state::<crate::mobile::MobileBridge<tauri::Wry>>()
            .biometric_available();
        QuickUnlockInfo {
            kind: "biometric",
            available,
            enabled,
        }
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = app;
        QuickUnlockInfo {
            kind: "none",
            available: false,
            enabled,
        }
    }
}

#[cfg(target_os = "android")]
pub(crate) fn biometric_blob_path(state: &AppState) -> std::path::PathBuf {
    state.data_dir.join("biometric.blob")
}

/// The computer's name as a start for the device name ("Fedora" for `fedora.localdomain`).
fn suggested_name() -> String {
    let name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(hostname_file);
    name.as_deref()
        .and_then(pretty_name)
        .unwrap_or_else(|| "My device".into())
}

/// Desktop sessions on Linux don't export `HOSTNAME`; the system keeps it in this file.
fn hostname_file() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/etc/hostname").ok()
    }
    #[cfg(not(target_os = "linux"))]
    None
}

fn pretty_name(raw: &str) -> Option<String> {
    let host = raw.trim().split('.').next()?.to_lowercase();
    let mut c = host.chars();
    let first = c.next()?;
    Some(first.to_uppercase().collect::<String>() + c.as_str())
}

/// Settings with `start_at_login` reflecting the real OS autostart state.
fn effective_settings(app: &AppHandle, state: &AppState) -> Settings {
    #[allow(unused_mut)]
    let mut s = state.settings();
    #[cfg(desktop)]
    {
        use tauri_plugin_autostart::ManagerExt;
        if let Ok(enabled) = app.autolaunch().is_enabled() {
            s.start_at_login = enabled;
        }
    }
    #[cfg(mobile)]
    let _ = app;
    s
}

#[tauri::command]
pub async fn app_info(app: AppHandle, state: State<'_, AppState>) -> CmdResult<AppInfo> {
    let engine = state.engine.clone();
    let handle = app.clone();
    let quick_unlock = blocking(move || Ok(quick_unlock_info(&handle, &engine))).await?;
    let format = state.engine.format_state();
    Ok(AppInfo {
        status: state.engine.status(),
        migration_required: matches!(format, Some(FormatState::MigrationRequired { .. })),
        unsupported_format: matches!(format, Some(FormatState::Unsupported { .. })),
        device_name: state.engine.device_name(),
        device_id: state.engine.device_id(),
        suggested_device_name: suggested_name(),
        platform: if cfg!(target_os = "android") {
            "android"
        } else {
            std::env::consts::OS
        },
        version: env!("CARGO_PKG_VERSION"),
        quick_unlock,
        settings: effective_settings(&app, &state),
    })
}

/// Called by the UI on user activity; resets the auto-lock timer.
#[tauri::command]
pub fn touch(state: State<'_, AppState>) {
    state.touch();
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Strength {
    /// 0 (too guessable) … 4 (very unguessable).
    score: u8,
    guesses_log10: f64,
    crack_time: String,
    warning: Option<String>,
    suggestions: Vec<String>,
}

#[tauri::command]
pub fn password_strength(password: String) -> Strength {
    let password = Zeroizing::new(password);
    let e = zxcvbn::zxcvbn(&password, &[]);
    Strength {
        score: e.score() as u8,
        guesses_log10: e.guesses_log10(),
        crack_time: e
            .crack_times()
            .offline_slow_hashing_1e4_per_second()
            .to_string(),
        warning: e
            .feedback()
            .and_then(|f| f.warning())
            .map(|w| w.to_string()),
        suggestions: e
            .feedback()
            .map(|f| f.suggestions().iter().map(|s| s.to_string()).collect())
            .unwrap_or_default(),
    }
}

#[tauri::command]
pub async fn create_vault(
    state: State<'_, AppState>,
    password: String,
    device_name: String,
) -> CmdResult<()> {
    let engine = state.engine.clone();
    let password = Zeroizing::new(password);
    blocking(move || {
        engine
            .create_vault(&password, device_name.trim())
            .map_err(err)
    })
    .await?;
    state.touch();
    state.engine.start_sync().await.map_err(err)
}

#[tauri::command]
pub async fn join_vault(
    state: State<'_, AppState>,
    code: String,
    addrs: Vec<String>,
    password: String,
    device_name: String,
) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    state
        .engine
        .join(&code, &addrs, &password, device_name.trim())
        .await
        .map_err(err)?;
    state.touch();
    Ok(())
}

#[tauri::command]
pub async fn unlock(state: State<'_, AppState>, password: String) -> CmdResult<()> {
    let engine = state.engine.clone();
    let password = Zeroizing::new(password);
    blocking(move || engine.unlock(&password).map_err(err)).await?;
    state.touch();
    // Sync may not have started yet if the device secret needed repair.
    if !state.engine.sync_running() {
        let _ = state.engine.start_sync().await;
    }
    Ok(())
}

/// Unlocks with Windows Hello. Also used when a browser or Windows asks for something while
/// the vault is locked (`for_client`): the user is then in another program, so a focus window
/// is brought up first to let the Hello dialog come to the front (see `focus.rs`).
#[cfg(windows)]
pub(crate) async fn quick_unlock(engine: &Engine, for_client: bool) -> CmdResult<()> {
    let engine = engine.clone();
    let id = engine.device_id().ok_or("no vault")?;
    blocking(move || {
        let why = if for_client {
            "unlock for a browser or Windows"
        } else {
            "unlock screen"
        };
        let _focus = for_client
            .then(|| crate::focus::Anchor::acquire(why))
            .flatten();
        let key = crate::hello::derive_key(&id, false, why)?;
        engine.unlock_quick(&key).map_err(err)
    })
    .await
}

#[cfg(not(windows))]
pub(crate) async fn quick_unlock(_engine: &Engine, _for_client: bool) -> CmdResult<()> {
    Err("quick unlock is not available here".into())
}

/// `auto`: the unlock screen offers Windows Hello by itself when it appears. That is refused
/// (`"hidden"`) while the window is not on screen: the app is then running in the tray for a
/// browser or Windows, whose request owns the prompt, and a second Hello would appear.
#[tauri::command]
pub async fn unlock_quick(
    app: AppHandle,
    state: State<'_, AppState>,
    auto: Option<bool>,
) -> CmdResult<()> {
    #[cfg(desktop)]
    if auto == Some(true) && !crate::main_window_showing(&app) {
        tracing::info!(
            target: "lp_prompt",
            "unlock screen: not offering Windows Hello by itself, the window is hidden"
        );
        return Err("hidden".into());
    }
    let _ = auto;
    let engine = state.engine.clone();
    #[cfg(windows)]
    {
        let _ = &app;
        quick_unlock(&engine, false).await?;
    }
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        let blob = std::fs::read_to_string(biometric_blob_path(&state))
            .map_err(|_| "biometric unlock is not set up")?;
        blocking(move || {
            let secret = app
                .state::<crate::mobile::MobileBridge<tauri::Wry>>()
                .biometric_decrypt(blob)?;
            let bytes = Zeroizing::new(
                data_encoding::BASE64
                    .decode(secret.as_bytes())
                    .map_err(err)?,
            );
            let key = lp_core::crypto::Key32::from_slice(&bytes).map_err(err)?;
            engine.unlock_quick(&key).map_err(err)
        })
        .await?;
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = (app, engine);
        return Err("quick unlock is not available on this device".into());
    }
    #[allow(unreachable_code)]
    {
        state.touch();
        Ok(())
    }
}

#[tauri::command]
pub fn lock(state: State<'_, AppState>) {
    state.engine.lock();
}

#[tauri::command]
pub async fn quick_unlock_enable(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    let engine = state.engine.clone();
    #[cfg(windows)]
    {
        let _ = &app;
        let id = engine.device_id().ok_or("no vault")?;
        blocking(move || {
            let key = crate::hello::derive_key(&id, true, "turn on quick unlock")?;
            engine.quick_unlock_enable(&key).map_err(err)
        })
        .await
    }
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        let path = biometric_blob_path(&state);
        blocking(move || {
            let key = lp_core::crypto::Key32::random().map_err(err)?;
            let b64 = Zeroizing::new(data_encoding::BASE64.encode(key.as_bytes()));
            let blob = app
                .state::<crate::mobile::MobileBridge<tauri::Wry>>()
                .biometric_enroll(b64.to_string())?;
            // filesDir is assigned by Android and can include a system-owned alias.
            let parent = path.parent().expect("biometric blob has a parent");
            let dir = std::fs::canonicalize(parent).map_err(err)?;
            let name = path.file_name().expect("biometric blob has a filename");
            lp_files::write(&dir.join(name), blob.as_bytes()).map_err(err)?;
            engine.quick_unlock_enable(&key).map_err(err)
        })
        .await
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = (app, engine);
        Err("quick unlock is not available on this device".into())
    }
}

#[tauri::command]
pub fn quick_unlock_disable(state: State<'_, AppState>) -> CmdResult<()> {
    state.engine.quick_unlock_disable().map_err(err)?;
    #[cfg(windows)]
    if let Some(id) = state.engine.device_id() {
        crate::hello::delete(&id);
    }
    #[cfg(target_os = "android")]
    let _ = std::fs::remove_file(biometric_blob_path(&state));
    Ok(())
}

#[tauri::command]
pub async fn change_password(
    state: State<'_, AppState>,
    old: String,
    new: String,
) -> CmdResult<()> {
    let engine = state.engine.clone();
    let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
    blocking(move || engine.change_master_password(&old, &new).map_err(err)).await
}

#[tauri::command]
pub fn list_items(state: State<'_, AppState>, query: ItemQuery) -> CmdResult<Vec<ItemSummary>> {
    state.engine.list_items(&query).map_err(err)
}

/// Logins saved twice (same username and password, same website). Carries no secret.
#[tauri::command]
pub fn find_duplicates(
    state: State<'_, AppState>,
    include_subdomains: bool,
) -> CmdResult<Vec<DuplicateGroup>> {
    state.touch();
    state
        .engine
        .find_duplicate_logins(include_subdomains)
        .map_err(err)
}

#[tauri::command]
pub fn get_item(state: State<'_, AppState>, id: String) -> CmdResult<ItemDetail> {
    state.touch();
    state.engine.item_detail(&id).map_err(err)
}

#[tauri::command]
pub fn reveal_item_secret(
    state: State<'_, AppState>,
    id: String,
    secret: ItemSecret,
) -> CmdResult<String> {
    state.touch();
    state.engine.reveal_item_secret(&id, &secret).map_err(err)
}

#[tauri::command]
pub fn save_item(state: State<'_, AppState>, input: ItemInput) -> CmdResult<String> {
    state.touch();
    if input.id.is_some() {
        return Err("Use an item patch when editing an existing item".into());
    }
    state.engine.save_item(&input).map_err(err)
}

#[tauri::command]
pub fn patch_item(state: State<'_, AppState>, id: String, patch: ItemPatch) -> CmdResult<()> {
    state.touch();
    state.engine.patch_item(&id, &patch).map_err(err)
}

#[tauri::command]
pub fn trash_item(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.engine.trash_item(&id).map_err(err)
}

#[tauri::command]
pub fn restore_item(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.engine.restore_item(&id).map_err(err)
}

#[tauri::command]
pub fn purge_item(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.engine.purge_item(&id).map_err(err)
}

#[tauri::command]
pub fn empty_trash(state: State<'_, AppState>) -> CmdResult<usize> {
    state.engine.empty_trash().map_err(err)
}

#[tauri::command]
pub fn set_favorite(state: State<'_, AppState>, id: String, favorite: bool) -> CmdResult<()> {
    state.engine.set_favorite(&id, favorite).map_err(err)
}

#[tauri::command]
pub fn resolve_conflict(
    state: State<'_, AppState>,
    id: String,
    field: String,
    op: String,
) -> CmdResult<()> {
    state.engine.resolve_conflict(&id, &field, &op).map_err(err)
}

/// Copies a field's value (for `totp`, the current code). Returns the clear delay.
/// Runs off the main thread because on Android it waits for the Kotlin plugin.
#[tauri::command(async)]
pub fn copy_field(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    field: String,
) -> CmdResult<u32> {
    state.touch();
    let secs = state.settings().clipboard_clear_seconds;
    let value = state.engine.field_secret(&id, &field).map_err(err)?;
    clipboard::copy_secret(&app, value, Duration::from_secs(u64::from(secs)))?;
    Ok(secs)
}

/// Copies a generated password.
#[tauri::command(async)]
pub fn copy_text(app: AppHandle, state: State<'_, AppState>, text: String) -> CmdResult<u32> {
    let secs = state.settings().clipboard_clear_seconds;
    clipboard::copy_secret(
        &app,
        Zeroizing::new(text),
        Duration::from_secs(u64::from(secs)),
    )?;
    Ok(secs)
}

#[tauri::command]
pub fn totp_code(state: State<'_, AppState>, id: String) -> CmdResult<TotpCode> {
    state.engine.totp_code(&id).map_err(err)
}

// ---- 2FA setup QR codes from a picture (desktop; a phone scans with its camera) ----

/// What a QR scan hands back: the link for the 2FA field and whether the copied picture was
/// cleared from the clipboard.
#[cfg(desktop)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpQr {
    #[serde(flatten)]
    found: crate::qr::Found,
    clipboard_cleared: bool,
}

#[cfg(desktop)]
impl From<crate::qr::Found> for TotpQr {
    fn from(found: crate::qr::Found) -> Self {
        Self {
            found,
            clipboard_cleared: false,
        }
    }
}

/// "Paste QR image": reads the picture on the system clipboard (no file, and the pixels never
/// reach the web view), finds the 2FA code in it and then empties the clipboard.
#[cfg(desktop)]
#[tauri::command]
pub async fn totp_qr_from_clipboard(state: State<'_, AppState>) -> CmdResult<TotpQr> {
    state.touch();
    blocking(|| {
        let image = clipboard::read_image()?;
        let found = crate::qr::from_rgba(image.width, image.height, &image.rgba).map_err(err)?;
        Ok(TotpQr {
            found,
            clipboard_cleared: clipboard::clear_if_image(&image),
        })
    })
    .await
}

/// A picture file chosen in the open dialog or dropped on the window.
#[cfg(desktop)]
#[tauri::command]
pub async fn totp_qr_from_file(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    selections: State<'_, FileSelections>,
    selection: String,
) -> CmdResult<TotpQr> {
    let generation = file_selections::unlocked_session(&state.engine, window.label())?;
    let path = selections.take(window.label(), generation, &selection, FilePurpose::TotpQr)?;
    state.touch();
    let engine = state.engine.clone();
    blocking(move || {
        file_selections::check_session(&engine, generation)?;
        let found = crate::qr::from_file(&file_selections::qr_path(path)?).map_err(err)?;
        file_selections::check_session(&engine, generation)?;
        Ok(TotpQr::from(found))
    })
    .await
}

/// "Scan QR on screen": LocalPass steps aside, the screen is captured (Windows: all monitors;
/// Linux: the desktop's screenshot picker) and the window comes back. `None` when the user closed
/// the picker.
#[cfg(desktop)]
#[tauri::command]
pub async fn totp_qr_from_screen(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> CmdResult<Option<TotpQr>> {
    state.touch();
    // If the window cannot step aside, the capture still works; the window may just be in it.
    let _ = window.minimize();
    // Let the window finish disappearing; otherwise it can be in the picture.
    tokio::time::sleep(Duration::from_millis(450)).await;
    #[cfg(target_os = "linux")]
    let found = crate::qr::from_screen().await.map_err(err);
    #[cfg(not(target_os = "linux"))]
    let found = blocking(|| crate::qr::from_screen().map_err(err)).await;
    let _ = window.unminimize();
    let _ = window.set_focus();
    state.touch();
    Ok(found?.map(TotpQr::from))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Generated {
    password: String,
    entropy_bits: f64,
}

#[tauri::command]
pub fn generate_password(options: PasswordOptions) -> CmdResult<Generated> {
    let password = Engine::generate_password(&options).map_err(err)?;
    Ok(Generated {
        password: password.to_string(),
        entropy_bits: options.entropy_bits(),
    })
}

#[tauri::command]
pub fn folders(state: State<'_, AppState>) -> CmdResult<Vec<FolderView>> {
    state.engine.folders().map_err(err)
}

#[tauri::command]
pub fn save_folder(
    state: State<'_, AppState>,
    id: Option<String>,
    name: String,
) -> CmdResult<String> {
    state.engine.save_folder(id.as_deref(), &name).map_err(err)
}

#[tauri::command]
pub fn delete_folder(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.engine.delete_folder(&id).map_err(err)
}

#[tauri::command]
pub fn devices(state: State<'_, AppState>) -> CmdResult<Vec<DeviceInfo>> {
    state.engine.devices().map_err(err)
}

#[tauri::command]
pub fn rename_device(state: State<'_, AppState>, name: String) -> CmdResult<()> {
    state.engine.rename_this_device(&name).map_err(err)
}

#[tauri::command]
pub fn revoke_device(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.engine.revoke(&id).map_err(err)
}

#[tauri::command]
pub fn invite_start(state: State<'_, AppState>) -> CmdResult<InviteInfo> {
    state.touch();
    state.engine.invite_start().map_err(err)
}

#[tauri::command]
pub fn invite_cancel(state: State<'_, AppState>) {
    state.engine.invite_cancel();
}

#[tauri::command]
pub fn invite_respond(state: State<'_, AppState>, request_id: u64, approve: bool) -> CmdResult<()> {
    state
        .engine
        .invite_respond(request_id, approve)
        .map_err(err)
}

#[tauri::command]
pub fn sync_status(state: State<'_, AppState>) -> SyncStatus {
    state.engine.sync_status()
}

#[tauri::command]
pub async fn sync_now(state: State<'_, AppState>) -> CmdResult<usize> {
    let results = state.engine.sync_now().await.map_err(err)?;
    Ok(results.iter().filter(|r| r.result.is_ok()).count())
}

#[tauri::command]
pub async fn add_peer(state: State<'_, AppState>, addr: String) -> CmdResult<()> {
    state.engine.add_manual_peer(&addr, false).map_err(err)?;
    let target = lp_engine::devices::parse_addr(&addr).ok_or("expected an IP address")?;
    state.engine.sync_with(target, false).await.map_err(err)
}

#[tauri::command]
pub async fn select_file(
    app: AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    selections: State<'_, FileSelections>,
    purpose: FilePurpose,
) -> CmdResult<Option<FileSelection>> {
    use tauri_plugin_dialog::DialogExt;

    let generation = file_selections::unlocked_session(&state.engine, window.label())?;
    state.touch();
    let dialog = app.dialog().file();
    #[cfg(desktop)]
    let dialog = dialog.set_parent(&window);
    let reader_app = app.clone();
    let selected = blocking(move || {
        let path = match purpose {
            FilePurpose::Import => {
                let dialog = dialog.set_title("Import passwords");
                // Android's MIME filters omit .lpbackup and .kdbx. The bounded Rust
                // reader and parser validate the file the customer selected.
                #[cfg(not(target_os = "android"))]
                let dialog =
                    dialog.add_filter("Password exports", &["json", "csv", "kdbx", "lpbackup"]);
                dialog.blocking_pick_file()
            }
            FilePurpose::KeepassKey => dialog
                .set_title("Choose a KeePass key file")
                .blocking_pick_file(),
            FilePurpose::JsonExport => dialog
                .set_title("Export unencrypted")
                .set_file_name("localpass-export.json")
                .add_filter("JSON", &["json"])
                .blocking_save_file(),
            FilePurpose::BackupExport => dialog
                .set_title("Save encrypted backup")
                .set_file_name(format!("localpass-{}.lpbackup", lp_core::hlc::now_ms()))
                .add_filter("LocalPass backup", &["lpbackup"])
                .blocking_save_file(),
            #[cfg(desktop)]
            FilePurpose::TotpQr => dialog
                .set_title("Choose a two-factor QR image")
                .add_filter("Pictures", &["png", "jpg", "jpeg", "bmp", "webp"])
                .blocking_pick_file(),
        };
        let Some(path) = path else { return Ok(None) };
        let import_kind = if purpose == FilePurpose::Import {
            let file = file_selections::open(&reader_app, path.clone())?;
            Some(lp_engine::import_export::selected_import_kind(file).map_err(err)?)
        } else {
            None
        };
        let name = file_selections::name(&reader_app, &path);
        Ok(Some((path, name, import_kind)))
    })
    .await?;
    let Some((path, name, import_kind)) = selected else {
        return Ok(None);
    };
    file_selections::check_session(&state.engine, generation)?;
    let token = selections.issue(window.label(), generation, purpose, path)?;
    state.touch();
    Ok(Some(FileSelection {
        token,
        name,
        import_kind,
    }))
}

#[tauri::command]
pub fn discard_file_selection(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    selections: State<'_, FileSelections>,
    selection: String,
) {
    selections.discard(
        window.label(),
        state.engine.session_generation(),
        &selection,
    );
}

#[tauri::command]
pub async fn import_file(
    app: AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    selections: State<'_, FileSelections>,
    selection: String,
    password: Option<String>,
    keyfile: Option<String>,
) -> CmdResult<ImportReport> {
    let generation = file_selections::unlocked_session(&state.engine, window.label())?;
    let path = selections.take(window.label(), generation, &selection, FilePurpose::Import);
    let keyfile = keyfile
        .map(|token| selections.take(window.label(), generation, &token, FilePurpose::KeepassKey))
        .transpose();
    let path = path?;
    let keyfile = keyfile?;
    let engine = state.engine.clone();
    let password = password.map(Zeroizing::new);
    state.touch();
    blocking(move || {
        file_selections::check_session(&engine, generation)?;
        let read = |path, allow_backup| {
            let file = file_selections::open(&app, path)?;
            let size = file.metadata().map_err(err)?.len();
            lp_engine::import_export::read_import_stream(file, size, allow_backup).map_err(err)
        };
        let bytes = read(path, true)?;
        let keyfile = keyfile.map(|path| read(path, false)).transpose()?;
        engine
            .import_file_in_session(
                &bytes,
                password.as_ref().map(|p| p.as_str()),
                keyfile.as_ref().map(|k| k.as_slice()),
                generation,
            )
            .map_err(err)
    })
    .await
}

#[tauri::command]
pub async fn export_backup(
    app: AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    selections: State<'_, FileSelections>,
    selection: String,
    password: String,
) -> CmdResult<()> {
    let generation = file_selections::unlocked_session(&state.engine, window.label())?;
    let path = selections.take(
        window.label(),
        generation,
        &selection,
        FilePurpose::BackupExport,
    )?;
    let engine = state.engine.clone();
    let password = Zeroizing::new(password);
    state.touch();
    blocking(move || {
        file_selections::check_session(&engine, generation)?;
        let bytes = engine.export_backup(&password).map_err(err)?;
        file_selections::check_session(&engine, generation)?;
        file_selections::write(&app, path, &bytes)
    })
    .await
}

#[tauri::command]
pub async fn export_json(
    app: AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    selections: State<'_, FileSelections>,
    selection: String,
) -> CmdResult<usize> {
    let generation = file_selections::unlocked_session(&state.engine, window.label())?;
    let path = selections.take(
        window.label(),
        generation,
        &selection,
        FilePurpose::JsonExport,
    )?;
    let engine = state.engine.clone();
    state.touch();
    blocking(move || {
        file_selections::check_session(&engine, generation)?;
        let json = Zeroizing::new(engine.export_json().map_err(err)?);
        let left_out = engine.passkeys_left_out_of_plain_export().map_err(err)?;
        file_selections::check_session(&engine, generation)?;
        file_selections::write(&app, path, json.as_bytes())?;
        Ok(left_out)
    })
    .await
}

#[tauri::command]
pub fn get_settings(app: AppHandle, state: State<'_, AppState>) -> Settings {
    effective_settings(&app, &state)
}

#[tauri::command]
pub fn save_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: Settings,
) -> CmdResult<()> {
    #[cfg(desktop)]
    {
        use tauri_plugin_autostart::ManagerExt;
        let autolaunch = app.autolaunch();
        let enabled = autolaunch.is_enabled().unwrap_or(false);
        if settings.start_at_login && !enabled {
            autolaunch.enable().map_err(err)?;
        } else if !settings.start_at_login && enabled {
            autolaunch.disable().map_err(err)?;
        }
    }
    #[cfg(mobile)]
    let _ = app;
    settings::save(&state.data_dir, &settings).map_err(err)?;
    #[cfg(target_os = "android")]
    crate::android::set_lock_when_away(settings.auto_lock_minutes != 0);
    *state.settings.lock().expect("settings") = settings;
    Ok(())
}

#[tauri::command]
pub fn leave_vault(state: State<'_, AppState>) -> CmdResult<()> {
    #[cfg(windows)]
    if let Some(id) = state.engine.device_id() {
        crate::hello::delete(&id);
    }
    state.engine.leave_vault().map_err(err)
}

// ---- vault recovery and rejoining a recovered vault (Phase 9.2) ----
//
// The DTOs carry no secret value (see `lp_engine::recovery` and `lp_engine::survivor`). While a
// preview is pending, sync is paused; while a commit or review runs, the vault is frozen.

/// Checks the master password again and says what replacing the vault would do. Sync pauses
/// until the preview is committed, cancelled, expires or the vault locks.
#[tauri::command]
pub async fn recovery_preview(
    state: State<'_, AppState>,
    password: String,
) -> CmdResult<RecoveryPreview> {
    let password = Zeroizing::new(password);
    let preview = state
        .engine
        .recovery_preview(&password)
        .await
        .map_err(err)?;
    state.touch();
    Ok(preview)
}

/// Replaces the vault as the preview `token` described.
#[tauri::command]
pub async fn recovery_commit(
    state: State<'_, AppState>,
    token: String,
) -> CmdResult<RecoveryReport> {
    let report = state.engine.recovery_commit(&token).await.map_err(err)?;
    state.touch();
    Ok(report)
}

#[tauri::command]
pub fn recovery_cancel(state: State<'_, AppState>, token: String) -> CmdResult<()> {
    state.engine.recovery_cancel(&token).map_err(err)
}

#[tauri::command]
pub fn recovery_status(state: State<'_, AppState>) -> CmdResult<RecoveryStatus> {
    state.engine.recovery_status().map_err(err)
}

/// Deletes the recovery archive `generation`; `fingerprint` must be its vault fingerprint as
/// `recovery_status` lists it (the user types or confirms it).
#[tauri::command]
pub async fn recovery_delete_archive(
    state: State<'_, AppState>,
    generation: u64,
    fingerprint: String,
) -> CmdResult<()> {
    let engine = state.engine.clone();
    blocking(move || {
        engine
            .delete_recovery_archive(generation, &fingerprint)
            .map_err(err)
    })
    .await
}

/// Joins the recovered vault `input` (invite code or QR payload) belongs to while this device
/// still has its old vault, and lists this device's changes the new vault does not have.
#[tauri::command]
pub async fn survivor_join(
    state: State<'_, AppState>,
    input: String,
    addrs: Vec<String>,
    password: String,
    device_name: String,
) -> CmdResult<SurvivorPreview> {
    let password = Zeroizing::new(password);
    let preview = state
        .engine
        .survivor_join(&input, &addrs, &password, device_name.trim())
        .await
        .map_err(err)?;
    state.touch();
    Ok(preview)
}

/// Imports the `selected` changes (ids from the preview) and switches to the new vault.
#[tauri::command]
pub async fn survivor_commit(
    state: State<'_, AppState>,
    token: String,
    selected: Vec<String>,
) -> CmdResult<SurvivorReport> {
    let report = state
        .engine
        .survivor_commit(&token, &selected)
        .await
        .map_err(err)?;
    state.touch();
    Ok(report)
}

#[tauri::command]
pub async fn survivor_cancel(state: State<'_, AppState>, token: String) -> CmdResult<()> {
    // Rolling the staged generation back deletes files: off the UI thread.
    let engine = state.engine.clone();
    blocking(move || engine.survivor_cancel(&token).map_err(err)).await
}

// ---- browser extension and passkey provider connection ----

/// Where the built extension is: next to the installed app, or in the repository when developing.
fn extension_folder(app: &AppHandle) -> Option<std::path::PathBuf> {
    use tauri::Manager;
    let has_manifest = |dir: &std::path::Path| dir.join("manifest.json").is_file();
    if let Ok(resources) = app.path().resource_dir() {
        let dir = resources.join("extension");
        if has_manifest(&dir) {
            return Some(dir);
        }
    }
    let exe = std::env::current_exe().ok()?;
    exe.ancestors()
        .map(|a| a.join("extension").join("dist"))
        .find(|dir| has_manifest(dir))
}

/// Where a release RPM puts the Firefox add-on signed by Mozilla, inside the app's resources
/// (`/usr/lib/localpass/firefox/...`). Beside the Chrome folder `extension/`, not in it, so that
/// "Load unpacked" does not take the `.xpi` into the Chrome extension. Only CI adds it (`release.yml`,
/// job `linux`, when the `firefox` job signed one); local builds have none.
const FIREFOX_ADDON: &str = "firefox/localpass-firefox.xpi";

/// The signed Firefox add-on in `resources`, when this build ships one.
fn firefox_addon_in(resources: &std::path::Path) -> Option<std::path::PathBuf> {
    let file = resources.join(FIREFOX_ADDON);
    file.is_file().then_some(file)
}

/// The signed Firefox add-on that came with the installed app (a release RPM), if any.
fn firefox_addon(app: &AppHandle) -> Option<std::path::PathBuf> {
    use tauri::Manager;
    firefox_addon_in(&app.path().resource_dir().ok()?)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
// Android has no browser connection: there the list stays empty.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub struct BrowserInfo {
    name: &'static str,
    /// The browser is there for this user (Linux: it has been run; Windows: always true).
    present: bool,
    /// The browser finds the helper, and the registration points at this copy of the app.
    registered: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserStatus {
    /// The connection to browsers exists on Windows and Linux.
    available: bool,
    /// `windows` or `linux`: how the UI words the registration and the "is it you?" check.
    os: &'static str,
    extension_id: &'static str,
    extension_folder: Option<String>,
    /// The signed Firefox add-on (`.xpi`) shipped with the app: a release RPM built with the
    /// signing secrets. `None` in other builds; Settings then points at the release page.
    firefox_addon: Option<String>,
    /// The browsers we register with (Windows: Chrome and Edge; Linux: Firefox and the Chromium
    /// browsers).
    browsers: Vec<BrowserInfo>,
    /// Linux: the program of another copy of LocalPass, when some browser's manifest names it
    /// instead of this copy.
    other_copy: Option<String>,
    clients: Vec<crate::broker::ClientInfo>,
    /// Whether the browser connection listens, is being tried again, or failed (and why; L-11).
    listener: lp_broker::startup::ListenerStatus,
}

fn browser_status_of(app: &AppHandle, state: &AppState) -> BrowserStatus {
    use tauri::Manager;
    let clients = app
        .try_state::<crate::broker::BrokerState>()
        .map(|b| {
            use lp_broker::ClientStore;
            let mut list: Vec<_> = b
                .host
                .clients()
                .list()
                .into_iter()
                .map(Into::into)
                .collect();
            list.sort_by_key(|c: &crate::broker::ClientInfo| std::cmp::Reverse(c.last_used_ms));
            list
        })
        .unwrap_or_default();
    let listener = app
        .try_state::<crate::broker::BrokerState>()
        .map(|b| b.listener_status())
        .unwrap_or(lp_broker::startup::ListenerStatus::Unsupported);
    #[cfg(windows)]
    let (available, os, browsers, other_copy) = {
        let exe = std::env::current_exe().unwrap_or_default();
        let browsers: Vec<BrowserInfo> = crate::native_messaging::BROWSERS
            .iter()
            .map(|&(name, key)| BrowserInfo {
                name,
                present: true,
                registered: crate::native_messaging::is_registered(key, &state.data_dir, &exe),
            })
            .collect();
        (true, "windows", browsers, None)
    };
    #[cfg(target_os = "linux")]
    let (available, os, browsers, other_copy) = {
        let _ = state;
        let exe = std::env::current_exe().unwrap_or_default();
        let seen = crate::native_messaging::Places::from_env()
            .map(|places| crate::native_messaging::status(&places, &exe))
            .unwrap_or_default();
        let other_copy = seen
            .iter()
            .find_map(|b| b.other_copy.as_ref())
            .map(|p| p.display().to_string());
        let browsers: Vec<BrowserInfo> = seen
            .into_iter()
            .map(|b| BrowserInfo {
                name: b.name,
                present: b.present,
                registered: b.registered,
            })
            .collect();
        (true, "linux", browsers, other_copy)
    };
    #[cfg(not(any(windows, target_os = "linux")))]
    let (available, os, browsers, other_copy) = {
        let _ = state;
        (false, "", Vec::new(), None)
    };
    BrowserStatus {
        available,
        os,
        extension_id: lp_broker::nmhost::EXTENSION_ID,
        extension_folder: extension_folder(app).map(|p| p.display().to_string()),
        firefox_addon: firefox_addon(app).map(|p| p.display().to_string()),
        browsers,
        other_copy,
        clients,
        listener,
    }
}

#[tauri::command]
pub fn browser_status(app: AppHandle, state: State<'_, AppState>) -> BrowserStatus {
    browser_status_of(&app, &state)
}

/// Lets the browsers start LocalPass as the extension's helper (Chrome and Edge on Windows;
/// Firefox and the Chromium browsers that have been run on Linux). Also "Use this copy".
#[tauri::command]
pub fn browser_install(app: AppHandle, state: State<'_, AppState>) -> CmdResult<BrowserStatus> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(err)?;
        crate::native_messaging::install(&state.data_dir, &exe).map_err(err)?;
        Ok(browser_status_of(&app, &state))
    }
    #[cfg(target_os = "linux")]
    {
        let exe = std::env::current_exe().map_err(err)?;
        let places = crate::native_messaging::Places::from_env().map_err(err)?;
        crate::native_messaging::install(&places, &exe).map_err(err)?;
        Ok(browser_status_of(&app, &state))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (&app, &state);
        Err("the browser connection is not available on this system".into())
    }
}

#[tauri::command]
pub fn browser_remove(app: AppHandle, state: State<'_, AppState>) -> CmdResult<BrowserStatus> {
    #[cfg(windows)]
    crate::native_messaging::remove(&state.data_dir).map_err(err)?;
    #[cfg(target_os = "linux")]
    crate::native_messaging::remove(&crate::native_messaging::Places::from_env().map_err(err)?)
        .map_err(err)?;
    Ok(browser_status_of(&app, &state))
}

/// Forgets a paired browser or provider and ends its open connections; it has to be approved
/// again to reconnect.
#[tauri::command]
pub fn browser_client_remove(app: AppHandle, id: String) -> CmdResult<()> {
    use tauri::Manager;
    let broker = app
        .try_state::<crate::broker::BrokerState>()
        .ok_or("the browser connection is not running")?;
    // Its connections are closed even when this fails; it stays listed so the user can retry.
    broker.forget_client(&id).map_err(|e| {
        format!("Could not save the change ({e}). Its connection was closed, but it is still paired: try again.")
    })
}

/// The user's answer to "a browser wants to connect" and to "replace what is saved?". False when
/// the answer reached no one: the request had already ended (timed out, cancelled, connection
/// dropped), or an approval for a check that needs the master password (Linux).
#[tauri::command]
pub fn broker_respond(app: AppHandle, request_id: u64, approve: bool) -> bool {
    use tauri::Manager;
    app.try_state::<crate::broker::BrokerState>()
        .is_some_and(|broker| broker.host.respond(request_id, approve))
}

/// Opens the pairing window (9.3c, L-5): for two minutes, or until one pairing ended, the window
/// is closed or the vault locks, a browser extension (`kind` "extension"), the Windows provider
/// ("provider") or either (`None`) may ask to connect. Without it a new client gets
/// `pairingClosed` and nothing is shown. Changes arrive as `brokerPairingWindow` events.
#[tauri::command]
pub async fn broker_pairing_open(
    app: AppHandle,
    kind: Option<lp_broker::ClientKind>,
) -> CmdResult<lp_broker::PairingStatus> {
    use tauri::Manager;
    let broker = app
        .try_state::<crate::broker::BrokerState>()
        .ok_or("the browser connection is not running")?;
    broker.broker.open_pairing(kind).map_err(|e| e.message)
}

/// Closes the pairing window; a pairing waiting for approval is refused.
#[tauri::command]
pub fn broker_pairing_close(app: AppHandle) {
    use tauri::Manager;
    if let Some(broker) = app.try_state::<crate::broker::BrokerState>() {
        broker.broker.close_pairing();
    }
}

/// The pairing window as it stands (open, for which kind, until when, and a pending pairing's
/// client name and code).
#[tauri::command]
pub fn broker_pairing_status(app: AppHandle) -> lp_broker::PairingStatus {
    use tauri::Manager;
    app.try_state::<crate::broker::BrokerState>()
        .map(|broker| broker.broker.pairing_status())
        .unwrap_or_default()
}

/// Which browser is waiting for an unlock (the unlock screen asks when it appears; changes
/// arrive as `unlockWaiting` events).
#[tauri::command]
pub fn broker_unlock_waiting(app: AppHandle) -> crate::broker::WaitingView {
    use tauri::Manager;
    app.try_state::<crate::broker::BrokerState>()
        .map(|broker| broker.host.unlock_waiting())
        .unwrap_or(crate::broker::WaitingView {
            version: 0,
            name: None,
            what: None,
        })
}

/// "Try again" for a browser connection that could not start (L-11). False when it is not
/// waiting to be tried again (it runs, or is starting).
#[tauri::command]
pub fn broker_retry(app: AppHandle) -> bool {
    use tauri::Manager;
    app.try_state::<crate::broker::BrokerState>()
        .is_some_and(|broker| broker.retry_listener())
}

/// A master password typed into the dialog of a browser's "is it you?" check (Linux). A wrong
/// password keeps the dialog open; the fifth wrong one or `broker_respond(id, false)` refuses.
#[cfg(all(desktop, not(windows)))]
#[tauri::command]
pub async fn broker_verify(
    app: AppHandle,
    request_id: u64,
    password: String,
) -> CmdResult<crate::broker::VerifyOutcome> {
    use tauri::Manager;
    let broker = app
        .try_state::<crate::broker::BrokerState>()
        .ok_or("the browser connection is not running")?;
    let host = broker.host.clone();
    let password = Zeroizing::new(password);
    blocking(move || host.verify_password(request_id, &password)).await
}

/// Opens the folder with the built extension in Explorer, for "Load unpacked".
#[tauri::command]
pub fn open_extension_folder(app: AppHandle) -> CmdResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let folder = extension_folder(&app).ok_or(
        "the extension has not been built yet (run `bun run build` in the extension folder)",
    )?;
    app.opener()
        .open_path(folder.to_string_lossy(), None::<&str>)
        .map_err(err)
}

/// Shows the signed Firefox add-on in the file manager (the file selected), for Firefox's
/// "Install Add-on From File".
#[tauri::command]
pub fn open_firefox_addon(app: AppHandle) -> CmdResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let file =
        firefox_addon(&app).ok_or("this copy of LocalPass came without the Firefox add-on")?;
    app.opener().reveal_item_in_dir(file).map_err(err)
}

// ---- Windows passkey provider (Settings > Windows passkeys) ----

pub use crate::windows_passkeys::Status as WindowsPasskeysStatus;

/// The manager exists on Windows (not in a development profile); elsewhere `None`.
#[cfg(windows)]
fn passkey_manager(app: &AppHandle) -> Option<std::sync::Arc<crate::windows_passkeys::Manager>> {
    use tauri::Manager;
    app.try_state::<std::sync::Arc<crate::windows_passkeys::Manager>>()
        .map(|state| state.inner().clone())
}

/// What the set-up looks like. `available` is false where the section should not show.
#[tauri::command]
pub async fn windows_passkeys_status(app: AppHandle) -> WindowsPasskeysStatus {
    #[cfg(windows)]
    if let Some(manager) = passkey_manager(&app) {
        return tauri::async_runtime::spawn_blocking(move || manager.status())
            .await
            .unwrap_or_default();
    }
    let _ = app;
    WindowsPasskeysStatus::default()
}

/// Registers the passkey provider with Windows (switched off until the user turns it on there).
#[tauri::command]
pub async fn windows_passkeys_setup(app: AppHandle) -> CmdResult<WindowsPasskeysStatus> {
    #[cfg(windows)]
    {
        let manager = passkey_manager(&app).ok_or(WINDOWS_ONLY)?;
        blocking(move || manager.setup()).await
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err(WINDOWS_ONLY.into())
    }
}

/// Pairs the provider with this app (the usual approval dialog appears).
#[tauri::command]
pub async fn windows_passkeys_pair(app: AppHandle) -> CmdResult<WindowsPasskeysStatus> {
    #[cfg(windows)]
    {
        let manager = passkey_manager(&app).ok_or(WINDOWS_ONLY)?;
        blocking(move || manager.pair()).await
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err(WINDOWS_ONLY.into())
    }
}

/// Takes LocalPass out of Windows' passkey list and removes the provider package.
#[tauri::command]
pub async fn windows_passkeys_remove(
    app: AppHandle,
    forget_pairing: bool,
) -> CmdResult<WindowsPasskeysStatus> {
    #[cfg(windows)]
    {
        let manager = passkey_manager(&app).ok_or(WINDOWS_ONLY)?;
        blocking(move || manager.remove(forget_pairing)).await
    }
    #[cfg(not(windows))]
    {
        let _ = (app, forget_pairing);
        Err(WINDOWS_ONLY.into())
    }
}

/// Opens Windows' page where passkey providers are turned on.
#[tauri::command]
pub fn windows_passkeys_open_settings(app: AppHandle) -> CmdResult<()> {
    #[cfg(windows)]
    {
        passkey_manager(&app).ok_or(WINDOWS_ONLY)?.open_settings()
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err(WINDOWS_ONLY.into())
    }
}

const WINDOWS_ONLY: &str = "Windows passkeys are only available in the Windows app";

// ---- Android: autofill and passkey provider set-up ----

/// Where the phone-level set-up stands. Each of `autofill`, `credential_provider`, `screen_lock`
/// and `local_network` is "unsupported", "on", "off" or "unknown" (Android does not tell apps).
/// `screen_lock` is "off" when the phone has no screen lock, which passkeys need.
#[derive(Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidSetup {
    pub sdk: u32,
    pub autofill: String,
    pub credential_provider: String,
    pub screen_lock: String,
    pub local_network: String,
}

/// Reads the set-up state from Android. Only on Android; elsewhere everything is "unsupported".
#[tauri::command]
pub async fn android_setup_status(app: AppHandle) -> CmdResult<AndroidSetup> {
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        // The plugin call waits for Kotlin, so it must not run on the main thread.
        blocking(move || {
            app.state::<crate::mobile::MobileBridge<tauri::Wry>>()
                .setup_status()
        })
        .await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        let unsupported = || "unsupported".to_string();
        Ok(AndroidSetup {
            sdk: 0,
            autofill: unsupported(),
            credential_provider: unsupported(),
            screen_lock: unsupported(),
            local_network: unsupported(),
        })
    }
}

/// Opens an Android settings page for one set-up step: "autofill", "credentials" or "app".
#[tauri::command]
pub async fn android_open_setup(app: AppHandle, target: String) -> CmdResult<()> {
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        blocking(move || {
            app.state::<crate::mobile::MobileBridge<tauri::Wry>>()
                .open_setup(&target)
        })
        .await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, target);
        Err("this is only available on Android".into())
    }
}

#[cfg(test)]
mod tests {
    use super::{firefox_addon_in, pretty_name};

    #[test]
    fn the_firefox_addon_is_found_only_where_the_rpm_puts_it() {
        let dir = tempfile::tempdir().unwrap();
        let resources = dir.path();
        // A build without the signed add-on (local builds, a release without the signing secrets).
        assert_eq!(firefox_addon_in(resources), None);
        // Not inside the Chrome folder, and not under another name.
        std::fs::create_dir_all(resources.join("extension")).unwrap();
        std::fs::write(resources.join("extension/localpass-firefox.xpi"), b"x").unwrap();
        std::fs::create_dir_all(resources.join("firefox")).unwrap();
        std::fs::write(resources.join("firefox/localpass-firefox-0.3.0.xpi"), b"x").unwrap();
        assert_eq!(firefox_addon_in(resources), None);
        // A folder of that name is not the add-on.
        std::fs::create_dir(resources.join("firefox/localpass-firefox.xpi")).unwrap();
        assert_eq!(firefox_addon_in(resources), None);
        std::fs::remove_dir(resources.join("firefox/localpass-firefox.xpi")).unwrap();
        std::fs::write(resources.join("firefox/localpass-firefox.xpi"), b"x").unwrap();
        assert_eq!(
            firefox_addon_in(resources),
            Some(resources.join("firefox").join("localpass-firefox.xpi"))
        );
    }

    #[test]
    fn device_name_suggestions_come_from_the_first_label() {
        assert_eq!(
            pretty_name("fedora.localdomain\n").as_deref(),
            Some("Fedora")
        );
        assert_eq!(pretty_name("WORK-PC").as_deref(), Some("Work-pc"));
        assert_eq!(pretty_name("  \n"), None);
        assert_eq!(pretty_name(""), None);
    }
}
