//! File grants issued by Rust after a native picker or a native QR image drop.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lp_engine::{Engine, VaultStatus};
use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use tauri_plugin_dialog::FilePath;

const TTL: Duration = Duration::from_secs(10 * 60);
const LIMIT: usize = 16;
const INVALID: &str = "This file selection is unavailable. Choose the file again.";

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FilePurpose {
    Import,
    KeepassKey,
    JsonExport,
    BackupExport,
    #[cfg(desktop)]
    TotpQr,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileSelection {
    pub token: String,
    pub name: String,
    pub import_kind: Option<lp_engine::import_export::ImportKind>,
}

struct Grant {
    path: FilePath,
    purpose: FilePurpose,
    window: String,
    generation: u64,
    issued: Instant,
}

#[derive(Default)]
pub struct FileSelections(Mutex<HashMap<String, Grant>>);

impl FileSelections {
    fn prune(grants: &mut HashMap<String, Grant>, generation: u64, now: Instant) {
        grants.retain(|_, g| g.generation >= generation && now.duration_since(g.issued) < TTL);
    }

    pub fn issue(
        &self,
        window: &str,
        generation: u64,
        purpose: FilePurpose,
        path: FilePath,
    ) -> Result<String, String> {
        let bytes = lp_core::crypto::random_bytes::<24>().map_err(|e| e.to_string())?;
        let token = data_encoding::BASE64URL_NOPAD.encode(&bytes);
        let mut grants = self.0.lock().map_err(|_| INVALID)?;
        let issued = Instant::now();
        Self::prune(&mut grants, generation, issued);
        #[cfg(desktop)]
        if purpose == FilePurpose::TotpQr {
            // A native drop outside the QR form may have no webview listener to discard it.
            grants.retain(|_, g| {
                g.window != window || g.generation != generation || g.purpose != purpose
            });
        }
        if grants.len() >= LIMIT {
            return Err(
                "Too many pending file selections. Close a file dialog and try again.".into(),
            );
        }
        grants.insert(
            token.clone(),
            Grant {
                path,
                purpose,
                window: window.into(),
                generation,
                issued,
            },
        );
        Ok(token)
    }

    pub fn take(
        &self,
        window: &str,
        generation: u64,
        token: &str,
        purpose: FilePurpose,
    ) -> Result<FilePath, String> {
        self.remove(window, generation, token, Some(purpose))
            .ok_or_else(|| INVALID.into())
    }

    pub fn discard(&self, window: &str, generation: u64, token: &str) {
        self.remove(window, generation, token, None);
    }

    pub fn discard_window(&self, window: &str) {
        if let Ok(mut grants) = self.0.lock() {
            grants.retain(|_, g| g.window != window);
        }
    }

    fn remove(
        &self,
        window: &str,
        generation: u64,
        token: &str,
        purpose: Option<FilePurpose>,
    ) -> Option<FilePath> {
        let mut grants = self.0.lock().ok()?;
        Self::prune(&mut grants, generation, Instant::now());
        let grant = grants.get(token)?;
        if grant.generation != generation
            || grant.window != window
            || purpose.is_some_and(|p| p != grant.purpose)
        {
            return None;
        }
        grants.remove(token).map(|grant| grant.path)
    }
}

pub fn unlocked_session(engine: &Engine, window: &str) -> Result<u64, String> {
    let (generation, status) = engine.session_state();
    if window != "main" || !matches!(status, VaultStatus::Unlocked) {
        return Err(INVALID.into());
    }
    Ok(generation)
}

pub fn check_session(engine: &Engine, generation: u64) -> Result<(), String> {
    if matches!(engine.session_state(), (current, VaultStatus::Unlocked) if current == generation) {
        Ok(())
    } else {
        Err(INVALID.into())
    }
}

pub fn name(app: &AppHandle, path: &FilePath) -> String {
    #[cfg(target_os = "android")]
    if let FilePath::Url(uri) = path
        && uri.scheme() == "content"
    {
        use tauri::Manager;
        return app
            .state::<crate::mobile::MobileBridge<tauri::Wry>>()
            .file_display_name(uri.as_str())
            .filter(|name| !name.is_empty() && !name.contains(['/', '\\']))
            .unwrap_or_else(|| "Selected file".into());
    }
    let _ = app;
    path.clone()
        .into_path()
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "Selected file".into())
}

fn local_path(path: FilePath) -> Result<std::path::PathBuf, String> {
    path.into_path()
        .map_err(|_| "Could not open the selected file".into())
}

pub fn open(app: &AppHandle, path: FilePath) -> Result<std::fs::File, String> {
    #[cfg(target_os = "android")]
    if matches!(&path, FilePath::Url(uri) if uri.scheme() == "content") {
        use tauri_plugin_fs::{FsExt, OpenOptions};
        return app
            .fs()
            .open(path, OpenOptions::new().read(true).to_owned())
            .map_err(|_| "Could not open the selected file".into());
    }
    let _ = app;
    let file = std::fs::File::open(local_path(path)?).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("Choose a regular file".into());
    }
    Ok(file)
}

pub fn write(app: &AppHandle, path: FilePath, bytes: &[u8]) -> Result<(), String> {
    #[cfg(target_os = "android")]
    if matches!(&path, FilePath::Url(uri) if uri.scheme() == "content") {
        use std::io::Write;
        use tauri_plugin_fs::{FsExt, OpenOptions};
        // Android's document provider owns this destination and its filesystem permissions.
        let mut file = app
            .fs()
            .open(
                path,
                OpenOptions::new().write(true).truncate(true).to_owned(),
            )
            .map_err(|_| "Could not open the selected destination".to_string())?;
        return file
            .write_all(bytes)
            .and_then(|()| file.flush())
            .map_err(|e| e.to_string());
    }
    let _ = app;
    lp_files::write(&local_path(path)?, bytes).map_err(|e| e.to_string())
}

#[cfg(desktop)]
pub fn qr_path(path: FilePath) -> Result<std::path::PathBuf, String> {
    local_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(grants: &FileSelections, generation: u64, purpose: FilePurpose) -> String {
        grants
            .issue("main", generation, purpose, FilePath::Path("dummy".into()))
            .unwrap()
    }

    #[test]
    fn a_grant_is_typed_window_bound_and_single_use() {
        let grants = FileSelections::default();
        let token = issue(&grants, 1, FilePurpose::Import);
        assert!(
            grants
                .take("main", 1, "dummy", FilePurpose::Import)
                .is_err()
        );
        assert!(
            grants
                .take("other", 1, &token, FilePurpose::Import)
                .is_err()
        );
        assert!(
            grants
                .take("main", 1, &token, FilePurpose::KeepassKey)
                .is_err()
        );
        assert_eq!(
            grants
                .take("main", 1, &token, FilePurpose::Import)
                .unwrap()
                .as_path(),
            Some(std::path::Path::new("dummy"))
        );
        assert!(grants.take("main", 1, &token, FilePurpose::Import).is_err());
    }

    #[test]
    fn a_grant_is_invalid_after_cancellation_expiry_or_a_session_change() {
        let grants = FileSelections::default();
        let purpose = FilePurpose::JsonExport;
        let cancelled = issue(&grants, 1, purpose);
        grants.discard("main", 1, &cancelled);
        assert!(grants.take("main", 1, &cancelled, purpose).is_err());
        let expired = issue(&grants, 1, purpose);
        grants.0.lock().unwrap().get_mut(&expired).unwrap().issued = Instant::now() - TTL;
        assert!(grants.take("main", 1, &expired, purpose).is_err());
        let stale = issue(&grants, 1, purpose);
        assert!(grants.take("main", 2, &stale, purpose).is_err());
    }

    #[test]
    fn pending_grants_are_bounded_and_old_sessions_do_not_take_up_slots() {
        let grants = FileSelections::default();
        for _ in 0..LIMIT {
            issue(&grants, 1, FilePurpose::Import);
        }
        assert!(
            grants
                .issue(
                    "main",
                    1,
                    FilePurpose::Import,
                    FilePath::Path("dummy".into())
                )
                .is_err()
        );
        issue(&grants, 2, FilePurpose::Import);
        assert_eq!(grants.0.lock().unwrap().len(), 1);
    }
}
