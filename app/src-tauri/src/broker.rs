//! Connects the broker (`lp-broker`) to the app. Approving a new browser, unlocking and the
//! Windows Hello check all go through the UI, and paired clients are kept encrypted next to
//! the vault. The broker runs on Windows (named pipe) and Linux (Unix socket).

use std::collections::BTreeMap;
#[cfg(not(windows))]
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lp_broker::check::{Approvals, Session};
use lp_broker::server::BoxFuture;
use lp_broker::startup::{ListenerStatus, Retry};
use lp_broker::{
    Broker, ClientRecord, ClientStore, Host, OverwritePrompt, PairingPrompt, PairingStatus, Policy,
    UnlockOutcome, UserCheck,
};
use lp_engine::{Engine, LocalProtect, VaultStatus};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tracing::{debug, warn};

use crate::AppState;

const CLIENTS_PURPOSE: &[u8] = b"localpass-broker-clients-v1";

/// Paired clients (browser extensions, the Windows passkey provider), one file protected by the
/// platform (DPAPI on Windows, the system keyring on Linux; see `lp_engine::LocalProtect`).
pub struct ClientFile {
    path: PathBuf,
    protector: Arc<dyn LocalProtect>,
    clients: Mutex<BTreeMap<String, ClientRecord>>,
    /// The file existed but could not be read: the first save keeps a copy of it (RA-5).
    unreadable: AtomicBool,
    /// Writes the file (a seam for tests: a failing writer).
    write: Box<WriteFile>,
}

type WriteFile = dyn Fn(&Path, &[u8]) -> io::Result<()> + Send + Sync;

/// Replaces `path` with `bytes` as one step: a temporary file in the same folder is written and
/// flushed to disk, then renamed over the old file. On any error the old file is untouched.
fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        // The rename itself reaches the disk with the folder (best effort).
        #[cfg(unix)]
        if let Some(dir) = path.parent() {
            let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

impl ClientFile {
    pub fn load(path: PathBuf, protector: Arc<dyn LocalProtect>) -> Self {
        let mut unreadable = false;
        let clients = match std::fs::read(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => {
                warn!(error = %e, "could not read the paired clients; starting empty");
                unreadable = true;
                BTreeMap::new()
            }
            Ok(blob) => {
                let list = protector
                    .unprotect(CLIENTS_PURPOSE, &blob)
                    .map_err(|e| e.to_string())
                    .and_then(|plain| {
                        serde_json::from_slice::<Vec<ClientRecord>>(&plain)
                            .map_err(|e| e.to_string())
                    });
                match list {
                    Ok(list) => list.into_iter().map(|c| (c.id.clone(), c)).collect(),
                    Err(e) => {
                        warn!(error = %e, "could not read the paired clients; starting empty");
                        unreadable = true;
                        BTreeMap::new()
                    }
                }
            }
        };
        Self {
            path,
            protector,
            clients: Mutex::new(clients),
            unreadable: AtomicBool::new(unreadable),
            write: Box::new(write_atomically),
        }
    }

    #[cfg(test)]
    fn with_writer(mut self, write: Box<WriteFile>) -> Self {
        self.write = write;
        self
    }

    /// Writes `clients` as the new file. Callers change their map in memory only after this
    /// succeeded, so memory and file always agree.
    fn save(&self, clients: &BTreeMap<String, ClientRecord>) -> io::Result<()> {
        let list: Vec<&ClientRecord> = clients.values().collect();
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(&list).map_err(io::Error::other)?);
        let blob = self
            .protector
            .protect(CLIENTS_PURPOSE, &plain)
            .map_err(io::Error::other)?;
        if self.unreadable.load(Ordering::SeqCst) {
            // A file we could not read is about to be replaced (the next pairing). A later start, or a
            // person, may still be able to use it, so keep the bytes.
            let _ = std::fs::copy(&self.path, self.path.with_extension("unreadable"));
        }
        (self.write)(&self.path, &blob)?;
        self.unreadable.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Applies `change` to a copy of the clients, writes that, and only then makes it the clients
    /// in memory. On a write error nothing changes.
    fn update(&self, change: impl FnOnce(&mut BTreeMap<String, ClientRecord>)) -> io::Result<()> {
        let mut clients = self.clients.lock().expect("clients");
        let mut next = clients.clone();
        change(&mut next);
        self.save(&next)?;
        *clients = next;
        Ok(())
    }
}

impl ClientStore for ClientFile {
    fn get(&self, id: &str) -> Option<ClientRecord> {
        self.clients.lock().expect("clients").get(id).cloned()
    }

    fn insert(&self, record: ClientRecord) -> io::Result<()> {
        self.update(|clients| {
            clients.insert(record.id.clone(), record);
        })
    }

    /// B-3: the client stays (in memory and in the file) unless the new file was written, so a
    /// failed removal is visible and can be tried again; [`BrokerState::forget_client`] still
    /// closes its connections.
    fn remove(&self, id: &str) -> io::Result<()> {
        if !self.clients.lock().expect("clients").contains_key(id) {
            return Ok(());
        }
        self.update(|clients| {
            clients.remove(id);
        })
    }

    fn list(&self) -> Vec<ClientRecord> {
        self.clients
            .lock()
            .expect("clients")
            .values()
            .cloned()
            .collect()
    }

    fn touch(&self, id: &str, now_ms: u64) {
        let due = self
            .clients
            .lock()
            .expect("clients")
            .get(id)
            // Written at most once a minute: the timestamp is only for the settings list.
            .is_some_and(|client| now_ms.saturating_sub(client.last_used_ms) > 60_000);
        if due {
            let _ = self.update(|clients| {
                if let Some(client) = clients.get_mut(id) {
                    client.last_used_ms = now_ms;
                }
            });
        }
    }
}

/// The kinds of prompt a broker client can raise (for the prompt log; Linux restores the window
/// after them, see `prompt_window.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum PromptKind {
    Unlock,
    Verify,
    Overwrite,
    Pairing,
}

impl PromptKind {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn name(self) -> &'static str {
        match self {
            PromptKind::Unlock => "unlock",
            PromptKind::Verify => "verify",
            PromptKind::Overwrite => "overwrite",
            PromptKind::Pairing => "pairing",
        }
    }
}

/// The window around one prompt: on Linux the guard of `prompt_window.rs`, which puts the window
/// back when the last prompt ends; elsewhere it only shows the window, as before.
#[cfg(target_os = "linux")]
type PromptWindow<'a> = crate::prompt_window::Prompt<'a, crate::prompt_window::TauriWindow>;

#[cfg(not(target_os = "linux"))]
struct PromptWindow<'a>(&'a AppHandle);

#[cfg(not(target_os = "linux"))]
impl PromptWindow<'_> {
    async fn raise(&self) {
        crate::show_main(self.0);
    }

    fn ended(&mut self, _outcome: &'static str) {}
}

/// Which broker client is waiting for an unlock, for the unlock screen: "Firefox extension is
/// waiting". The newest waiting one is shown. `version` grows with every change, so the screen
/// can tell a stale answer (its own question on mount) from a newer event.
#[derive(Default)]
pub struct UnlockWaiting {
    state: Mutex<WaitingState>,
}

#[derive(Default)]
struct WaitingState {
    version: u64,
    next: u64,
    /// (token, the check that waits).
    entries: Vec<(u64, UserCheck)>,
}

/// What the unlock screen shows: the client waiting, if any, and what its request would do
/// ("Chrome extension wants to sign in to example.com with a passkey"; L-9). Both are built only
/// from the cleaned client name and an origin or relying-party id the broker checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitingView {
    pub version: u64,
    pub name: Option<String>,
    pub what: Option<String>,
}

impl WaitingState {
    fn view(&self) -> WaitingView {
        let newest = self.entries.last().map(|(_, check)| check);
        WaitingView {
            version: self.version,
            name: newest.map(|c| c.client_name.clone()),
            what: newest.map(UserCheck::describe),
        }
    }
}

impl UnlockWaiting {
    fn add(&self, check: &UserCheck) -> (u64, WaitingView) {
        let mut state = self.state.lock().expect("unlock waiting");
        state.next += 1;
        state.version += 1;
        let token = state.next;
        state.entries.push((token, check.clone()));
        (token, state.view())
    }

    /// The check the screen shows now (the newest waiting one).
    fn shown(&self) -> Option<u64> {
        let state = self.state.lock().expect("unlock waiting");
        state.entries.last().map(|(_, check)| check.request)
    }

    fn remove(&self, token: u64) -> WaitingView {
        let mut state = self.state.lock().expect("unlock waiting");
        state.entries.retain(|(t, _)| *t != token);
        state.version += 1;
        state.view()
    }

    pub fn view(&self) -> WaitingView {
        self.state.lock().expect("unlock waiting").view()
    }
}

/// A client's unlock that the screen is told about; dropped (unlocked, refused, timed out, or the
/// client left) it is taken off the screen again.
struct Waiting<'a> {
    host: &'a AppHost,
    token: u64,
}

impl<'a> Waiting<'a> {
    fn new(host: &'a AppHost, check: &UserCheck) -> Self {
        let (token, view) = host.waiting.add(check);
        host.emit_waiting(view);
        Self { host, token }
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let view = self.host.waiting.remove(self.token);
        self.host.emit_waiting(view);
    }
}

pub struct AppHost {
    app: AppHandle,
    engine: Engine,
    clients: ClientFile,
    approvals: Approvals,
    waiting: UnlockWaiting,
    /// Puts the window back after the prompts a browser raised (Linux).
    #[cfg(target_os = "linux")]
    windows: crate::prompt_window::PromptWindows<crate::prompt_window::TauriWindow>,
    /// Open master-password checks (request id -> wrong tries so far).
    #[cfg(not(windows))]
    verifying: Mutex<HashMap<u64, u32>>,
}

/// How a master-password try for a browser's check went.
#[cfg(all(desktop, not(windows)))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum VerifyOutcome {
    /// The password was right; the browser's request goes on.
    Accepted,
    /// Wrong; the dialog stays open.
    Wrong,
    /// Too many wrong tries; the request is refused and the dialog closes.
    Refused,
}

/// Wrong tries after which a check is refused (the browser may ask again, which opens a new one).
#[cfg(all(desktop, not(windows)))]
const MAX_VERIFY_TRIES: u32 = 5;

impl AppHost {
    pub fn new(
        app: AppHandle,
        engine: Engine,
        data_dir: &std::path::Path,
        protector: Arc<dyn LocalProtect>,
    ) -> Self {
        #[cfg(target_os = "linux")]
        let windows = {
            crate::prompt_window::log_display_backend();
            crate::prompt_window::PromptWindows::new(
                crate::prompt_window::TauriWindow(app.clone()),
                crate::prompt_window::raise_mode(),
            )
        };
        Self {
            app,
            engine,
            clients: ClientFile::load(data_dir.join("broker-clients.bin"), protector),
            approvals: Approvals::default(),
            waiting: UnlockWaiting::default(),
            #[cfg(target_os = "linux")]
            windows,
            #[cfg(not(windows))]
            verifying: Mutex::new(HashMap::new()),
        }
    }

    /// Checks a master password typed into the dialog of an open check. Runs Argon2: call off
    /// the UI thread. Only requests opened by `verify_user` count, never a pairing or overwrite
    /// question. The try is counted before the check, so parallel tries can't get extra chances.
    #[cfg(all(desktop, not(windows)))]
    pub fn verify_password(
        &self,
        request_id: u64,
        password: &str,
    ) -> Result<VerifyOutcome, String> {
        {
            let mut open = self.verifying.lock().expect("verifying");
            let tries = open.get_mut(&request_id).ok_or("that check is closed")?;
            *tries += 1;
            if *tries > MAX_VERIFY_TRIES {
                drop(open);
                self.answer(request_id, false);
                return Ok(VerifyOutcome::Refused);
            }
        }
        let ok = self
            .engine
            .verify_password(password)
            .map_err(|e| e.to_string())?;
        if ok {
            // Taken only in the session the check was shown in (a lock meanwhile refuses it).
            return Ok(if self.answer(request_id, true) {
                VerifyOutcome::Accepted
            } else {
                VerifyOutcome::Refused
            });
        }
        let tries = self
            .verifying
            .lock()
            .expect("verifying")
            .get(&request_id)
            .copied()
            .unwrap_or(MAX_VERIFY_TRIES);
        if tries >= MAX_VERIFY_TRIES {
            self.answer(request_id, false);
            Ok(VerifyOutcome::Refused)
        } else {
            Ok(VerifyOutcome::Wrong)
        }
    }

    /// Delivers an answer to an open question, bound to it (L-6): a yes counts only for that
    /// question, in the session it was shown in, with the vault unlocked, before it expires.
    /// False when it was not taken (and a refused yes ends the question as a no).
    fn answer(&self, request_id: u64, approve: bool) -> bool {
        match self.approvals.answer(
            request_id,
            approve,
            Session::of(&self.engine),
            lp_core::hlc::now_ms(),
        ) {
            Ok(()) => true,
            Err(refusal) => {
                debug!(
                    request_id,
                    ?refusal,
                    "an answer from the window was not taken"
                );
                false
            }
        }
    }

    /// The user's answer from the UI to a pairing, overwrite or "is it you?" question. A master
    /// password check can only be answered yes by `verify_password`, never by this call. A yes
    /// while the vault is locked, or from a dialog of an earlier session, is refused.
    pub fn respond(&self, request_id: u64, approve: bool) -> bool {
        #[cfg(not(windows))]
        if approve
            && self
                .verifying
                .lock()
                .expect("verifying")
                .contains_key(&request_id)
        {
            return false;
        }
        self.answer(request_id, approve)
    }

    pub fn clients(&self) -> &ClientFile {
        &self.clients
    }

    /// Who is waiting for an unlock now (the unlock screen asks when it appears).
    pub fn unlock_waiting(&self) -> WaitingView {
        self.waiting.view()
    }

    fn emit_waiting(&self, view: WaitingView) {
        let _ = self.app.emit(
            "lp-event",
            crate::UiEvent::UnlockWaiting {
                version: view.version,
                name: view.name,
                what: view.what,
            },
        );
    }

    /// The window for a prompt a broker client raised. Hold it until the prompt has ended.
    fn prompt_window(&self, kind: PromptKind) -> PromptWindow<'_> {
        #[cfg(target_os = "linux")]
        {
            self.windows.begin(kind)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = kind;
            PromptWindow(&self.app)
        }
    }

    /// The user opened the window themselves (tray icon, starting the app again): it stays open
    /// when the prompts end. Safe on the main thread.
    #[cfg(target_os = "linux")]
    pub fn window_opened_by_user(&self) {
        self.windows.user_opened();
    }

    /// The main window's focus changed (logged while a prompt is open). Safe on the main thread.
    #[cfg(target_os = "linux")]
    pub fn window_focus_changed(&self, focused: bool) {
        self.windows.focus_changed(focused);
    }
}

impl Host for AppHost {
    fn engine(&self) -> &Engine {
        &self.engine
    }

    fn clients(&self) -> &dyn ClientStore {
        &self.clients
    }

    fn policy(&self) -> Policy {
        let settings = self.app.state::<AppState>().settings();
        Policy {
            verify_every_passkey: settings.passkey_verify_every_time,
        }
    }

    fn approve_pairing<'a>(&'a self, prompt: &'a PairingPrompt) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let mut window = self.prompt_window(PromptKind::Pairing);
            // Pairing only starts while the user has the pairing window open, which needs the
            // vault unlocked (9.3c, L-5): a new client never causes an unlock or Windows Hello.
            if self.engine.status() != VaultStatus::Unlocked {
                window.ended("not unlocked");
                return false;
            }
            // Bound to the session it is shown in: a lock withdraws it (L-6).
            let Some((request_id, answer)) = self
                .approvals
                .open(&prompt.check, Session::of(&self.engine))
            else {
                window.ended("session ended");
                return false;
            };
            // If the client gives up while the dialog is open, the broker drops this future:
            // the guard then closes the dialog.
            let mut open = OpenApproval {
                host: self,
                request_id,
                answered: false,
                withdrawn: |request_id| crate::UiEvent::ExtensionPairingCancelled { request_id },
            };
            let _ = self.app.emit(
                "lp-event",
                crate::UiEvent::ExtensionPairing {
                    request_id,
                    name: prompt.name.clone(),
                    code: prompt.code.clone(),
                    kind: prompt.kind,
                },
            );
            window.raise().await;
            let approved = answer.await.unwrap_or(false);
            open.answered = true;
            window.ended(if approved { "approved" } else { "refused" });
            approved
        })
    }

    fn confirm_overwrite<'a>(
        &'a self,
        check: &'a UserCheck,
        prompt: &'a OverwritePrompt,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let mut window = self.prompt_window(PromptKind::Overwrite);
            // Never shown over a locked vault, and withdrawn when it locks (L-6).
            let Some((request_id, answer)) = self.approvals.open(check, Session::of(&self.engine))
            else {
                window.ended("session ended");
                return false;
            };
            // If the client leaves while the dialog is open the broker drops this future, and the
            // guard closes the dialog.
            let mut open = OpenApproval {
                host: self,
                request_id,
                answered: false,
                withdrawn: |request_id| crate::UiEvent::ConfirmOverwriteCancelled { request_id },
            };
            let _ = self.app.emit(
                "lp-event",
                crate::UiEvent::ConfirmOverwrite {
                    request_id,
                    kind: prompt.kind,
                    title: prompt.title.clone(),
                    username: prompt.username.clone(),
                    site: prompt.site.clone(),
                    saved_for: prompt.saved_for.clone(),
                    same_host: prompt.same_host,
                },
            );
            // Same steps as the pairing dialog: the user is in the browser, so the window
            // has to come to the front for them to see the question.
            window.raise().await;
            let agreed = answer.await.unwrap_or(false);
            open.answered = true;
            window.ended(if agreed { "agreed" } else { "refused" });
            agreed
        })
    }

    fn unlock<'a>(&'a self, check: &'a UserCheck) -> BoxFuture<'a, UnlockOutcome> {
        Box::pin(async move {
            if self.engine.status() == VaultStatus::Unlocked {
                // Not this request's unlock: it asks for its own check as usual.
                return UnlockOutcome::UNLOCKED_UNSHOWN;
            }
            let mut window = self.prompt_window(PromptKind::Unlock);
            if self.engine.quick_unlock_enabled()
                && crate::commands::quick_unlock(&self.engine, true)
                    .await
                    .is_ok()
            {
                // Windows Hello showed no text about this request, so this unlock is not its
                // user check (L-9): a passkey request then asks once more, as the policy says.
                window.ended("quick unlock");
                return UnlockOutcome::UNLOCKED_UNSHOWN;
            }
            // Show the unlock screen, saying who is waiting and for what, and wait for the user.
            let _waiting = Waiting::new(self, check);
            window.raise().await;
            let deadline = Instant::now() + Duration::from_secs(110);
            while Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if self.engine.status() == VaultStatus::Unlocked {
                    window.ended("unlocked");
                    // It counts as this request's check only if the screen named this request.
                    return if self.waiting.shown() == Some(check.request) {
                        UnlockOutcome::unlocked_showing(check)
                    } else {
                        UnlockOutcome::UNLOCKED_UNSHOWN
                    };
                }
            }
            window.ended("timed out");
            UnlockOutcome::NOT_UNLOCKED
        })
    }

    fn pairing_window_changed(&self, status: &PairingStatus) {
        let _ = self.app.emit(
            "lp-event",
            crate::UiEvent::BrokerPairingWindow {
                status: status.clone(),
            },
        );
    }

    fn verify_user<'a>(&'a self, check: &'a UserCheck, reason: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            // The reason can name a login and a site: debug level only (L-7, L-9).
            debug!(reason, request = check.request, "asking the user to verify");
            #[cfg(windows)]
            {
                // Windows Hello's key-signing API has no text field for what the check is about:
                // the app's window says it instead, while the check is open (L-9).
                let _notice = HelloNotice::show(self, check);
                // If the client goes away the broker drops this future, and the guard asks
                // Windows to cancel the pending Hello dialog instead of leaving it open.
                let cancel = Arc::new(crate::hello::CancelHandle::default());
                let _on_drop = CancelOnDrop(cancel.clone());
                tokio::task::spawn_blocking(move || {
                    // The user is in the browser, not in this app: bring up the focus window so
                    // the Hello dialog can come to the front (dropped when the check is over).
                    let why = "check for a browser or Windows";
                    let _focus = crate::focus::Anchor::acquire(why);
                    match crate::hello::verify_user(&cancel, why) {
                        Ok(()) => true,
                        Err(e) => {
                            warn!(error = %e, "user verification failed");
                            false
                        }
                    }
                })
                .await
                .unwrap_or(false)
            }
            #[cfg(not(windows))]
            {
                // No Hello off Windows: the master password is the proof (decision 2026-10-28).
                // The dialog shows the site; a client that leaves takes it down.
                // Registered as a master-password check in the same step as it is opened: `respond` takes the
                // `verifying` lock first, so it can never see the request open but not yet marked.
                let opened = {
                    let mut verifying = self.verifying.lock().expect("verifying");
                    let opened = self.approvals.open(check, Session::of(&self.engine));
                    if let Some((id, _)) = &opened {
                        verifying.insert(*id, 0);
                    }
                    opened
                };
                let Some((request_id, answer)) = opened else {
                    return false;
                };
                // Before the dialog's guard, so it is dropped after it: the dialog closes first.
                let mut window = self.prompt_window(PromptKind::Verify);
                let mut open = OpenApproval {
                    host: self,
                    request_id,
                    answered: false,
                    withdrawn: |request_id| crate::UiEvent::VerifyUserCancelled { request_id },
                };
                let _ = self.app.emit(
                    "lp-event",
                    crate::UiEvent::VerifyUser {
                        request_id,
                        reason: reason.to_string(),
                        what: check.describe(),
                    },
                );
                window.raise().await;
                // The user has two minutes, like the unlock screen.
                let verified = tokio::time::timeout(Duration::from_secs(110), answer)
                    .await
                    .map(|a| a.unwrap_or(false))
                    .unwrap_or(false);
                open.answered = verified;
                window.ended(if verified {
                    "verified"
                } else {
                    "refused or timed out"
                });
                verified
            }
        })
    }
}

/// A dialog (pairing, or "replace what is saved?") that is open in the UI. Dropped unanswered (the
/// client left), it takes the dialog down.
struct OpenApproval<'a> {
    host: &'a AppHost,
    request_id: u64,
    answered: bool,
    /// The event that tells the UI to close the dialog.
    withdrawn: fn(u64) -> crate::UiEvent,
}

impl Drop for OpenApproval<'_> {
    fn drop(&mut self) {
        #[cfg(not(windows))]
        self.host
            .verifying
            .lock()
            .expect("verifying")
            .remove(&self.request_id);
        if !self.answered {
            self.host.approvals.forget(self.request_id);
            let _ = self
                .host
                .app
                .emit("lp-event", (self.withdrawn)(self.request_id));
        }
    }
}

/// What a Windows Hello check is for, shown in the app's window while it is open (Hello itself
/// cannot carry text). Dropped, the notice goes.
#[cfg(windows)]
struct HelloNotice<'a> {
    host: &'a AppHost,
    request_id: u64,
}

#[cfg(windows)]
impl<'a> HelloNotice<'a> {
    fn show(host: &'a AppHost, check: &UserCheck) -> Self {
        let _ = host.app.emit(
            "lp-event",
            crate::UiEvent::UserCheck {
                request_id: check.request,
                what: Some(check.describe()),
            },
        );
        Self {
            host,
            request_id: check.request,
        }
    }
}

#[cfg(windows)]
impl Drop for HelloNotice<'_> {
    fn drop(&mut self) {
        let _ = self.host.app.emit(
            "lp-event",
            crate::UiEvent::UserCheck {
                request_id: self.request_id,
                what: None,
            },
        );
    }
}

/// Cancels a pending Windows Hello check when dropped (also after it finished: harmless).
#[cfg(windows)]
struct CancelOnDrop(Arc<crate::hello::CancelHandle>);

#[cfg(windows)]
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// What the commands need from the running broker.
pub struct BrokerState {
    pub host: Arc<AppHost>,
    pub broker: Arc<Broker<AppHost>>,
    /// How the pipe (Linux: socket) listener stands (L-11).
    listener: Arc<Mutex<ListenerStatus>>,
    /// Ends the pause before the next try ("Try again" in Settings).
    retry: Retry,
    /// Dropping this stops the pipe listener.
    _stop: tokio::sync::watch::Sender<bool>,
}

/// Starts listening for browsers and OS providers (Windows and Linux). A listener that cannot
/// start is tried again a few times and then on "Try again"; its status reaches the UI as
/// `brokerStatus` events and in `browser_status` (L-11).
pub fn start(
    app: &AppHandle,
    engine: Engine,
    data_dir: &std::path::Path,
    protector: Arc<dyn LocalProtect>,
) {
    let host = Arc::new(AppHost::new(app.clone(), engine, data_dir, protector));
    let broker = Broker::new(host.clone());
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let initial = if cfg!(any(windows, target_os = "linux")) {
        ListenerStatus::Starting
    } else {
        ListenerStatus::Unsupported
    };
    let listener = Arc::new(Mutex::new(initial));
    let retry = Retry::default();
    #[cfg(any(windows, target_os = "linux"))]
    {
        let broker = broker.clone();
        let report: Arc<dyn Fn(ListenerStatus) + Send + Sync> = {
            let listener = listener.clone();
            let app = app.clone();
            Arc::new(move |status: ListenerStatus| {
                *listener.lock().expect("listener") = status.clone();
                let _ = app.emit("lp-event", crate::UiEvent::BrokerStatus { status });
            })
        };
        let retry = retry.clone();
        tauri::async_runtime::spawn(async move {
            let serving = stopped.clone();
            lp_broker::startup::supervise(
                move |ready| lp_broker::pipe::serve_until(broker.clone(), serving.clone(), ready),
                report,
                retry,
                stopped,
            )
            .await;
        });
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = stopped;
    app.manage(BrokerState {
        host,
        broker,
        listener,
        retry,
        _stop: stop,
    });
}

impl BrokerState {
    /// How the browser connection stands.
    pub fn listener_status(&self) -> ListenerStatus {
        self.listener.lock().expect("listener").clone()
    }

    /// "Try again": starts a listener that failed (or is pausing between tries) at once. False
    /// when it is not waiting to be tried again.
    pub fn retry_listener(&self) -> bool {
        let waiting = matches!(
            self.listener_status(),
            ListenerStatus::Retrying { .. } | ListenerStatus::Failed { .. }
        );
        if waiting {
            self.retry.now();
        }
        waiting
    }

    /// Forgets a paired client and ends its open connections at once: a browser that was
    /// removed must not keep using the session it already had.
    pub fn forget_client(&self, id: &str) -> io::Result<()> {
        forget(self.host.clients(), id, |id| self.broker.revoke(id))
    }
}

/// Removes a client from the store and always revokes it (closes its connections and drops its
/// prompts), also when the store could not be written (B-3). The write error is returned so the
/// user sees it and can try again; the client is then still listed, in memory and in the file.
fn forget(store: &dyn ClientStore, id: &str, revoke: impl FnOnce(&str)) -> io::Result<()> {
    let removed = store.remove(id);
    revoke(id);
    if let Err(e) = &removed {
        warn!(error = %e, "could not save that a browser or provider was forgotten");
    }
    removed
}

/// A paired client as the settings page shows it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientInfo {
    pub id: String,
    pub name: String,
    pub kind: lp_broker::ClientKind,
    pub created_ms: u64,
    pub last_used_ms: u64,
}

impl From<ClientRecord> for ClientInfo {
    fn from(c: ClientRecord) -> Self {
        Self {
            id: c.id,
            name: c.name,
            kind: c.kind,
            created_ms: c.created_ms,
            last_used_ms: c.last_used_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lp_broker::ClientKind;

    fn record(id: &str) -> ClientRecord {
        ClientRecord {
            id: id.into(),
            name: "Chrome extension".into(),
            kind: ClientKind::Extension,
            secret: vec![7; 32],
            created_ms: 1,
            last_used_ms: 1,
        }
    }

    fn check(request: u64, name: &str, action: lp_broker::Action, site: Option<&str>) -> UserCheck {
        UserCheck {
            request,
            action,
            site: site.map(str::to_string),
            client_id: Some("c".into()),
            client_name: name.into(),
            created_ms: 0,
            expires_ms: 120_000,
            session: Session {
                generation: 1,
                status: VaultStatus::Locked,
            },
        }
    }

    #[test]
    fn the_unlock_screen_names_the_newest_waiting_client_until_it_is_done() {
        let w = UnlockWaiting::default();
        assert_eq!(
            w.view(),
            WaitingView {
                version: 0,
                name: None,
                what: None,
            }
        );
        let (firefox, v1) = w.add(&check(
            1,
            "Firefox extension",
            lp_broker::Action::FillLogin,
            Some("example.com"),
        ));
        assert_eq!(v1.name.as_deref(), Some("Firefox extension"));
        assert_eq!(
            v1.what.as_deref(),
            Some("Firefox extension wants to fill a login on example.com")
        );
        assert_eq!(w.shown(), Some(1));
        let (chrome, v2) = w.add(&check(
            2,
            "Chrome extension",
            lp_broker::Action::SignIn,
            Some("example.org"),
        ));
        assert_eq!(v2.name.as_deref(), Some("Chrome extension"));
        assert_eq!(
            v2.what.as_deref(),
            Some("Chrome extension wants to sign in to example.org with a passkey")
        );
        // The screen now shows the newer request, not the older one.
        assert_eq!(w.shown(), Some(2));
        assert!(v2.version > v1.version);
        // The newer one ends first: the older one is named again.
        let v3 = w.remove(chrome);
        assert_eq!(v3.name.as_deref(), Some("Firefox extension"));
        assert!(v3.version > v2.version);
        assert_eq!(w.shown(), Some(1));
        let v4 = w.remove(firefox);
        assert_eq!(v4.name, None);
        assert_eq!(v4.what, None);
        assert_eq!(w.shown(), None);
        assert!(v4.version > v3.version);
        assert_eq!(w.view(), v4);
        // Removing twice changes nothing but the version.
        assert_eq!(w.remove(firefox).name, None);
    }

    /// B-3: a removal whose file cannot be written leaves memory and file as they were, still
    /// revokes the client, reports the error, and a retry works.
    #[test]
    fn a_failed_removal_keeps_memory_and_file_in_step_and_still_revokes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.bin");
        let protector = lp_engine::platform_protector();
        let failing = Arc::new(AtomicBool::new(false));
        let writer = {
            let failing = failing.clone();
            Box::new(move |path: &Path, bytes: &[u8]| {
                if failing.load(Ordering::SeqCst) {
                    return Err(io::Error::other("disk full"));
                }
                write_atomically(path, bytes)
            })
        };
        let file = ClientFile::load(path.clone(), protector.clone()).with_writer(writer);
        file.insert(record("c1")).unwrap();
        file.insert(record("c2")).unwrap();

        failing.store(true, Ordering::SeqCst);
        let mut revoked = Vec::new();
        let result = forget(&file, "c1", |id| revoked.push(id.to_string()));
        assert_eq!(result.unwrap_err().to_string(), "disk full");
        assert_eq!(revoked, ["c1"], "the open connections are closed anyway");
        // Memory and file agree: c1 is still there, and listed after a restart.
        assert!(file.get("c1").is_some());
        let on_disk = ClientFile::load(path.clone(), protector.clone());
        assert_eq!(on_disk.list().len(), 2);
        assert!(on_disk.get("c1").is_some());
        // A failed pairing does not change memory either.
        assert!(file.insert(record("c3")).is_err());
        assert!(file.get("c3").is_none());

        // The retry succeeds and sticks.
        failing.store(false, Ordering::SeqCst);
        let mut revoked = Vec::new();
        forget(&file, "c1", |id| revoked.push(id.to_string())).unwrap();
        assert_eq!(revoked, ["c1"]);
        assert!(file.get("c1").is_none());
        let on_disk = ClientFile::load(path.clone(), protector);
        assert!(on_disk.get("c1").is_none());
        assert!(on_disk.get("c2").is_some());
        assert!(!path.with_extension("tmp").exists());
        // Forgetting one that is already gone is fine.
        forget(&file, "c1", |_| {}).unwrap();
    }

    /// RA-5: pairing after a failed read must not destroy the unreadable file.
    #[test]
    fn an_unreadable_clients_file_is_kept_before_the_next_pairing_replaces_it() {
        let dir = std::env::temp_dir().join(format!("lp-clients-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("clients.bin");
        std::fs::write(&path, b"not a DPAPI blob").unwrap();

        let file = ClientFile::load(path.clone(), lp_engine::platform_protector());
        assert!(file.list().is_empty(), "starts empty, failing closed");
        file.insert(record("c1")).unwrap();
        assert_eq!(
            std::fs::read(path.with_extension("unreadable")).unwrap(),
            b"not a DPAPI blob"
        );
        // The new file reads back, and a second pairing does not copy anything over the kept bytes.
        file.insert(record("c2")).unwrap();
        assert_eq!(
            std::fs::read(path.with_extension("unreadable")).unwrap(),
            b"not a DPAPI blob"
        );
        assert_eq!(
            ClientFile::load(path, lp_engine::platform_protector())
                .list()
                .len(),
            2
        );

        // A missing file is just a fresh start: nothing to keep.
        let fresh = ClientFile::load(dir.join("other.bin"), lp_engine::platform_protector());
        fresh.insert(record("c3")).unwrap();
        assert!(!dir.join("other.unreadable").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
