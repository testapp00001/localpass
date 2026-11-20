//! The broker server: authenticates each connection (pairing a new client, or a
//! challenge-response with a known one) and then answers its requests from the engine.
//!
//! It is written against [`Host`] so the app supplies the pieces that need a screen
//! (approving a new client, unlocking, Windows Hello) and tests supply scripted ones.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use lp_core::crypto::{ct_eq, random_below, random_bytes};
use lp_core::hlc::now_ms;
use lp_core::passkey::b64u;
use lp_engine::{
    Engine, EngineError, PasskeyAssertRequest, SaveLoginOutcome, SavePlan, SaveStatus, VaultStatus,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, broadcast, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::check::{Action, Session, UnlockOutcome, UserCheck};
use crate::clients::{ClientKind, ClientRecord, ClientStore};
use crate::framing::{MAX_MESSAGE, read_message, read_message_timed, write_message};
use crate::protocol::{
    AssertedPasskey, CLIENT_PROOF_LABEL, ClientMessage, PROTOCOL_VERSION, Request, RequestEnvelope,
    ResponseEnvelope, SERVER_PROOF_LABEL, ServerMessage, UserVerification, proof,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Most connections that are still in the handshake. Sockets that never authenticate use only
/// these slots and never take one of the [`MAX_SESSIONS`], so they cannot lock out a client that
/// is already connected.
const MAX_HANDSHAKES: usize = 32;
/// Most authenticated connections at once. The browser opens one and the Windows provider one
/// per operation, so this only stops abuse by a program that holds a client secret.
const MAX_SESSIONS: usize = 16;
/// Most requests one connection may have in flight (waiting for the user, or running).
const MAX_IN_FLIGHT: usize = 16;
/// An authenticated connection that sends nothing for this long is closed (the client
/// reconnects when it has something to say). It is much longer than any prompt.
const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// How long a client may take to answer a handshake step.
const HANDSHAKE_STEP: Duration = Duration::from_secs(10);
/// How long the user has to approve a new client.
const PAIRING_APPROVAL: Duration = Duration::from_secs(180);
/// How long an unlock or user check may take.
const USER_ACTION: Duration = Duration::from_secs(120);

/// What the user is asked to approve when a new client connects.
#[derive(Clone, Debug)]
pub struct PairingPrompt {
    pub name: String,
    pub kind: ClientKind,
    /// Six digits, also shown by the client, so the user can tell the right request apart.
    pub code: String,
    /// The check this approval is ([`Action::Pair`], no client id yet). It may be asked on a
    /// locked vault: the host unlocks first, and the answer counts only in the session that
    /// unlock opened (see [`crate::check::same_session`]).
    pub check: UserCheck,
}

/// What a request would overwrite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OverwriteKind {
    /// The password of a saved login.
    Login,
    /// A passkey for the same site and account.
    Passkey,
}

/// What the user is asked before a request changes something they already have. Every text
/// field is safe to show (no control characters, cut to 60 characters).
#[derive(Clone, Debug)]
pub struct OverwritePrompt {
    pub kind: OverwriteKind,
    /// The title of the saved login or passkey that would change.
    pub title: String,
    pub username: String,
    /// The site the request comes from (the browser's host, or the passkey's site id).
    pub site: String,
    /// For a login: the address it is saved for.
    pub saved_for: Option<String>,
    /// For a login: the request comes from that very host. False means another address of the
    /// same site, which the dialog should point out.
    pub same_host: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Ask for Windows Hello (or similar) for every passkey use, even when the site
    /// says user verification is discouraged.
    pub verify_every_passkey: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            verify_every_passkey: true,
        }
    }
}

/// The app side of the broker.
///
/// The futures returned by `approve_pairing`, `unlock`, `verify_user` and `confirm_overwrite` are
/// dropped (not completed) when the client that caused them disconnects or is removed, and the
/// approvals also when the vault locks, unlocks again or is replaced meanwhile (9.3b), so an
/// implementation should clean up in `Drop` or by being cancel-safe: close the dialog, cancel the
/// OS operation. Every prompt carries its [`UserCheck`]: what it approves, for which site and
/// client, until when, in which session; a yes is taken only while that session holds.
pub trait Host: Send + Sync + 'static {
    fn engine(&self) -> &Engine;
    fn clients(&self) -> &dyn ClientStore;
    fn policy(&self) -> Policy;
    /// Shows the pairing request and returns whether the user approved it. Connecting needs an
    /// unlocked vault: the host unlocks first when it is locked, and the broker refuses a yes
    /// given while the vault is locked or in a later session.
    fn approve_pairing<'a>(&'a self, prompt: &'a PairingPrompt) -> BoxFuture<'a, bool>;
    /// Unlocks the vault (quick unlock, or by showing the unlock screen). `check` says who is
    /// waiting and for what ([`UserCheck::describe`]: client name and site are cleaned like site
    /// text; show them only as text). The outcome says whether the vault was unlocked and whether
    /// the screen showed this check when the user unlocked ([`UnlockOutcome::shown`]); only then
    /// may that unlock count as the request's user check.
    fn unlock<'a>(&'a self, check: &'a UserCheck) -> BoxFuture<'a, UnlockOutcome>;
    /// Checks that the user is present and verified (Windows Hello). True if they were.
    /// `reason` says what for, for example "Sign in to example.com" (control characters removed,
    /// site-supplied text cut to 60 characters); show it, or `check`, where the platform allows,
    /// and never log it above debug level (it can name a login).
    fn verify_user<'a>(&'a self, check: &'a UserCheck, reason: &'a str) -> BoxFuture<'a, bool>;
    /// Asks whether a save or a new passkey may replace what the user already has (a saved
    /// password, a passkey for the same account) and returns whether they agreed. Nothing is
    /// changed without a yes; new logins and new passkeys do not ask. Like `verify_user`, the
    /// future is dropped when the client leaves or the session ends.
    fn confirm_overwrite<'a>(
        &'a self,
        check: &'a UserCheck,
        prompt: &'a OverwritePrompt,
    ) -> BoxFuture<'a, bool>;
}

/// An error sent back to the client: a stable `code` to branch on and a message to show.
#[derive(Debug)]
pub struct BrokerError {
    pub code: &'static str,
    pub message: String,
}

impl BrokerError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<EngineError> for BrokerError {
    fn from(e: EngineError) -> Self {
        let code = match &e {
            EngineError::Locked => "locked",
            EngineError::NoVault => "noVault",
            EngineError::NotFound(_) => "notFound",
            EngineError::Invalid(_) | EngineError::Core(lp_core::CoreError::Invalid(_)) => {
                "invalid"
            }
            // A vault waiting for its format upgrade (or from a newer build) takes no changes;
            // clients already treat "unsupported" as "LocalPass cannot do this" (a passkey request
            // falls back to the browser). A wire code of its own is part of broker v2 (9.3).
            // The same for a vault that a recovery is replacing or has replaced (9.2.3a): the
            // request is not served and nothing was changed.
            EngineError::Unsupported(_)
            | EngineError::MigrationRequired
            | EngineError::UnsupportedVaultFormat { .. }
            | EngineError::RecoveryInProgress
            | EngineError::VaultReplaced => "unsupported",
            EngineError::PasskeyExists => "passkeyExists",
            EngineError::StalePreview => "invalid",
            _ => "internal",
        };
        Self::new(code, e.to_string())
    }
}

type Outcome = Result<Value, BrokerError>;

pub struct Broker<H: Host> {
    host: Arc<H>,
    /// Connections that have not authenticated yet.
    handshakes: Arc<Semaphore>,
    /// Authenticated connections.
    sessions: Arc<Semaphore>,
    /// Only one pairing request at a time.
    pairing: Mutex<()>,
    /// One unlock prompt at a time: a request that waited its turn finds the vault unlocked by
    /// the user's check for another request, and must not count that as its own.
    unlocking: Mutex<()>,
    /// How many unlock prompts have ended without the vault being unlocked. A request that
    /// waited for its turn while one ended that way does not prompt again.
    unlock_failures: AtomicU64,
    /// One Windows Hello (or similar) prompt at a time: the OS shows one anyway, and a flood of
    /// requests must not queue a pile of dialogs.
    asking: Mutex<()>,
    /// Connections to close: of clients the app has just forgotten (see [`Broker::revoke`]),
    /// or all of them ([`Broker::close_all`]).
    revoked: broadcast::Sender<Close>,
    /// The last [`UserCheck::request`] handed out.
    checks: AtomicU64,
}

/// What [`Broker::revoke`] and [`Broker::close_all`] tell the open connections.
#[derive(Clone, Debug)]
enum Close {
    Client(String),
    All,
}

fn to_value<T: Serialize>(value: &T) -> Outcome {
    serde_json::to_value(value).map_err(|e| BrokerError::new("internal", e.to_string()))
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, message: &ServerMessage) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(message).expect("server messages serialize");
    write_message(w, &bytes).await
}

async fn recv<R: AsyncRead + Unpin>(r: &mut R, wait: Duration) -> Option<ClientMessage> {
    let bytes = timeout(wait, read_message(r)).await.ok()?.ok()??;
    serde_json::from_slice(&bytes).ok()
}

/// Resolves when the peer hangs up (or the stream fails). Whatever it sends meanwhile is
/// dropped: while the user decides, a client has nothing to say.
async fn hung_up<R: AsyncRead + Unpin>(reader: &mut R) {
    while let Ok(Some(_)) = read_message(reader).await {}
}

/// Text from a website (its name) made safe to show in a prompt or log: no control characters, none
/// of the invisible ones that reorder or hide the text around them (the same set the extension's
/// `displayText` drops), at most 60 characters.
pub(crate) fn display_text(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !is_invisible(*c))
        .take(60)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Characters with no width, or that reorder or hide the text around them: soft hyphen, the
/// combining grapheme joiner, Arabic letter mark, Mongolian vowel separator, zero-width and direction
/// marks, line and paragraph separators, bidi embeddings and isolates, invisible operators, the byte
/// order mark, the interlinear annotation marks, the Hangul fillers (blank letters), the tag
/// characters, and every other format (Cf) character of Unicode 17 (number signs and marks that
/// join the text after them, Egyptian hieroglyph and shorthand format controls, musical beams).
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// The page's host, from an origin the engine accepts (https, or http for localhost), made safe
/// to show. Never page content: the origin comes from the browser or OS.
fn page_host(origin: &str) -> Option<String> {
    let host = display_text(&lp_core::origin::Origin::parse(origin).ok()?.host);
    (!host.is_empty()).then_some(host)
}

/// A relying-party id, only when it is valid for `origin` (the check the engine makes before
/// signing), made safe to show.
fn checked_rp(origin: &str, rp_id: &str) -> Option<String> {
    let page = lp_core::origin::Origin::parse(origin).ok()?;
    lp_core::origin::validate_rp_id(rp_id, &page).ok()?;
    let id = display_text(rp_id);
    (!id.is_empty()).then_some(id)
}

/// What a request would do once the vault is open, and for which site: shown on the unlock
/// screen while it waits.
fn what_for(request: &Request) -> (Action, Option<String>) {
    match request {
        Request::FindLogins { origin } | Request::FillLogin { origin, .. } => {
            (Action::FillLogin, page_host(origin))
        }
        Request::SaveLogin { origin, .. } | Request::CheckLogin { origin, .. } => {
            (Action::SaveLogin, page_host(origin))
        }
        Request::SearchItems { .. } => (Action::SearchLogins, None),
        Request::PasskeyCreate { request, .. } => (
            Action::CreatePasskey,
            checked_rp(&request.origin, &request.rp_id),
        ),
        Request::PasskeyAssert { request, .. } => {
            (Action::SignIn, checked_rp(&request.origin, &request.rp_id))
        }
        Request::PasskeyAssertAny { origin, rp_id, .. }
        | Request::PasskeyCandidates { origin, rp_id, .. } => {
            (Action::SignIn, checked_rp(origin, rp_id))
        }
        _ => (Action::Unlock, None),
    }
}

/// What the user is told when a passkey is about to be created: the site id first (the part a
/// clever name cannot fake), then the site's name in quotes when it has one.
fn create_reason(rp_name: &str, rp_id: &str) -> String {
    let name = display_text(rp_name);
    let id = display_text(rp_id);
    if name.is_empty() || name == id {
        format!("Create a passkey for {id}")
    } else {
        format!("Create a passkey for {id} (\"{name}\")")
    }
}

impl<H: Host> Broker<H> {
    pub fn new(host: Arc<H>) -> Arc<Self> {
        Arc::new(Self {
            host,
            handshakes: Arc::new(Semaphore::new(MAX_HANDSHAKES)),
            sessions: Arc::new(Semaphore::new(MAX_SESSIONS)),
            pairing: Mutex::new(()),
            unlocking: Mutex::new(()),
            unlock_failures: AtomicU64::new(0),
            asking: Mutex::new(()),
            revoked: broadcast::channel(16).0,
            checks: AtomicU64::new(0),
        })
    }

    /// A new check for `action` on `site`, asked by `client` (named `name`) now, in the current
    /// session, valid for `valid`.
    fn new_check(
        &self,
        client: Option<&ClientRecord>,
        name: &str,
        action: Action,
        site: Option<String>,
        valid: Duration,
    ) -> UserCheck {
        let created_ms = now_ms();
        UserCheck {
            request: self.checks.fetch_add(1, Ordering::SeqCst) + 1,
            action,
            site,
            client_id: client.map(|c| c.id.clone()),
            client_name: display_text(name),
            created_ms,
            expires_ms: created_ms.saturating_add(valid.as_millis() as u64),
            session: Session::of(self.host.engine()),
        }
    }

    fn client_check(
        &self,
        client: &ClientRecord,
        action: Action,
        site: Option<String>,
    ) -> UserCheck {
        self.new_check(Some(client), &client.name, action, site, USER_ACTION)
    }

    /// Runs the host's prompt for `check` and returns its answer, but only a yes given in the
    /// check's session with the vault unlocked counts. When the session ends first (the vault
    /// locked, unlocked again or was replaced), the prompt is dropped at once (its dialog closes)
    /// and the answer is no.
    async fn while_session_holds<F>(&self, check: &UserCheck, prompt: F) -> bool
    where
        F: Future<Output = bool>,
    {
        let engine = self.host.engine();
        let mut events = engine.subscribe();
        let ended = async {
            loop {
                if !check.holds(Session::of(engine)) {
                    return;
                }
                match events.recv().await {
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => std::future::pending::<()>().await,
                }
            }
        };
        let answer = tokio::select! {
            answer = prompt => answer,
            () = ended => {
                debug!(request = check.request, "a user check ended with its session");
                false
            }
        };
        answer && check.accepts(Session::of(engine), now_ms())
    }

    /// Ends every open connection of a client the app has just forgotten, and withdraws the
    /// prompts its requests were waiting on. Call it after removing the client from the store;
    /// even without this call a removed client's next request is refused (and a request that
    /// was waiting for the user reveals nothing), because each one re-checks the store.
    pub fn revoke(&self, client_id: &str) {
        let _ = self.revoked.send(Close::Client(client_id.to_string()));
    }

    /// Ends every open connection (also one still in its handshake) and withdraws the prompts
    /// their requests were waiting on, for example after the vault was replaced by a recovery.
    /// The clients stay paired: they connect again with a fresh handshake.
    pub fn close_all(&self) {
        let _ = self.revoked.send(Close::All);
    }

    /// Whether the client is still the one the store holds (not forgotten, not re-paired).
    fn still_paired(&self, client: &ClientRecord) -> bool {
        self.host.clients().get(&client.id).is_some_and(|now| {
            now.created_ms == client.created_ms && ct_eq(&now.secret, &client.secret)
        })
    }

    fn check_paired(&self, client: &ClientRecord) -> Result<(), BrokerError> {
        if self.still_paired(client) {
            Ok(())
        } else {
            Err(BrokerError::new(
                "unpaired",
                "this program was removed in LocalPass",
            ))
        }
    }

    /// Resolves when `client` has been forgotten or every connection is to close.
    async fn wait_revoked(&self, ids: &mut broadcast::Receiver<Close>, client: &ClientRecord) {
        loop {
            match ids.recv().await {
                Ok(Close::Client(id)) if id == client.id => return,
                Ok(Close::All) => return,
                Ok(_) | Err(RecvError::Lagged(_)) => {
                    if !self.still_paired(client) {
                        return;
                    }
                }
                Err(RecvError::Closed) => std::future::pending().await,
            }
        }
    }

    /// Serves one connection until it closes. Never panics on bad input.
    pub async fn serve<S>(self: &Arc<Self>, stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Ok(handshake_slot) = self.handshakes.clone().try_acquire_owned() else {
            debug!("too many broker connections still in the handshake; dropping one");
            return;
        };
        // Subscribed before the handshake ends, so a client forgotten meanwhile is not missed.
        let mut revoked = self.revoked.subscribe();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let Some((client, session)) = self.handshake(&mut reader, &mut writer).await else {
            return;
        };
        drop(handshake_slot);
        if !self.still_paired(&client) {
            return;
        }

        // Responses go through one writer task so slow requests (waiting for the user) don't
        // hold up quick ones on the same connection.
        let (out, mut queue) = mpsc::channel::<Vec<u8>>(32);
        let writer_task = tokio::spawn(async move {
            while let Some(bytes) = queue.recv().await {
                match write_message(&mut writer, &bytes).await {
                    Ok(()) => {}
                    // Nothing this big is queued (replies are checked first); skip it rather
                    // than silently ending the writer and with it every later answer.
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
                    Err(_) => break,
                }
            }
        });

        // Requests run as tasks owned by this connection. When the client goes away they are
        // aborted, so a pending unlock or Windows Hello prompt is dropped with the connection
        // instead of waiting out its timeout (and a passkey is never made for a caller that
        // has already left).
        let mut requests = JoinSet::new();
        loop {
            let read = tokio::select! {
                read = read_message_timed(&mut reader, IDLE_TIMEOUT, HANDSHAKE_STEP) => read,
                () = self.wait_revoked(&mut revoked, &client) => {
                    info!(client = %client.id, "closing a broker connection (client removed or all closed)");
                    break;
                }
            };
            let bytes = match read {
                Ok(Some(bytes)) => bytes,
                Ok(None) => break,
                Err(e) => {
                    debug!(error = %e, "broker read failed");
                    break;
                }
            };
            if !self.still_paired(&client) {
                break;
            }
            let envelope: RequestEnvelope = match serde_json::from_slice(&bytes) {
                Ok(env) => env,
                Err(e) => {
                    // A request we don't understand: answer it if it has an id, else hang up.
                    let id = serde_json::from_slice::<Value>(&bytes)
                        .ok()
                        .and_then(|v| v.get("id").and_then(Value::as_u64));
                    let Some(id) = id else { break };
                    let reply = ResponseEnvelope::failure(
                        id,
                        "unsupported",
                        format!("unknown request: {e}"),
                    );
                    // Never wait for room: a peer that does not read its answers gets hung up on.
                    if out
                        .try_send(serde_json::to_vec(&reply).expect("serializes"))
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
            };
            while requests.try_join_next().is_some() {}
            if requests.len() >= MAX_IN_FLIGHT {
                let reply = ResponseEnvelope::failure(
                    envelope.id,
                    "tooMany",
                    "too many requests are waiting; try again when some have finished",
                );
                if out
                    .try_send(serde_json::to_vec(&reply).expect("serializes"))
                    .is_err()
                {
                    break;
                }
                continue;
            }
            let broker = self.clone();
            let out = out.clone();
            let client = client.clone();
            requests.spawn(async move {
                let reply = match broker.dispatch(&client, envelope.request).await {
                    Ok(result) => ResponseEnvelope::success(envelope.id, result),
                    Err(e) => ResponseEnvelope::failure(envelope.id, e.code, e.message),
                };
                let mut bytes = serde_json::to_vec(&reply).expect("serializes");
                if bytes.len() > MAX_MESSAGE {
                    // Say so instead of dropping the answer: the client would wait for it.
                    let size = bytes.len();
                    bytes = serde_json::to_vec(&ResponseEnvelope::failure(
                        envelope.id,
                        "tooLarge",
                        format!("the answer ({size} bytes) is too large to send"),
                    ))
                    .expect("serializes");
                }
                let _ = out.send(bytes).await;
            });
        }
        requests.abort_all();
        drop(requests);
        drop(out);
        let _ = writer_task.await;
        drop(session);
    }

    /// Authenticates the connection. Returns the client on success, with the slot it occupies
    /// among the open sessions.
    async fn handshake<R, W>(
        &self,
        reader: &mut R,
        writer: &mut W,
    ) -> Option<(ClientRecord, OwnedSemaphorePermit)>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let Some(ClientMessage::Hello {
            v,
            name,
            kind,
            client_id,
        }) = recv(reader, HANDSHAKE_STEP).await
        else {
            return None;
        };
        if v != PROTOCOL_VERSION {
            let _ = send(
                writer,
                &ServerMessage::Error {
                    code: "version".into(),
                    message: format!("protocol version {v} is not supported"),
                },
            )
            .await;
            return None;
        }

        let known = client_id
            .as_deref()
            .and_then(|id| self.host.clients().get(id));
        if let Some(record) = known {
            return self.authenticate(reader, writer, record).await;
        }
        send(writer, &ServerMessage::Unpaired).await.ok()?;
        match recv(reader, HANDSHAKE_STEP).await? {
            ClientMessage::Pair => self.pair(reader, writer, name, kind).await,
            _ => None,
        }
    }

    async fn authenticate<R, W>(
        &self,
        reader: &mut R,
        writer: &mut W,
        record: ClientRecord,
    ) -> Option<(ClientRecord, OwnedSemaphorePermit)>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let nonce = random_bytes::<32>().ok()?;
        send(
            writer,
            &ServerMessage::Challenge {
                nonce: b64u::encode(&nonce),
            },
        )
        .await
        .ok()?;
        let ClientMessage::Auth {
            client_nonce,
            proof: client_proof,
        } = recv(reader, HANDSHAKE_STEP).await?
        else {
            return None;
        };
        let client_nonce = b64u::decode(&client_nonce).ok()?;
        let client_proof = b64u::decode(&client_proof).ok()?;
        let expected = proof(
            CLIENT_PROOF_LABEL,
            &record.secret,
            &nonce,
            &client_nonce,
            &record.id,
        );
        if client_nonce.len() != 32 || !ct_eq(&expected, &client_proof) {
            warn!(client = %record.id, "broker client failed authentication");
            let _ = send(
                writer,
                &ServerMessage::Error {
                    code: "auth".into(),
                    message: "authentication failed".into(),
                },
            )
            .await;
            return None;
        }
        let server_proof = proof(
            SERVER_PROOF_LABEL,
            &record.secret,
            &nonce,
            &client_nonce,
            &record.id,
        );
        let session = self.session_slot(writer).await?;
        send(
            writer,
            &ServerMessage::Ready {
                status: self.host.engine().status(),
                server_proof: b64u::encode(&server_proof),
                app_version: env!("CARGO_PKG_VERSION").to_string(),
            },
        )
        .await
        .ok()?;
        self.host.clients().touch(&record.id, now_ms());
        Some((record, session))
    }

    async fn pair<R, W>(
        &self,
        reader: &mut R,
        writer: &mut W,
        name: String,
        kind: ClientKind,
    ) -> Option<(ClientRecord, OwnedSemaphorePermit)>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let Ok(_slot) = self.pairing.try_lock() else {
            let _ = send(
                writer,
                &ServerMessage::Error {
                    code: "busy".into(),
                    message: "another connection request is waiting for approval".into(),
                },
            )
            .await;
            return None;
        };
        // Shown in the app's dialogs and on its unlock screen: no control characters, none of the
        // invisible ones that reorder the text around them, at most 60 characters.
        let name = display_text(&name);
        let name = if name.is_empty() {
            "Unnamed client".to_string()
        } else {
            name
        };
        let check = self.new_check(None, &name, Action::Pair, None, PAIRING_APPROVAL);
        let prompt = PairingPrompt {
            name,
            kind,
            code: format!("{:06}", random_below(1_000_000).ok()?),
            check,
        };
        send(
            writer,
            &ServerMessage::Pairing {
                code: prompt.code.clone(),
            },
        )
        .await
        .ok()?;
        // If the client gives up while the user is deciding, withdraw the request at once so the
        // approval prompt goes away and the next client is not told "busy". A yes counts only with
        // the vault unlocked, in the session the request was asked in (or the one unlock that
        // followed it): a lock while the dialog is open withdraws it (L-6).
        let asked = self.while_session_holds(&prompt.check, self.host.approve_pairing(&prompt));
        let approved = tokio::select! {
            answer = timeout(PAIRING_APPROVAL, asked) => {
                answer.unwrap_or(false)
            }
            () = hung_up(reader) => {
                debug!("the client left before its pairing request was answered");
                return None;
            }
        };
        if !approved {
            let _ = send(writer, &ServerMessage::Denied).await;
            return None;
        }
        let session = self.session_slot(writer).await?;
        let now = now_ms();
        let record = ClientRecord {
            id: b64u::encode(&random_bytes::<16>().ok()?),
            name: prompt.name,
            kind,
            secret: random_bytes::<32>().ok()?.to_vec(),
            created_ms: now,
            last_used_ms: now,
        };
        self.host.clients().insert(record.clone()).ok()?;
        info!(client = %record.id, name = %record.name, "paired a new broker client");
        send(
            writer,
            &ServerMessage::Paired {
                client_id: record.id.clone(),
                secret: b64u::encode(&record.secret),
                status: self.host.engine().status(),
            },
        )
        .await
        .ok()?;
        Some((record, session))
    }

    /// Takes a slot among the open sessions, or tells the client the app is full.
    async fn session_slot<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Option<OwnedSemaphorePermit> {
        if let Ok(slot) = self.sessions.clone().try_acquire_owned() {
            return Some(slot);
        }
        warn!("too many open broker connections; refusing one");
        let _ = send(
            writer,
            &ServerMessage::Error {
                code: "tooMany".into(),
                message: "LocalPass has too many open connections".into(),
            },
        )
        .await;
        None
    }

    /// Runs a blocking engine call off the async threads.
    async fn engine<T, F>(&self, f: F) -> Result<T, BrokerError>
    where
        T: Send + 'static,
        F: FnOnce(&Engine) -> Result<T, EngineError> + Send + 'static,
    {
        let engine = self.host.engine().clone();
        tokio::task::spawn_blocking(move || f(&engine))
            .await
            .map_err(|e| BrokerError::new("internal", e.to_string()))?
            .map_err(BrokerError::from)
    }

    /// Makes sure the vault is unlocked, asking the user to unlock it when `interactive`.
    ///
    /// Returns whether *this call* unlocked it on a screen that showed this request's action and
    /// site (`check`): the user has just proved who they are, knowing what for, which the passkey
    /// requests count as their user verification instead of asking a second time (L-9). An
    /// unlock that did not show it (a quick unlock with Windows Hello, a screen naming another
    /// request) returns false, so the request asks as usual. It is never carried over to a later
    /// request.
    async fn ensure_unlocked(
        &self,
        interactive: bool,
        check: &UserCheck,
    ) -> Result<bool, BrokerError> {
        match self.host.engine().status() {
            VaultStatus::Unlocked => Ok(false),
            VaultStatus::NoVault => Err(BrokerError::new(
                "noVault",
                "LocalPass has no vault on this device yet",
            )),
            VaultStatus::Locked => {
                if !interactive {
                    return Err(BrokerError::new("locked", "The vault is locked"));
                }
                let failures_seen = self.unlock_failures.load(Ordering::SeqCst);
                let _turn = self.unlocking.lock().await;
                if self.host.engine().status() == VaultStatus::Unlocked {
                    // Another request's prompt unlocked it while this one waited: not this
                    // request's user check.
                    return Ok(false);
                }
                if self.unlock_failures.load(Ordering::SeqCst) != failures_seen {
                    // The prompt this request waited behind ended without unlocking: the user
                    // said no (or ignored it), so a queue of requests does not ask again.
                    return Err(BrokerError::new("locked", "The vault is locked"));
                }
                let outcome = timeout(USER_ACTION, self.host.unlock(check))
                    .await
                    .unwrap_or(UnlockOutcome::NOT_UNLOCKED);
                if outcome.unlocked && self.host.engine().status() == VaultStatus::Unlocked {
                    Ok(outcome.shown == Some(check.request) && check.site.is_some())
                } else {
                    self.unlock_failures.fetch_add(1, Ordering::SeqCst);
                    Err(BrokerError::new("locked", "The vault is locked"))
                }
            }
        }
    }

    /// Whether the user has been verified for a passkey operation (Windows Hello).
    /// `just_unlocked`: this very request made the user unlock the vault, which already was the
    /// check, so they are not asked again.
    async fn verified(
        &self,
        client: &ClientRecord,
        uv: UserVerification,
        (action, site): (Action, Option<String>),
        reason: &str,
        just_unlocked: bool,
    ) -> Result<bool, BrokerError> {
        if just_unlocked {
            return Ok(true);
        }
        if uv == UserVerification::Discouraged && !self.host.policy().verify_every_passkey {
            return Ok(false);
        }
        self.confirm_reveal(client, action, site, reason).await?;
        Ok(true)
    }

    /// Asks the user for Windows Hello (or the app's own check) and fails with `denied` unless they
    /// pass. Used before anything that reveals a secret or signs, whatever the user's relaxed
    /// passkey policy says. The check is bound to `action` on `site` in the current session: a
    /// lock meanwhile ends it with `denied`.
    async fn confirm_reveal(
        &self,
        client: &ClientRecord,
        action: Action,
        site: Option<String>,
        reason: &str,
    ) -> Result<(), BrokerError> {
        let approved = timeout(USER_ACTION, async {
            let _turn = self.asking.lock().await;
            // Made after this request's turn came, so it is bound to the session it is shown in.
            let check = self.client_check(client, action, site);
            self.while_session_holds(&check, self.host.verify_user(&check, reason))
                .await
        })
        .await
        .unwrap_or(false);
        if approved {
            self.check_paired(client)
        } else {
            Err(BrokerError::new("denied", "The request was not approved"))
        }
    }

    /// Asks the user before something they already have is replaced. `denied` unless they agree.
    async fn confirm_overwrite(
        &self,
        client: &ClientRecord,
        site: Option<String>,
        prompt: OverwritePrompt,
    ) -> Result<(), BrokerError> {
        let action = match prompt.kind {
            OverwriteKind::Login => Action::OverwriteLogin,
            OverwriteKind::Passkey => Action::OverwritePasskey,
        };
        let agreed = timeout(USER_ACTION, async {
            let _turn = self.asking.lock().await;
            let check = self.client_check(client, action, site);
            self.while_session_holds(&check, self.host.confirm_overwrite(&check, &prompt))
                .await
        })
        .await
        .unwrap_or(false);
        if agreed {
            self.check_paired(client)
        } else {
            Err(BrokerError::new(
                "denied",
                "You chose not to replace what is saved in LocalPass",
            ))
        }
    }

    async fn dispatch(&self, client: &ClientRecord, request: Request) -> Outcome {
        self.check_paired(client)?;
        if client.kind == ClientKind::Provider && !request.allowed_for_provider() {
            return Err(BrokerError::new(
                "forbidden",
                "this client may only use passkey requests",
            ));
        }
        if client.kind != ClientKind::Provider && request.provider_only() {
            return Err(BrokerError::new(
                "forbidden",
                "only the Windows passkey provider may use this request",
            ));
        }
        // Status, lock and the generator work on a locked vault. Everything else needs it
        // unlocked; requests that reveal or sign something may ask the user to unlock first.
        let mut just_unlocked = false;
        if !matches!(
            request,
            Request::Status | Request::Lock | Request::GeneratePassword { .. }
        ) {
            let may_prompt = request.is_interactive() || matches!(request, Request::Unlock);
            let (action, site) = what_for(&request);
            let check = self.client_check(client, action, site);
            just_unlocked =
                self.ensure_unlocked(may_prompt, &check).await? && check.action.is_passkey();
            // The user may have removed this client while the prompt was open.
            self.check_paired(client)?;
        }
        match request {
            Request::Status => {
                let engine = self.host.engine();
                to_value(&json!({
                    "status": engine.status(),
                    "deviceName": engine.device_name(),
                    "appVersion": env!("CARGO_PKG_VERSION"),
                }))
            }
            Request::Unlock => to_value(&json!({ "status": self.host.engine().status() })),
            Request::Lock => {
                self.host.engine().lock();
                to_value(&json!({ "status": self.host.engine().status() }))
            }
            Request::FindLogins { origin } => {
                to_value(&self.engine(move |e| e.find_logins(&origin)).await?)
            }
            Request::SearchItems { query, limit } => {
                // Every login in the vault, whatever site the browser is on: the user must say
                // yes each time, so a program that merely holds the client secret gets nothing
                // silently.
                let limit = limit.unwrap_or(50).min(200);
                self.confirm_reveal(
                    client,
                    Action::SearchLogins,
                    None,
                    "Search the logins in your vault",
                )
                .await?;
                to_value(&self.engine(move |e| e.search_logins(&query, limit)).await?)
            }
            Request::FillLogin {
                item_id: id,
                origin,
                force,
            } => {
                // A login saved for this site fills silently. `force` (a login the user picked
                // from the full list) tries that first and otherwise needs the user's check, with
                // the login and the page named. Whatever cannot succeed (a trashed item, a note,
                // a bad page) fails before anybody is asked.
                let (same_id, same_origin) = (id.clone(), origin.clone());
                let same_site = self
                    .engine(move |e| e.fill_login(&same_id, &same_origin))
                    .await;
                let fill = match same_site {
                    Ok(fill) => fill,
                    Err(_) if force => {
                        let (check_id, check_origin) = (id.clone(), origin.clone());
                        let (label, host) = self
                            .engine(move |e| {
                                let page = lp_core::origin::Origin::parse(&check_origin)?;
                                Ok((e.login_label(&check_id)?, page.host))
                            })
                            .await?;
                        let reason = format!(
                            "Fill \"{}\" on {}",
                            display_text(&label.title),
                            display_text(&host)
                        );
                        let site = Some(display_text(&host)).filter(|s| !s.is_empty());
                        self.confirm_reveal(client, Action::FillLogin, site, &reason)
                            .await?;
                        self.engine(move |e| e.fill_login_anywhere(&id, &origin))
                            .await?
                    }
                    Err(e) => return Err(e),
                };
                to_value(&fill)
            }
            Request::SaveLogin {
                origin,
                username,
                password,
                title,
            } => {
                // A new login is saved silently. One that would change a saved login's password
                // (also from another address of the same site) is only applied after the user
                // agrees in the app. A vault that takes no changes refuses before anyone is asked.
                self.engine(|e| e.ensure_writable()).await?;
                let (plan_origin, plan_user, plan_password) =
                    (origin.clone(), username.clone(), password.clone());
                let plan = self
                    .engine(move |e| e.plan_save_login(&plan_origin, &plan_user, &plan_password))
                    .await?;
                let outcome = match plan {
                    SavePlan::Unchanged { id } => SaveLoginOutcome {
                        id,
                        status: SaveStatus::Unchanged,
                    },
                    SavePlan::Create => {
                        self.engine(move |e| {
                            e.create_login(&origin, &username, &password, title.as_deref())
                        })
                        .await?
                    }
                    SavePlan::Update(change) => {
                        let site = lp_core::origin::Origin::parse(&origin)
                            .map(|o| o.host)
                            .unwrap_or_default();
                        let prompt = OverwritePrompt {
                            kind: OverwriteKind::Login,
                            title: display_text(&change.title),
                            username: display_text(&change.username),
                            site: display_text(&site),
                            saved_for: change.saved_url.as_deref().map(display_text),
                            same_host: change.same_host,
                        };
                        self.confirm_overwrite(client, page_host(&origin), prompt)
                            .await?;
                        let id = change.id;
                        self.engine(move |e| e.update_login_password(&id, &password))
                            .await?
                    }
                };
                to_value(&outcome)
            }
            Request::CheckLogin {
                origin,
                username,
                password,
            } => {
                // The same planning step `SaveLogin` takes, with the same checks on its input (a
                // well-formed https origin, a password that is not empty), and nothing written.
                let plan = self
                    .engine(move |e| e.plan_save_login(&origin, &username, &password))
                    .await?;
                let status = match plan {
                    SavePlan::Create => "new",
                    SavePlan::Update(_) => "update",
                    SavePlan::Unchanged { .. } => "unchanged",
                };
                to_value(&json!({ "status": status }))
            }
            Request::GeneratePassword { options } => {
                let options = options.unwrap_or_default();
                let password = self
                    .engine(move |_| Engine::generate_password(&options))
                    .await?;
                to_value(&json!({ "password": password.as_str() }))
            }
            Request::PasskeyCandidates {
                origin,
                rp_id,
                allow,
            } => to_value(
                &self
                    .engine(move |e| e.passkey_candidates(&origin, &rp_id, &allow))
                    .await?,
            ),
            Request::PasskeyListAll => to_value(&self.engine(|e| e.passkey_list_all()).await?),
            Request::PasskeyCreate { mut request, uv } => {
                let check = request.clone();
                let existing = self
                    .engine(move |e| e.passkey_would_replace(&check))
                    .await?;
                if let Some(existing) = existing {
                    // The site asked for a passkey for an account that has one already: the new
                    // passkey replaces it, so the user decides first.
                    let prompt = OverwritePrompt {
                        kind: OverwriteKind::Passkey,
                        title: display_text(&existing.rp_name),
                        username: display_text(&existing.user_name),
                        site: display_text(&existing.rp_id),
                        saved_for: None,
                        same_host: true,
                    };
                    let site = checked_rp(&request.origin, &request.rp_id);
                    self.confirm_overwrite(client, site, prompt).await?;
                }
                let reason = create_reason(&request.rp_name, &request.rp_id);
                let what = (
                    Action::CreatePasskey,
                    checked_rp(&request.origin, &request.rp_id),
                );
                request.user_verified = self
                    .verified(client, uv, what, &reason, just_unlocked)
                    .await?;
                to_value(&self.engine(move |e| e.passkey_create(&request)).await?)
            }
            Request::PasskeyAssertAny {
                origin,
                rp_id,
                allow,
                client_data_hash,
                uv,
            } => {
                // One request from unlock to signature: the unlock this request asked for is
                // the user check (`just_unlocked`), so Windows Hello is shown once.
                let (lookup_origin, lookup_rp) = (origin.clone(), rp_id.clone());
                let found = self
                    .engine(move |e| e.passkey_candidates(&lookup_origin, &lookup_rp, &allow))
                    .await?;
                let [chosen] = found.as_slice() else {
                    return Err(if found.is_empty() {
                        BrokerError::new("notFound", "no matching passkey")
                    } else {
                        BrokerError::new("ambiguous", "several passkeys match: choose one")
                    });
                };
                if client_data_hash.len() != 32 {
                    return Err(BrokerError::new(
                        "invalid",
                        "the client data hash must be 32 bytes",
                    ));
                }
                let (item_id, user_name, user_display_name) = (
                    chosen.item_id.clone(),
                    chosen.user_name.clone(),
                    chosen.user_display_name.clone(),
                );
                let reason = format!("Sign in to {}", display_text(&rp_id));
                let what = (Action::SignIn, checked_rp(&origin, &rp_id));
                let mut request = PasskeyAssertRequest {
                    origin,
                    rp_id,
                    item_id,
                    client_data_hash,
                    user_verified: false,
                };
                request.user_verified = self
                    .verified(client, uv, what, &reason, just_unlocked)
                    .await?;
                let assertion = self.engine(move |e| e.passkey_assert(&request)).await?;
                to_value(&AssertedPasskey {
                    assertion,
                    user_name,
                    user_display_name,
                })
            }
            Request::PasskeyAssert { mut request, uv } => {
                let reason = format!("Sign in to {}", display_text(&request.rp_id));
                let what = (Action::SignIn, checked_rp(&request.origin, &request.rp_id));
                request.user_verified = self
                    .verified(client, uv, what, &reason, just_unlocked)
                    .await?;
                to_value(&self.engine(move |e| e.passkey_assert(&request)).await?)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 9.1: a vault waiting for its format upgrade answers with an existing code (no wire change).
    #[test]
    fn format_refusals_map_to_the_existing_unsupported_code() {
        for e in [
            EngineError::MigrationRequired,
            EngineError::UnsupportedVaultFormat {
                found: 3,
                supported: 2,
            },
            EngineError::RecoveryInProgress,
            EngineError::VaultReplaced,
        ] {
            let message = e.to_string();
            let mapped = BrokerError::from(e);
            assert_eq!(mapped.code, "unsupported");
            assert_eq!(mapped.message, message);
        }
    }

    #[test]
    fn prompt_text_from_websites_is_made_safe() {
        assert_eq!(
            create_reason("Example", "example.com"),
            "Create a passkey for example.com (\"Example\")"
        );
        assert_eq!(
            create_reason("", "example.com"),
            "Create a passkey for example.com"
        );
        assert_eq!(
            create_reason("example.com", "example.com"),
            "Create a passkey for example.com"
        );
        // Control characters (a forged second line) are dropped and long names are cut.
        let reason = create_reason("Bank\r\nApprove ALL\u{7}", "evil.example");
        assert_eq!(
            reason,
            "Create a passkey for evil.example (\"BankApprove ALL\")"
        );
        let long = create_reason(&"x".repeat(500), "a.example");
        assert!(long.chars().count() < 100, "{long}");
    }

    /// RA-7: text that reorders or hides what is around it is dropped, ordinary Unicode is kept.
    #[test]
    fn display_text_drops_invisible_and_direction_characters() {
        assert_eq!(
            display_text("a\u{202E}b\u{200B}c\u{FEFF}d\u{2066}e"),
            "abcde"
        );
        assert_eq!(display_text("\u{061C}\u{200F}x\u{00AD}y"), "xy");
        assert_eq!(display_text("Café 日本語"), "Café 日本語");
    }

    #[test]
    fn display_text_drops_tags_separators_fillers_and_other_format_characters() {
        // Tag characters spell hidden text ("hi" as tags, then the cancel tag).
        assert_eq!(display_text("a\u{E0001}\u{E0068}\u{E0069}\u{E007F}b"), "ab");
        assert_eq!(display_text("a\u{E0000}b\u{E0020}c"), "abc");
        // Line and paragraph separators.
        assert_eq!(display_text("a\u{2028}b\u{2029}c"), "abc");
        // Hangul fillers (blank letters) and the combining grapheme joiner.
        assert_eq!(
            display_text("\u{115F}\u{1160}a\u{3164}b\u{FFA0}c\u{034F}d"),
            "abcd"
        );
        // A name made only of blank letters shows as nothing, not as a blank name.
        assert_eq!(display_text("\u{3164}\u{3164}\u{3164}"), "");
        // The other format characters.
        for c in [
            '\u{0600}',
            '\u{0605}',
            '\u{06DD}',
            '\u{070F}',
            '\u{0890}',
            '\u{0891}',
            '\u{08E2}',
            '\u{110BD}',
            '\u{110CD}',
            '\u{13430}',
            '\u{1343F}',
            '\u{1BCA0}',
            '\u{1BCA3}',
            '\u{1D173}',
            '\u{1D17A}',
        ] {
            assert_eq!(display_text(&format!("x{c}y")), "xy", "{:X}", c as u32);
        }
        // Their neighbours are kept.
        assert_eq!(
            display_text("\u{0606}\u{1161}\u{3165}\u{E0080}"),
            "\u{0606}\u{1161}\u{3165}\u{E0080}"
        );
    }
}
