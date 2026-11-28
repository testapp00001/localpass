//! A Rust client for the broker, used by the Windows passkey provider, the native-messaging helper
//! and tests. It speaks protocol version 2 ([`crate::protocol`]).
//!
//! A paired client proves it holds its secret through the Noise `NNpsk0` handshake, and the app
//! proves the same back (a process squatting on the pipe name cannot finish it); every request and
//! answer then travels encrypted and bound to that handshake. A new client pairs only while the
//! user has the app's pairing window open; both sides show the code derived from the pairing
//! handshake, and the new secret arrives only inside the encrypted channel. The client is generic
//! over the byte stream, so tests run it over in-memory pipes and the provider over
//! [`connect_pipe`].
//!
//! ```text
//! first time:  Client::pair(stream, .., on_code)  -> (client, Paired { credentials, .. })   keep `credentials`
//! afterwards:  Client::connect(stream, .., &credentials)
//! then:        client.request(&Request::..)       -> Value
//! ```
//!
//! # One connection per operation
//!
//! Open a connection for each operation you may need to cancel and drop it to cancel: the app
//! then abandons the pending unlock or Windows Hello prompt (see `Broker::serve`). A client that
//! returns an error from a call because of I/O, a timeout or a protocol error, or whose call was
//! dropped half way, is unusable afterwards (later calls fail with [`ClientError::Closed`]).

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::time::Duration;

use lp_core::passkey::b64u;
use lp_core::status::VaultStatus;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use snow::HandshakeState;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::channel::{
    self, ChannelError, Opener, Sealer, comparison_code, handshake_frame, read_handshake_frame,
};
use crate::clients::ClientKind;
use crate::framing::{read_message, write_message};
use crate::protocol::{ClientMessage, PROTOCOL_VERSION, ResponseEnvelope, ServerMessage};

/// Why a call failed. The first group says what the provider should tell the OS.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The app does not know this client or refused its secret: it never paired, the user
    /// removed it, or the secret is wrong. Never turned into a pairing: pair explicitly.
    #[error("this program is not connected to LocalPass (pair it again)")]
    Unpaired,
    /// The user did not approve: pairing was denied, or Windows Hello was cancelled or failed.
    #[error("the request was not approved")]
    Denied,
    /// The app is already waiting for another connection request.
    #[error("LocalPass is waiting for another connection request; try again shortly")]
    Busy,
    /// The vault is locked and could not be unlocked for this request.
    #[error("the vault is locked")]
    Locked,
    /// The other end of the pipe could not complete the handshake with our secret: it is not
    /// LocalPass.
    #[error("the program on the other end could not prove it is LocalPass")]
    ServerProofMismatch,
    /// The app speaks a newer protocol: this client has to be updated.
    #[error("this program is too old for this LocalPass; update it")]
    UpdateRequired,
    /// Pairing is only possible while the pairing window is open in LocalPass.
    #[error("open the connection window in LocalPass first, then try again")]
    PairingClosed,
    /// The pipe could not be opened or broke. See [`ClientError::app_not_running`].
    #[error("could not talk to LocalPass: {0}")]
    Io(#[from] io::Error),
    /// LocalPass did not answer a step in time; the name says which step.
    #[error("LocalPass did not answer in time ({0})")]
    Timeout(&'static str),
    /// The app refused or failed the request. `code` is stable (`invalid`, `notFound`,
    /// `forbidden`, `unsupported`, `passkeyExists`, `noVault`, `retryLater`, `tooMany`,
    /// `tooLarge`, `internal`, ...; `version` from an app older than this client).
    #[error("LocalPass said {code}: {message}")]
    Remote { code: String, message: String },
    /// The other end sent something that is not part of the protocol.
    #[error("unexpected reply from LocalPass: {0}")]
    Protocol(String),
    /// The connection is closed, or an earlier call left it unusable.
    #[error("the connection to LocalPass is closed")]
    Closed,
}

impl ClientError {
    /// Whether this is "the app is not running" (no pipe to open), so the caller can start it.
    pub fn app_not_running(&self) -> bool {
        matches!(self, ClientError::Io(e) if crate::pipe::app_not_running(e))
    }

    fn remote(code: String, message: String) -> Self {
        match code.as_str() {
            "locked" => ClientError::Locked,
            "denied" => ClientError::Denied,
            "busy" => ClientError::Busy,
            _ => ClientError::Remote { code, message },
        }
    }
}

impl From<ChannelError> for ClientError {
    fn from(e: ChannelError) -> Self {
        ClientError::Protocol(e.to_string())
    }
}

/// How long each step may take. The app has its own limits (10 s per handshake step, 120 s for
/// the user to approve pairing, 120 s each for unlocking and Windows Hello), so the defaults are
/// a little longer and let the app's own answer arrive first.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    /// Each handshake step, and opening the pipe.
    pub step: Duration,
    /// Waiting for the user to approve pairing in the app.
    pub pairing: Duration,
    /// A request. Creating or using a passkey can wait for an unlock and then for Hello.
    pub request: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            step: Duration::from_secs(10),
            pairing: Duration::from_secs(140),
            request: Duration::from_secs(300),
        }
    }
}

/// Who we are to the app.
#[derive(Clone, Debug)]
pub struct Options {
    /// Shown to the user when pairing, for example "Windows passkey provider".
    pub name: String,
    pub kind: ClientKind,
    pub timeouts: Timeouts,
}

impl Options {
    pub fn new(name: impl Into<String>, kind: ClientKind) -> Self {
        Self {
            name: name.into(),
            kind,
            timeouts: Timeouts::default(),
        }
    }
}

/// What pairing gives back: keep it somewhere only this user can read (DPAPI on Windows).
#[derive(Clone)]
pub struct Credentials {
    pub client_id: String,
    pub secret: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Credentials {
    // The secret must never end up in logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("client_id", &self.client_id)
            .field("secret", &"<hidden>")
            .finish()
    }
}

/// The result of a successful pairing.
#[derive(Clone, Debug)]
pub struct Paired {
    pub credentials: Credentials,
    pub status: VaultStatus,
}

/// The receiving half of an encrypted connection: whole JSON messages, decrypted.
pub struct ChannelReader<R> {
    reader: R,
    opener: Opener,
}

impl<R: AsyncRead + Unpin> ChannelReader<R> {
    /// The next message; `Ok(None)` when the app closed the connection between messages. A
    /// message cut off by the end of the stream is discarded (`Closed`), and a frame that does not
    /// decrypt is a protocol error. Not cancel-safe: a dropped call leaves the reader unusable.
    pub async fn recv(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, ClientError> {
        let mut started = false;
        loop {
            let Some(frame) = read_message(&mut self.reader).await? else {
                return if started {
                    Err(ClientError::Closed)
                } else {
                    Ok(None)
                };
            };
            match self.opener.open(&frame)? {
                Some(message) => return Ok(Some(message)),
                None => started = true,
            }
        }
    }
}

/// The sending half of an encrypted connection.
pub struct ChannelWriter<W> {
    writer: W,
    sealer: Sealer,
}

impl<W: AsyncWrite + Unpin> ChannelWriter<W> {
    /// Sends one JSON message (in chunks). A message over the size limit is refused before
    /// anything is written (`Remote { code: "tooLarge" }`), and the connection stays usable.
    pub async fn send(&mut self, message: &[u8]) -> Result<(), ClientError> {
        let frames = match self.sealer.seal(message) {
            Ok(frames) => frames,
            Err(ChannelError::TooLarge) => {
                return Err(ClientError::Remote {
                    code: "tooLarge".into(),
                    message: "the request is too large to send".into(),
                });
            }
            Err(e) => return Err(e.into()),
        };
        for frame in frames {
            write_message(&mut self.writer, &frame).await?;
        }
        Ok(())
    }
}

/// An authenticated connection to the app.
pub struct Client<S> {
    rx: ChannelReader<ReadHalf<S>>,
    tx: ChannelWriter<WriteHalf<S>>,
    timeouts: Timeouts,
    next_id: u64,
    /// Requests sent and not yet answered; the answer is parked here if it arrives while
    /// another request is being waited for (the app answers in whatever order they finish).
    pending: HashMap<u64, Option<ResponseEnvelope>>,
    status: VaultStatus,
    app_version: String,
    broken: bool,
}

impl<S> fmt::Debug for Client<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("status", &self.status)
            .field("app_version", &self.app_version)
            .field("broken", &self.broken)
            .finish()
    }
}

async fn step<T>(
    what: &'static str,
    wait: Duration,
    work: impl Future<Output = Result<T, ClientError>>,
) -> Result<T, ClientError> {
    match timeout(wait, work).await {
        Ok(result) => result,
        Err(_) => Err(ClientError::Timeout(what)),
    }
}

/// A plaintext refusal from the app as the error the caller should see.
fn refusal(message: ServerMessage) -> ClientError {
    match message {
        ServerMessage::UpdateRequired { .. } => ClientError::UpdateRequired,
        ServerMessage::PairingClosed => ClientError::PairingClosed,
        ServerMessage::AuthFailed => ClientError::Unpaired,
        ServerMessage::Error { code, message } => ClientError::remote(code, message),
        other => unexpected("a handshake answer", &other),
    }
}

fn unexpected(what: &str, got: &ServerMessage) -> ClientError {
    ClientError::Protocol(format!("{} where {what} was expected", got.kind()))
}

fn parse_server(bytes: &[u8], what: &str) -> Result<ServerMessage, ClientError> {
    serde_json::from_slice(bytes)
        .map_err(|e| ClientError::Protocol(format!("{what}: not a protocol message ({e})")))
}

/// What the app answered to our hello and first handshake message.
enum Opened<S> {
    Channel {
        rx: ChannelReader<ReadHalf<S>>,
        tx: ChannelWriter<WriteHalf<S>>,
        handshake_hash: Vec<u8>,
    },
    /// The app's second handshake message did not authenticate.
    HandshakeFailed,
}

/// Sends the hello and the first handshake message, and finishes the handshake with the app's
/// answer (or turns its plaintext refusal into an error).
async fn open_channel<S>(
    stream: S,
    hello: &ClientMessage,
    mut hs: HandshakeState,
    wait: Duration,
) -> Result<Opened<S>, ClientError>
where
    S: AsyncRead + AsyncWrite,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let hello = serde_json::to_vec(hello)
        .map_err(|e| ClientError::Protocol(format!("cannot encode the hello: {e}")))?;
    let first = handshake_frame(&mut hs)?;
    step("hello", wait, async {
        write_message(&mut writer, &hello).await?;
        write_message(&mut writer, &first).await?;
        Ok(())
    })
    .await?;
    let reply = step("handshake", wait, async {
        read_message(&mut reader).await?.ok_or(ClientError::Closed)
    })
    .await?;
    if reply.first() == Some(&b'{') {
        return Err(refusal(parse_server(&reply, "handshake")?));
    }
    if read_handshake_frame(&mut hs, &reply).is_err() {
        return Ok(Opened::HandshakeFailed);
    }
    let handshake_hash = hs.get_handshake_hash().to_vec();
    let (sealer, opener) = channel::split(hs)?;
    Ok(Opened::Channel {
        rx: ChannelReader { reader, opener },
        tx: ChannelWriter { writer, sealer },
        handshake_hash,
    })
}

/// The next encrypted message from the app, as a handshake message.
async fn recv_server<R: AsyncRead + Unpin>(
    rx: &mut ChannelReader<R>,
    what: &'static str,
    wait: Duration,
) -> Result<ServerMessage, ClientError> {
    let bytes = step(what, wait, async {
        rx.recv().await?.ok_or(ClientError::Closed)
    })
    .await?;
    parse_server(&bytes, what)
}

/// A pairing whose code is known and which waits for the user's answer in the app.
pub struct PendingPairing<S> {
    rx: ChannelReader<ReadHalf<S>>,
    tx: ChannelWriter<WriteHalf<S>>,
    timeouts: Timeouts,
    code: String,
}

impl<S> fmt::Debug for PendingPairing<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingPairing")
            .field("code", &self.code)
            .finish()
    }
}

impl<S> PendingPairing<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// The six digits to show the user; the app shows the same ones.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Waits for the user's answer. [`ClientError::Denied`] if they say no, the request times out
    /// (after about 120 s) or the pairing window is closed.
    pub async fn finish(mut self) -> Result<(Client<S>, Paired), ClientError> {
        match recv_server(&mut self.rx, "pairing approval", self.timeouts.pairing).await? {
            ServerMessage::Paired {
                client_id,
                secret,
                status,
            } => {
                let secret = Zeroizing::new(secret);
                let secret = Zeroizing::new(
                    b64u::decode(&secret)
                        .map_err(|e| ClientError::Protocol(format!("bad secret ({e})")))?,
                );
                let paired = Paired {
                    credentials: Credentials { client_id, secret },
                    status,
                };
                let client = Client::new(self.rx, self.tx, self.timeouts, status, String::new());
                Ok((client, paired))
            }
            ServerMessage::Denied => Err(ClientError::Denied),
            ServerMessage::Error { code, message } => Err(ClientError::remote(code, message)),
            other => Err(unexpected("the pairing answer", &other)),
        }
    }
}

impl<S> Client<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    fn new(
        rx: ChannelReader<ReadHalf<S>>,
        tx: ChannelWriter<WriteHalf<S>>,
        timeouts: Timeouts,
        status: VaultStatus,
        app_version: String,
    ) -> Self {
        Self {
            rx,
            tx,
            timeouts,
            next_id: 0,
            pending: HashMap::new(),
            status,
            app_version,
            broken: false,
        }
    }

    /// Opens an authenticated, encrypted connection for a client that paired before. Fails with
    /// [`ClientError::Unpaired`] if the app no longer knows it or refuses its secret (pair again;
    /// this never pairs by itself), with [`ClientError::ServerProofMismatch`] if the other end
    /// cannot finish the handshake (it is not the app), and with [`ClientError::UpdateRequired`]
    /// if the app needs a newer client.
    pub async fn connect(
        stream: S,
        options: &Options,
        credentials: &Credentials,
    ) -> Result<Self, ClientError> {
        let t = options.timeouts;
        let hello = ClientMessage::Hello {
            v: PROTOCOL_VERSION,
            name: options.name.clone(),
            kind: options.kind,
            client_id: Some(credentials.client_id.clone()),
        };
        let hs = channel::psk_handshake(
            true,
            options.kind,
            &credentials.client_id,
            &credentials.secret,
        )?;
        let (mut rx, tx) = match open_channel(stream, &hello, hs, t.step).await? {
            Opened::Channel { rx, tx, .. } => (rx, tx),
            Opened::HandshakeFailed => return Err(ClientError::ServerProofMismatch),
        };
        match recv_server(&mut rx, "ready", t.step).await? {
            ServerMessage::Ready {
                status,
                app_version,
            } => Ok(Self::new(rx, tx, t, status, app_version)),
            ServerMessage::Error { code, message } => Err(ClientError::remote(code, message)),
            other => Err(unexpected("ready", &other)),
        }
    }

    /// Starts pairing a new client: only possible while the user has the pairing window open in
    /// the app ([`ClientError::PairingClosed`] otherwise). Returns once the code is known; show
    /// [`PendingPairing::code`] at once and then wait with [`PendingPairing::finish`].
    pub async fn start_pairing(
        stream: S,
        options: &Options,
    ) -> Result<PendingPairing<S>, ClientError> {
        let t = options.timeouts;
        let hello = ClientMessage::Hello {
            v: PROTOCOL_VERSION,
            name: options.name.clone(),
            kind: options.kind,
            client_id: None,
        };
        let hs = channel::pair_handshake(true, options.kind, &options.name)?;
        let (mut rx, tx, hash) = match open_channel(stream, &hello, hs, t.step).await? {
            Opened::Channel {
                rx,
                tx,
                handshake_hash,
            } => (rx, tx, handshake_hash),
            Opened::HandshakeFailed => {
                return Err(ClientError::Protocol("the pairing handshake failed".into()));
            }
        };
        // Our own code, from our own handshake: a relay in the middle would make the app show
        // another one. The app's copy must agree, or something is wrong.
        let code = comparison_code(&hash);
        match recv_server(&mut rx, "pairing code", t.step).await? {
            ServerMessage::Pairing { code: theirs } if theirs == code => {}
            ServerMessage::Pairing { .. } => {
                return Err(ClientError::Protocol(
                    "the app's pairing code differs from ours".into(),
                ));
            }
            ServerMessage::Error { code, message } => {
                return Err(ClientError::remote(code, message));
            }
            other => return Err(unexpected("a pairing code", &other)),
        }
        Ok(PendingPairing {
            rx,
            tx,
            timeouts: t,
            code,
        })
    }

    /// Pairs a new client. The user must approve it in the app, where the same six-digit code
    /// is shown, so `on_code` should show the code to the user at once. Returns the connection
    /// (already usable) and the credentials to store for next time. See
    /// [`Client::start_pairing`].
    pub async fn pair(
        stream: S,
        options: &Options,
        on_code: impl FnOnce(&str),
    ) -> Result<(Self, Paired), ClientError> {
        let pending = Self::start_pairing(stream, options).await?;
        on_code(pending.code());
        pending.finish().await
    }

    /// Gives the byte stream back, for example to send hand-made frames in a protocol test.
    pub fn into_stream(self) -> S {
        self.rx.reader.unsplit(self.tx.writer)
    }

    /// The two halves of the encrypted connection, to relay messages in both directions at once
    /// (the native-messaging helper does).
    pub fn into_split(self) -> (ChannelReader<ReadHalf<S>>, ChannelWriter<WriteHalf<S>>) {
        (self.rx, self.tx)
    }

    /// The vault's state when the connection was made. Ask with a `status` request for a fresh one.
    pub fn status(&self) -> VaultStatus {
        self.status
    }

    /// The app's version (empty on a connection that was just paired).
    pub fn app_version(&self) -> &str {
        &self.app_version
    }

    /// Sends a request (a [`crate::protocol::Request`], or any JSON object with an `op`) and
    /// waits for its result, using the request timeout.
    pub async fn request<T: Serialize>(&mut self, body: &T) -> Result<Value, ClientError> {
        let id = self.send_request(body).await?;
        self.response(id).await
    }

    /// Like [`Client::request`], with the result parsed as `R`.
    pub async fn request_as<R: DeserializeOwned, T: Serialize>(
        &mut self,
        body: &T,
    ) -> Result<R, ClientError> {
        let value = self.request(body).await?;
        serde_json::from_value(value)
            .map_err(|e| ClientError::Protocol(format!("unexpected result shape ({e})")))
    }

    /// Sends a request without waiting; collect the answer with [`Client::response`]. Several
    /// requests may be outstanding, and the app answers them in the order they finish.
    pub async fn send_request<T: Serialize>(&mut self, body: &T) -> Result<u64, ClientError> {
        self.usable()?;
        let mut value = serde_json::to_value(body)
            .map_err(|e| ClientError::Protocol(format!("cannot encode the request: {e}")))?;
        let Some(object) = value.as_object_mut() else {
            return Err(ClientError::Protocol("a request must be an object".into()));
        };
        self.next_id += 1;
        let id = self.next_id;
        object.insert("id".into(), id.into());
        let bytes = Zeroizing::new(serde_json::to_vec(&value).expect("a JSON value serializes"));
        // A write cut short leaves half a message on the wire.
        self.broken = true;
        let sent = step("request", self.timeouts.step, self.tx.send(&bytes)).await;
        match sent {
            Ok(()) => {
                self.broken = false;
                self.pending.insert(id, None);
                Ok(id)
            }
            // Refused before anything was written: the connection is fine.
            Err(e @ ClientError::Remote { .. }) => {
                self.broken = false;
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    /// Waits for the answer to request `id`.
    pub async fn response(&mut self, id: u64) -> Result<Value, ClientError> {
        self.usable()?;
        loop {
            if let Some(Some(_)) = self.pending.get(&id) {
                let envelope = self.pending.remove(&id).flatten().expect("checked above");
                return finish(envelope);
            }
            if !self.pending.contains_key(&id) {
                return Err(ClientError::Protocol(format!(
                    "request {id} is not pending"
                )));
            }
            // A read cut short (the caller dropped this future) leaves a half-read frame, so
            // the connection stays marked unusable until the read completes.
            self.broken = true;
            let rx = &mut self.rx;
            let bytes = step("request", self.timeouts.request, async {
                rx.recv().await?.ok_or(ClientError::Closed)
            })
            .await?;
            let envelope: ResponseEnvelope = serde_json::from_slice(&bytes)
                .map_err(|e| ClientError::Protocol(format!("not a response ({e})")))?;
            self.broken = false;
            // Answers nobody asked for are ignored.
            if let Some(slot) = self.pending.get_mut(&envelope.id) {
                *slot = Some(envelope);
            }
        }
    }

    fn usable(&self) -> Result<(), ClientError> {
        if self.broken {
            Err(ClientError::Closed)
        } else {
            Ok(())
        }
    }
}

fn finish(envelope: ResponseEnvelope) -> Result<Value, ClientError> {
    if envelope.ok {
        return Ok(envelope.result.unwrap_or(Value::Null));
    }
    let error = envelope.error.unwrap_or(crate::protocol::ErrorBody {
        code: "internal".into(),
        message: "the request failed".into(),
    });
    Err(ClientError::remote(error.code, error.message))
}

/// Opens the app's named pipe or socket (see [`crate::pipe::pipe_name_for`] for `profile`). The
/// pipe's owner is checked as before (it must be served by this user).
#[cfg(any(windows, target_os = "linux"))]
async fn open_pipe(
    profile: Option<&str>,
    options: &Options,
) -> Result<crate::pipe::Stream, ClientError> {
    match timeout(options.timeouts.step, crate::pipe::connect_profile(profile)).await {
        Ok(pipe) => Ok(pipe?),
        Err(_) => Err(ClientError::Timeout("open the pipe")),
    }
}

/// Opens the app's named pipe or socket and logs in.
#[cfg(any(windows, target_os = "linux"))]
pub async fn connect_pipe(
    profile: Option<&str>,
    options: &Options,
    credentials: &Credentials,
) -> Result<Client<crate::pipe::Stream>, ClientError> {
    let pipe = open_pipe(profile, options).await?;
    Client::connect(pipe, options, credentials).await
}

/// Opens the app's named pipe or socket and pairs; see [`Client::pair`].
#[cfg(any(windows, target_os = "linux"))]
pub async fn pair_pipe(
    profile: Option<&str>,
    options: &Options,
    on_code: impl FnOnce(&str),
) -> Result<(Client<crate::pipe::Stream>, Paired), ClientError> {
    let pipe = open_pipe(profile, options).await?;
    Client::pair(pipe, options, on_code).await
}
