//! The broker: how a browser extension (through the native-messaging helper) or an OS
//! passkey provider talks to the running, unlocked LocalPass app.
//!
//! * [`framing`]: length-prefixed messages over any byte stream.
//! * [`protocol`]: the messages and requests (protocol version 2).
//! * [`channel`] (feature `client`): the Noise handshakes and the encrypted, chunked transport.
//! * [`clients`]: paired clients and their secrets.
//! * [`pipe`]: the Windows named pipe (on Linux a Unix socket) the app listens on, and how clients find it.
//! * [`client`] (feature `client`): a Rust client that does the handshake and sends requests.
//!   It needs nothing from the engine, so the provider process stays small.
//! * [`server`] (feature `server`): the handshake (pairing while the app's pairing window is
//!   open, or the Noise handshake of a paired client) and request handling, written against the [`server::Host`] trait so the app supplies prompts and tests
//!   supply fakes.
//! * [`check`] (feature `server`): what a user check approves and the session it belongs to.
//! * [`startup`] (feature `server`): keeps the listener running and reports how it stands.
//! * [`nmhost`] (feature `server`): the helper a browser starts. It ends the encrypted channel
//!   and speaks a small JSON protocol to the extension over native-messaging stdio.

#[cfg(feature = "client")]
pub mod channel;
#[cfg(feature = "server")]
pub mod check;
#[cfg(feature = "client")]
pub mod client;
pub mod clients;
pub mod framing;
#[cfg(feature = "server")]
pub mod nmhost;
pub mod pipe;
pub mod protocol;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub mod startup;

#[cfg(feature = "server")]
pub use check::{Action, Session, UnlockOutcome, UserCheck};
pub use clients::{ClientKind, ClientRecord, ClientStore, MemoryClientStore};
#[cfg(feature = "server")]
pub use server::{
    Broker, Host, OverwriteKind, OverwritePrompt, PairingPrompt, PairingStatus, PendingPairing,
    Policy,
};
