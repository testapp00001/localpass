//! Wire messages (CBOR inside the Noise channel) and the plaintext preamble exchange.
//!
//! Every TCP connection starts with a 4-byte preamble from the dialer that names the mode and
//! the protocol version (`LPS2` sync, `LPP2` pairing). A listener that speaks it answers with
//! the same 4 bytes before anything else; one that does not answers [`PREAMBLE_REFUSED`] (or,
//! for builds before protocol 2, just closes). The dialer sends nothing more until it has read
//! that answer, so a version mismatch is reported as such and never as a broken handshake.
//! There is no fallback to an older protocol.

use std::time::Duration;

use lp_core::ids::{DeviceId, VaultId};
use lp_core::op::{OpVersion, SignedOp};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::{Result, SyncError};

pub const PROTO_VERSION: u32 = 2;
/// First 4 bytes on every TCP connection select the mode and protocol version.
pub const PREAMBLE_SYNC: &[u8; 4] = b"LPS2";
pub const PREAMBLE_PAIR: &[u8; 4] = b"LPP2";
/// Preambles of builds before protocol 2. Refused explicitly, never served.
pub const LEGACY_PREAMBLES: [&[u8; 4]; 2] = [b"LPS1", b"LPP1"];
/// A listener's answer to a preamble it does not speak (older, newer or garbage).
pub const PREAMBLE_REFUSED: &[u8; 4] = b"LPNO";
/// A listener's answer when it cannot take the connection now (slots full, stopping).
pub const PREAMBLE_BUSY: &[u8; 4] = b"LPBY";
/// How long a dialer waits for the listener's answer to its preamble.
pub const PREAMBLE_ANSWER_TIMEOUT: Duration = Duration::from_secs(5);

/// What the dialer is told when the other side does not speak this protocol version.
pub const VERSION_MISMATCH: &str =
    "the other device runs a different LocalPass version; update LocalPass on both devices";

/// What a listener makes of the first 4 bytes of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inbound {
    Sync,
    Pair,
    /// `LPS1`/`LPP1`: a build before protocol 2.
    Legacy,
    Unknown,
}

pub fn classify_preamble(pre: &[u8; 4]) -> Inbound {
    if pre == PREAMBLE_SYNC {
        Inbound::Sync
    } else if pre == PREAMBLE_PAIR {
        Inbound::Pair
    } else if LEGACY_PREAMBLES.contains(&pre) {
        Inbound::Legacy
    } else {
        Inbound::Unknown
    }
}

/// Listener side: answers a preamble it serves with the same bytes, anything else with
/// [`PREAMBLE_REFUSED`]. The caller closes the connection after a refusal.
pub async fn answer_preamble<S>(stream: &mut S, pre: &[u8; 4]) -> std::io::Result<Inbound>
where
    S: AsyncWrite + Unpin,
{
    let kind = classify_preamble(pre);
    let answer = match kind {
        Inbound::Sync | Inbound::Pair => pre,
        Inbound::Legacy | Inbound::Unknown => PREAMBLE_REFUSED,
    };
    stream.write_all(answer).await?;
    stream.flush().await?;
    Ok(kind)
}

/// Dialer side: sends `preamble` and waits for the listener's answer. Nothing else is sent
/// before the listener has confirmed it speaks this version.
pub async fn dial_preamble<S>(stream: &mut S, preamble: &[u8; 4]) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(preamble).await?;
    stream.flush().await?;
    let mut answer = [0u8; 4];
    let read = timeout(PREAMBLE_ANSWER_TIMEOUT, stream.read_exact(&mut answer)).await?;
    match read {
        Ok(_) if &answer == preamble => Ok(()),
        Ok(_) if &answer == PREAMBLE_BUSY => Err(SyncError::Protocol(
            "the other device is busy; it will be tried again".into(),
        )),
        // `LPNO` from a newer listener, or anything else: not our protocol.
        Ok(_) => Err(SyncError::Version(VERSION_MISMATCH.into())),
        // A listener before protocol 2 closes without a word on a preamble it does not know.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            Err(SyncError::Version(VERSION_MISMATCH.into()))
        }
        Err(e) => Err(e.into()),
    }
}

/// Noise prologue of a sync session: protocol version, vault and vault op version, so a
/// transcript never carries over to another version, vault or vault format.
pub fn sync_prologue(vault_id: &VaultId, version: OpVersion) -> Vec<u8> {
    let mut p = b"localpass/sync/2\0".to_vec();
    p.extend_from_slice(vault_id.as_bytes());
    p.push(version.to_u8());
    p
}

/// Ops per `Ops` message are capped so each message fits one Noise frame.
pub const BATCH_BYTES: usize = 56 * 1024;
pub const BATCH_OPS: usize = 256;
/// Upper bound on ops accepted from one peer in one session.
pub const MAX_OPS_PER_SESSION: usize = 500_000;
pub const MAX_PROOF_OPS: usize = 16;
pub const MAX_HINTS: usize = 16;

/// Messages of a sync session, in this order:
///
/// 1. initiator `Auth`; the responder verifies it;
/// 2. responder `Auth` (or `Error`); the initiator verifies it;
/// 3. initiator `State`, responder `State`;
/// 4. `Ops*` + `Done` each way (initiator first).
///
/// Nothing but `Auth` (and `Error`) is sent before the other side is verified.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum SyncMsg {
    #[serde(rename = "auth")]
    Auth(Auth),
    #[serde(rename = "state")]
    State(State),
    #[serde(rename = "ops")]
    Ops { ops: Vec<SignedOp> },
    #[serde(rename = "done")]
    Done,
    #[serde(rename = "err")]
    Error { code: String, message: String },
}

/// Membership authentication: the only thing a device sends before it has verified the peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Auth {
    pub proto: u32,
    /// Op version (vault format) of the sender's vault.
    pub format: u8,
    /// Roster ops proving the sender's membership (genesis → … → sender).
    pub proof: Vec<SignedOp>,
}

/// Sent only to a verified peer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub now_ms: u64,
    /// Version vector: highest seq held per author.
    pub vv: Vec<(DeviceId, u64)>,
    /// Addresses the sender listens on.
    pub listen: Vec<String>,
    /// Addresses of other members the sender has seen recently.
    #[serde(default)]
    pub hints: Vec<AddrHint>,
}

/// Error code of a version or vault-format mismatch inside `Auth`.
pub const ERR_VERSION: &str = "version";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AddrHint {
    pub device: DeviceId,
    pub addrs: Vec<String>,
    pub seen_ms: u64,
}

/// Splits ops into batches that each fit one message.
pub fn batches(ops: Vec<SignedOp>) -> Vec<Vec<SignedOp>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut size = 0;
    for op in ops {
        let len = op.encoded_len();
        if !cur.is_empty() && (size + len > BATCH_BYTES || cur.len() >= BATCH_OPS) {
            out.push(std::mem::take(&mut cur));
            size = 0;
        }
        size += len;
        cur.push(op);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    /// A listener refuses every preamble it does not serve, old ones included, with the fixed
    /// marker and nothing else.
    #[tokio::test]
    async fn legacy_and_unknown_preambles_are_refused_explicitly() {
        for (pre, kind) in [
            (b"LPS1", Inbound::Legacy),
            (b"LPP1", Inbound::Legacy),
            (b"LPS3", Inbound::Unknown),
            (b"GET ", Inbound::Unknown),
            (&[0u8, 0xff, 7, 1], Inbound::Unknown),
        ] {
            let (mut dialer, mut listener) = tokio::io::duplex(64);
            assert_eq!(answer_preamble(&mut listener, pre).await.unwrap(), kind);
            drop(listener);
            let mut got = Vec::new();
            dialer.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, PREAMBLE_REFUSED, "{pre:?}");
        }
        for (pre, kind) in [
            (PREAMBLE_SYNC, Inbound::Sync),
            (PREAMBLE_PAIR, Inbound::Pair),
        ] {
            let (mut dialer, mut listener) = tokio::io::duplex(64);
            assert_eq!(answer_preamble(&mut listener, pre).await.unwrap(), kind);
            drop(listener);
            let mut got = Vec::new();
            dialer.read_to_end(&mut got).await.unwrap();
            assert_eq!(&got, pre);
        }
    }

    /// Listener answering `answer` (or, with `None`, closing like a build before protocol 2).
    async fn listener(answer: Option<&'static [u8; 4]>) -> std::net::SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut pre = [0u8; 4];
            s.read_exact(&mut pre).await.unwrap();
            if let Some(a) = answer {
                s.write_all(a).await.unwrap();
            }
            // Anything the dialer sends after its preamble would be seen here.
            let mut rest = Vec::new();
            let _ = timeout(Duration::from_millis(200), s.read_to_end(&mut rest)).await;
            assert!(rest.is_empty(), "the dialer sent more before the answer");
        });
        addr
    }

    #[tokio::test]
    async fn a_v2_dialer_reports_a_version_error_against_an_old_or_other_listener() {
        for answer in [None, Some(PREAMBLE_REFUSED), Some(b"LPS1"), Some(b"HTTP")] {
            let mut s = TcpStream::connect(listener(answer).await).await.unwrap();
            let err = dial_preamble(&mut s, PREAMBLE_SYNC).await.unwrap_err();
            assert!(
                matches!(&err, SyncError::Version(m) if m.contains("different LocalPass version")),
                "{answer:?}: {err:?}"
            );
        }
        let mut s = TcpStream::connect(listener(Some(PREAMBLE_BUSY)).await)
            .await
            .unwrap();
        let err = dial_preamble(&mut s, PREAMBLE_SYNC).await.unwrap_err();
        assert!(matches!(err, SyncError::Protocol(_)), "{err:?}");
        let mut s = TcpStream::connect(listener(Some(PREAMBLE_PAIR)).await)
            .await
            .unwrap();
        dial_preamble(&mut s, PREAMBLE_PAIR).await.unwrap();
    }

    #[test]
    fn the_prologue_binds_protocol_vault_and_format() {
        let v = VaultId::random().unwrap();
        let p2 = sync_prologue(&v, OpVersion::V2);
        assert!(p2.starts_with(b"localpass/sync/2\0"));
        assert_ne!(p2, sync_prologue(&v, OpVersion::V1));
        assert_ne!(
            p2,
            sync_prologue(&VaultId::random().unwrap(), OpVersion::V2)
        );
    }
}
