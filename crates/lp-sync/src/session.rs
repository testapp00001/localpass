//! One sync exchange between two vault members (protocol 2).
//!
//! ```text
//! initiator                          responder
//!   Auth{proto, format, proof} ──────►  verify peer (or Error, close)
//!   verify peer  ◄─────────────────── Auth{proto, format, proof}
//!   State{clock, vv, listen, hints} ─►
//!                ◄─────────────────── State{clock, vv, listen, hints}
//!   Ops* + Done (what B lacks) ──────►  ingest
//!   ingest      ◄─────────────────── Ops* + Done (what A lacks)
//! ```
//!
//! Neither side sends its version vector, addresses, hints, clock or any op before it has
//! verified the other side's membership proof against the Noise static key of this session.

use std::time::Duration;

use lp_core::crypto::Key32;
use lp_core::hlc::now_ms;
use lp_core::ids::{DeviceId, NoisePublicKey, OpRef};
use lp_core::op::SignedOp;
use lp_store::VersionVector;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;

use crate::channel::SecureChannel;
use crate::protocol::{
    AddrHint, Auth, ERR_VERSION, MAX_HINTS, MAX_OPS_PER_SESSION, PROTO_VERSION, State, SyncMsg,
    VERSION_MISMATCH, batches, sync_prologue,
};
use crate::replica::Replica;
use crate::{Result, SyncError};

pub const SESSION_TIMEOUT: Duration = Duration::from_secs(60);

pub struct SessionParams<'a> {
    pub replica: &'a Replica,
    pub noise_secret: &'a Key32,
    pub nk: &'a Key32,
    pub listen: Vec<String>,
    pub hints: Vec<AddrHint>,
}

#[derive(Debug, Default)]
pub struct SessionOutcome {
    pub peer: Option<DeviceId>,
    pub received: usize,
    pub sent: usize,
    pub roster_changed: bool,
    pub forks: Vec<OpRef>,
    pub peer_listen: Vec<String>,
    pub peer_hints: Vec<AddrHint>,
    /// Peer clock minus ours, in milliseconds.
    pub clock_skew_ms: i64,
}

pub async fn run_initiator<S>(stream: S, p: &SessionParams<'_>) -> Result<SessionOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    timeout(SESSION_TIMEOUT, initiator(stream, p)).await?
}

pub async fn run_responder<S>(stream: S, p: &SessionParams<'_>) -> Result<SessionOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    timeout(SESSION_TIMEOUT, responder(stream, p)).await?
}

fn prologue(p: &SessionParams<'_>) -> Vec<u8> {
    sync_prologue(&p.replica.vault_id(), p.replica.op_version())
}

async fn initiator<S>(stream: S, p: &SessionParams<'_>) -> Result<SessionOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut ch = SecureChannel::initiate(stream, p.noise_secret, p.nk, &prologue(p)).await?;
    // 1. Our proof only.
    ch.send(&SyncMsg::Auth(auth(p)?)).await?;
    // 2. The responder's proof, verified before anything else leaves this device.
    let peer = verify_or_refuse(&mut ch, p).await?;
    // 3. State, ours first.
    ch.send(&SyncMsg::State(state(p)?)).await?;
    let peer_state = expect_state(ch.recv().await?)?;
    let mut out = outcome(peer, &peer_state);
    // 4. Ops.
    out.sent = send_ops(&mut ch, p.replica.ops_missing_for(&vv_of(&peer_state))?).await?;
    receive_ops(&mut ch, p.replica, &mut out).await?;
    Ok(out)
}

async fn responder<S>(stream: S, p: &SessionParams<'_>) -> Result<SessionOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut ch = SecureChannel::respond(stream, p.noise_secret, p.nk, &prologue(p)).await?;
    // 1. The initiator's proof, verified before we send anything.
    let peer = verify_or_refuse(&mut ch, p).await?;
    // 2. Our proof.
    ch.send(&SyncMsg::Auth(auth(p)?)).await?;
    // 3. State, the initiator's first.
    let peer_state = expect_state(ch.recv().await?)?;
    ch.send(&SyncMsg::State(state(p)?)).await?;
    let mut out = outcome(peer, &peer_state);
    // 4. Ops.
    receive_ops(&mut ch, p.replica, &mut out).await?;
    // Ops just received have seq ≤ the initiator's vector, so they aren't echoed back.
    out.sent = send_ops(&mut ch, p.replica.ops_missing_for(&vv_of(&peer_state))?).await?;
    Ok(out)
}

fn auth(p: &SessionParams<'_>) -> Result<Auth> {
    Ok(Auth {
        proto: PROTO_VERSION,
        format: p.replica.op_version().to_u8(),
        proof: p.replica.membership_proof()?,
    })
}

fn state(p: &SessionParams<'_>) -> Result<State> {
    Ok(State {
        now_ms: now_ms(),
        vv: p.replica.version_vector()?.into_iter().collect(),
        listen: p.listen.clone(),
        hints: p.hints.iter().take(MAX_HINTS).cloned().collect(),
    })
}

/// Receives the peer's `Auth` and verifies it. On failure the peer gets an `Error` (its only
/// answer) and the session ends.
async fn verify_or_refuse<S>(ch: &mut SecureChannel<S>, p: &SessionParams<'_>) -> Result<DeviceId>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let res = match ch.recv::<SyncMsg>().await? {
        SyncMsg::Auth(a) => verify(p, ch.remote_static(), &a),
        SyncMsg::Error { code, message } => return Err(remote_error(&code, message)),
        _ => Err(SyncError::Protocol(
            "expected the peer's membership proof first".into(),
        )),
    };
    if let Err(e) = &res {
        let _ = ch.send(&error_msg(e)).await;
    }
    res
}

fn expect_state(msg: SyncMsg) -> Result<State> {
    match msg {
        SyncMsg::State(s) => Ok(s),
        SyncMsg::Error { code, message } => Err(remote_error(&code, message)),
        _ => Err(SyncError::Protocol("expected state".into())),
    }
}

fn remote_error(code: &str, message: String) -> SyncError {
    if code == ERR_VERSION {
        SyncError::Version(VERSION_MISMATCH.into())
    } else {
        SyncError::Remote(message)
    }
}

fn verify(p: &SessionParams<'_>, remote: NoisePublicKey, a: &Auth) -> Result<DeviceId> {
    if a.proto != PROTO_VERSION {
        return Err(SyncError::Version(format!(
            "{VERSION_MISMATCH} (peer protocol {}, ours {PROTO_VERSION})",
            a.proto
        )));
    }
    let ours = p.replica.op_version().to_u8();
    if a.format != ours {
        return Err(SyncError::Version(format!(
            "{VERSION_MISMATCH} (peer vault format {}, ours {ours})",
            a.format
        )));
    }
    let peer = p.replica.verify_peer(&remote, &a.proof)?;
    if peer == p.replica.me() {
        return Err(SyncError::Protocol("connected to ourselves".into()));
    }
    Ok(peer)
}

fn error_msg(e: &SyncError) -> SyncMsg {
    let code = match e {
        SyncError::NotMember => "not_member",
        SyncError::Revoked => "revoked",
        SyncError::Version(_) => ERR_VERSION,
        _ => "error",
    };
    SyncMsg::Error {
        code: code.into(),
        message: e.to_string(),
    }
}

fn vv_of(s: &State) -> VersionVector {
    s.vv.iter().copied().collect()
}

fn outcome(peer: DeviceId, s: &State) -> SessionOutcome {
    SessionOutcome {
        peer: Some(peer),
        peer_listen: s.listen.clone(),
        peer_hints: s.hints.iter().take(MAX_HINTS).cloned().collect(),
        clock_skew_ms: s.now_ms as i64 - now_ms() as i64,
        ..Default::default()
    }
}

async fn send_ops<S>(ch: &mut SecureChannel<S>, ops: Vec<SignedOp>) -> Result<usize>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let n = ops.len();
    for batch in batches(ops) {
        ch.send(&SyncMsg::Ops { ops: batch }).await?;
    }
    ch.send(&SyncMsg::Done).await?;
    Ok(n)
}

async fn receive_ops<S>(
    ch: &mut SecureChannel<S>,
    replica: &Replica,
    out: &mut SessionOutcome,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut staged = Vec::new();
    let mut total = 0usize;
    loop {
        match ch.recv::<SyncMsg>().await? {
            SyncMsg::Ops { ops } => {
                total += ops.len();
                if total > MAX_OPS_PER_SESSION {
                    return Err(SyncError::Protocol("peer sent too many ops".into()));
                }
                let report = replica.ingest(ops, &mut staged)?;
                out.received += report.accepted.len();
                out.roster_changed |= report.roster_changed;
                out.forks.extend(report.forks);
            }
            SyncMsg::Done => return Ok(()),
            SyncMsg::Error { code, message } => return Err(remote_error(&code, message)),
            SyncMsg::Auth(_) | SyncMsg::State(_) => {
                return Err(SyncError::Protocol("unexpected handshake message".into()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lp_core::crypto::{NoiseKeypair, SigningKey};
    use lp_core::ids::VaultId;
    use lp_core::model::{DeviceKeys, RosterOp};
    use lp_core::op::{OpVersion, create_versioned_roster_op};
    use lp_store::Store;
    use serde::de::IgnoredAny;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::DuplexStream;

    struct Dev {
        sk: SigningKey,
        noise: NoiseKeypair,
    }

    impl Dev {
        fn new() -> Self {
            Self {
                sk: SigningKey::generate().unwrap(),
                noise: NoiseKeypair::generate().unwrap(),
            }
        }
        fn keys(&self, v: &VaultId) -> DeviceKeys {
            DeviceKeys::new(&self.sk, v, self.noise.public())
        }
    }

    /// A format 2 vault: A made it and added B; A also holds an op B lacks (`DeviceAdded` D).
    /// C holds the network key (the Noise PSK) but is no member.
    struct Fixture {
        v: VaultId,
        nk: Key32,
        a: Dev,
        b: Dev,
        c: Dev,
        a_ops: Vec<SignedOp>,
        b_ops: Vec<SignedOp>,
    }

    impl Fixture {
        fn new() -> Self {
            let v = VaultId::random().unwrap();
            let (a, b, c, d) = (Dev::new(), Dev::new(), Dev::new(), Dev::new());
            let roster = |seq, op: &RosterOp| {
                create_versioned_roster_op(OpVersion::V2, v, &a.sk, seq, op).unwrap()
            };
            let genesis = roster(
                1,
                &RosterOp::Genesis {
                    vault_id: v,
                    keys: a.keys(&v),
                    created_ms: 0,
                },
            );
            let add = |seq, dev: &Dev| {
                roster(
                    seq,
                    &RosterOp::DeviceAdded {
                        keys: dev.keys(&v),
                        added_ms: 0,
                    },
                )
            };
            let (add_b, add_d) = (add(2, &b), add(3, &d));
            Self {
                v,
                nk: Key32::random().unwrap(),
                a_ops: vec![genesis.clone(), add_b.clone(), add_d],
                b_ops: vec![genesis, add_b],
                a,
                b,
                c,
            }
        }

        fn replica(&self, ops: &[SignedOp], me: &Dev) -> Replica {
            let mut store = Store::open_in_memory().unwrap();
            store.append_batch(ops, 0).unwrap();
            Replica::open(
                Arc::new(Mutex::new(store)),
                self.v,
                self.a.sk.device_id(),
                me.sk.device_id(),
                OpVersion::V2,
            )
            .unwrap()
        }

        fn prologue(&self) -> Vec<u8> {
            sync_prologue(&self.v, OpVersion::V2)
        }
    }

    fn params<'a>(r: &'a Replica, me: &'a Dev, nk: &'a Key32) -> SessionParams<'a> {
        SessionParams {
            replica: r,
            noise_secret: me.noise.secret(),
            nk,
            listen: vec!["192.168.7.7:47821".into()],
            hints: vec![AddrHint {
                device: SigningKey::generate().unwrap().device_id(),
                addrs: vec!["192.168.7.8:47821".into()],
                seen_ms: 1,
            }],
        }
    }

    fn state_msg() -> SyncMsg {
        SyncMsg::State(State {
            now_ms: now_ms(),
            vv: vec![],
            listen: vec!["192.168.66.66:47821".into()],
            hints: vec![],
        })
    }

    /// Everything the other side still sends, until it closes.
    async fn drain(ch: &mut SecureChannel<DuplexStream>) -> Vec<SyncMsg> {
        let mut got = Vec::new();
        while let Ok(m) = ch.recv_within::<SyncMsg>(Duration::from_secs(2)).await {
            got.push(m);
        }
        got
    }

    fn only_an_error(got: &[SyncMsg], want_code: &str) {
        assert_eq!(got.len(), 1, "{got:?}");
        match &got[0] {
            SyncMsg::Error { code, .. } => assert_eq!(code, want_code),
            other => panic!("expected only an error, got {other:?}"),
        }
    }

    /// The first application message of the initiator is `Auth` with nothing but protocol,
    /// format and proof; a responder that fails verification gets an `Error` and nothing else.
    #[tokio::test]
    async fn the_initiator_sends_only_auth_and_nothing_more_to_an_unverified_responder() {
        let f = Fixture::new();
        let ra = f.replica(&f.a_ops, &f.a);
        let pa = params(&ra, &f.a, &f.nk);
        let (x, y) = tokio::io::duplex(1 << 16);
        let fake = async {
            let mut ch = SecureChannel::respond(y, f.c.noise.secret(), &f.nk, &f.prologue())
                .await
                .unwrap();
            let first: BTreeMap<String, IgnoredAny> = ch.recv().await.unwrap();
            let keys: Vec<&str> = first.keys().map(String::as_str).collect();
            assert_eq!(keys, ["format", "proof", "proto", "t"]);
            // C replays B's genuine proof, but the session key is C's.
            let stolen = f.replica(&f.b_ops, &f.b).membership_proof().unwrap();
            ch.send(&SyncMsg::Auth(Auth {
                proto: PROTO_VERSION,
                format: 2,
                proof: stolen,
            }))
            .await
            .unwrap();
            // Pushing state anyway changes nothing.
            let _ = ch.send(&state_msg()).await;
            drain(&mut ch).await
        };
        let (res, got) = tokio::join!(run_initiator(x, &pa), fake);
        assert!(matches!(res, Err(SyncError::NotMember)), "{res:?}");
        only_an_error(&got, "not_member");
    }

    /// A responder that skips `Auth` and starts with `State` is refused the same way.
    #[tokio::test]
    async fn the_initiator_refuses_a_responder_that_skips_auth() {
        let f = Fixture::new();
        let ra = f.replica(&f.a_ops, &f.a);
        let pa = params(&ra, &f.a, &f.nk);
        let (x, y) = tokio::io::duplex(1 << 16);
        let fake = async {
            let mut ch = SecureChannel::respond(y, f.c.noise.secret(), &f.nk, &f.prologue())
                .await
                .unwrap();
            let _: SyncMsg = ch.recv().await.unwrap();
            ch.send(&state_msg()).await.unwrap();
            drain(&mut ch).await
        };
        let (res, got) = tokio::join!(run_initiator(x, &pa), fake);
        assert!(matches!(res, Err(SyncError::Protocol(_))), "{res:?}");
        only_an_error(&got, "error");
    }

    /// Symmetric: a responder sends nothing but an `Error` to an initiator that fails
    /// verification or skips `Auth`, and records nothing it pushed.
    #[tokio::test]
    async fn the_responder_sends_nothing_but_an_error_to_an_unverified_initiator() {
        let f = Fixture::new();
        let ra = f.replica(&f.a_ops, &f.a);
        let pa = params(&ra, &f.a, &f.nk);
        let stolen = f.replica(&f.b_ops, &f.b).membership_proof().unwrap();
        for skip_auth in [false, true] {
            let (x, y) = tokio::io::duplex(1 << 16);
            let fake = async {
                let mut ch = SecureChannel::initiate(x, f.c.noise.secret(), &f.nk, &f.prologue())
                    .await
                    .unwrap();
                if !skip_auth {
                    ch.send(&SyncMsg::Auth(Auth {
                        proto: PROTO_VERSION,
                        format: 2,
                        proof: stolen.clone(),
                    }))
                    .await
                    .unwrap();
                }
                let _ = ch.send(&state_msg()).await;
                drain(&mut ch).await
            };
            let (res, got) = tokio::join!(run_responder(y, &pa), fake);
            if skip_auth {
                assert!(matches!(res, Err(SyncError::Protocol(_))), "{res:?}");
                only_an_error(&got, "error");
            } else {
                assert!(matches!(res, Err(SyncError::NotMember)), "{res:?}");
                only_an_error(&got, "not_member");
            }
        }
    }

    /// A protocol or vault-format mismatch inside `Auth` is an explicit version error on the
    /// side that sees it, and the other side is told with the `version` code.
    #[tokio::test]
    async fn a_version_or_format_mismatch_inside_auth_is_explicit() {
        let f = Fixture::new();
        let ra = f.replica(&f.a_ops, &f.a);
        let pa = params(&ra, &f.a, &f.nk);
        let proof = f.replica(&f.b_ops, &f.b).membership_proof().unwrap();
        for (proto, format) in [(1, 2), (3, 2), (PROTO_VERSION, 1), (PROTO_VERSION, 3)] {
            let bad = Auth {
                proto,
                format,
                proof: proof.clone(),
            };
            // Seen by the responder.
            let (x, y) = tokio::io::duplex(1 << 16);
            let fake = async {
                let mut ch = SecureChannel::initiate(x, f.b.noise.secret(), &f.nk, &f.prologue())
                    .await
                    .unwrap();
                ch.send(&SyncMsg::Auth(bad.clone())).await.unwrap();
                drain(&mut ch).await
            };
            let (res, got) = tokio::join!(run_responder(y, &pa), fake);
            assert!(
                matches!(&res, Err(SyncError::Version(m)) if m.contains("different LocalPass version")),
                "{res:?}"
            );
            only_an_error(&got, ERR_VERSION);

            // Seen by the initiator.
            let (x, y) = tokio::io::duplex(1 << 16);
            let fake = async {
                let mut ch = SecureChannel::respond(y, f.b.noise.secret(), &f.nk, &f.prologue())
                    .await
                    .unwrap();
                let _: SyncMsg = ch.recv().await.unwrap();
                ch.send(&SyncMsg::Auth(bad.clone())).await.unwrap();
                drain(&mut ch).await
            };
            let (res, got) = tokio::join!(run_initiator(x, &pa), fake);
            assert!(matches!(res, Err(SyncError::Version(_))), "{res:?}");
            only_an_error(&got, ERR_VERSION);
        }
        // The side told with the `version` code surfaces it as a version error too.
        let (x, y) = tokio::io::duplex(1 << 16);
        let fake = async {
            let mut ch = SecureChannel::respond(y, f.b.noise.secret(), &f.nk, &f.prologue())
                .await
                .unwrap();
            let _: SyncMsg = ch.recv().await.unwrap();
            ch.send(&SyncMsg::Error {
                code: ERR_VERSION.into(),
                message: "x".into(),
            })
            .await
            .unwrap();
        };
        let (res, ()) = tokio::join!(run_initiator(x, &pa), fake);
        assert!(
            matches!(&res, Err(SyncError::Version(m)) if m.contains("different LocalPass version")),
            "{res:?}"
        );
    }

    /// Two members authenticate each other, then exchange state and ops as before.
    #[tokio::test]
    async fn members_authenticate_then_exchange_state_and_ops() {
        let f = Fixture::new();
        let (ra, rb) = (f.replica(&f.a_ops, &f.a), f.replica(&f.b_ops, &f.b));
        let (x, y) = tokio::io::duplex(1 << 16);
        let (pa, pb) = (params(&ra, &f.a, &f.nk), params(&rb, &f.b, &f.nk));
        let (oa, ob) = tokio::join!(run_initiator(x, &pa), run_responder(y, &pb));
        let (oa, ob) = (oa.unwrap(), ob.unwrap());
        assert_eq!(oa.peer, Some(f.b.sk.device_id()));
        assert_eq!(ob.peer, Some(f.a.sk.device_id()));
        assert_eq!((oa.sent, ob.received), (1, 1));
        assert_eq!((ob.sent, oa.received), (0, 0));
        assert!(ob.roster_changed);
        assert_eq!(oa.peer_listen, pb.listen);
        assert_eq!(ob.peer_hints.len(), 1);
        assert!(oa.clock_skew_ms.abs() < 60_000);
        assert_eq!(ra.version_vector().unwrap(), rb.version_vector().unwrap());
    }

    /// A device of the vault that uses another Noise prologue (another protocol, vault or
    /// format) never gets past the Noise handshake.
    #[tokio::test]
    async fn another_format_in_the_prologue_fails_the_handshake() {
        let f = Fixture::new();
        let ra = f.replica(&f.a_ops, &f.a);
        let pa = params(&ra, &f.a, &f.nk);
        let (x, y) = tokio::io::duplex(1 << 16);
        let fake = async {
            SecureChannel::initiate(
                x,
                f.b.noise.secret(),
                &f.nk,
                &sync_prologue(&f.v, OpVersion::V1),
            )
            .await
            .is_err()
        };
        let (res, failed) = tokio::join!(run_responder(y, &pa), fake);
        assert!(res.is_err() && failed);
    }
}
