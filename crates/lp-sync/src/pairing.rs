//! Adding a device with a short code (pairing protocol 2, preamble `LPP2`).
//!
//! 0. Joiner → `LPP2`; inviter → `LPP2` (see [`crate::protocol::dial_preamble`]).
//!    Joiner → its vault format (one byte) and SPAKE2 message A. An inviter whose vault has
//!    another format answers [`FORMAT_REFUSAL`] and closes; this is not a wrong code.
//! 1. SPAKE2 on the 8-digit code (an eavesdropper or impostor gets one online guess per
//!    attempt; nothing to brute-force offline); the vault format is part of the password
//!    context and of the confirmed transcript. Key confirmation: joiner first; the inviter
//!    checks it and only then confirms; the joiner checks that before anything else.
//! 2. `Noise_XXpsk0` keyed by the SPAKE2 output (prologue: protocol, format, transcript hash):
//!    both static keys are proven.
//! 3. Inviter → `Offer{vault_id}` (the joiner binds its keys to it; nothing else about the
//!    vault); joiner → `Request{keys, name, platform, signature over the handshake hash}`; the
//!    inviter's user approves; inviter → `Accept{genesis, proof, VK, NK, inviter, addrs}`;
//!    joiner → `Done`.
//!
//! Nothing about the vault is sent before both key confirmations succeeded, and nothing but
//! the vault id before the inviter's user approved.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use lp_core::crypto::{self, Key32, NoiseKeypair, SigningKey, hkdf_sha256, hmac_sha256, sha256};
use lp_core::ids::{DeviceId, NoisePublicKey, Sig64, VaultId};
use lp_core::model::{DeviceKeys, RosterOp};
use lp_core::op::{OpClass, OpVersion, SignedOp};
use lp_core::roster::{RosterRecord, RosterView};
use serde::{Deserialize, Serialize};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use zeroize::{Zeroize, Zeroizing};

use crate::channel::SecureChannel;
use crate::discovery::{Discovery, DiscoveryEvent, PAIR_SERVICE};
use crate::framing::{read_frame, write_frame};
use crate::netutil::is_local_ip;
use crate::protocol::{MAX_PROOF_OPS, PREAMBLE_PAIR, dial_preamble};
use crate::{Result, SyncError};

pub const CODE_DIGITS: usize = 8;
pub const MAX_FAILED_ATTEMPTS: u32 = 3;
pub const INVITE_TTL: Duration = Duration::from_secs(300);
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(180);
const STEP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_DISCOVERED_INVITE_ADDRS: usize = 16;

const PAIR_PROLOGUE: &[u8] = b"localpass/pair/2\0";
const JOIN_SIG_DOMAIN: &[u8] = b"lp/pair/join/v2\0";
const CONFIRM_DOMAIN: &[u8] = b"lp/pair/confirm/v2\0";
const PSK_INFO: &[u8] = b"lp/pair/psk/v2";
/// Inviter's answer (instead of SPAKE2 message B) when the joiner's vault format differs from
/// its own; followed by the inviter's format byte. A SPAKE2 message is 33 bytes and never
/// starts with this.
pub const FORMAT_REFUSAL: &[u8] = b"lp/pair/format\0";
const FORMAT_MISMATCH: &str =
    "the other device's vault uses a different format; update LocalPass on both devices";
const ID_JOINER: &[u8] = b"lp-joiner";
const ID_INVITER: &[u8] = b"lp-inviter";

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Random 8-digit code, e.g. `"40719325"`.
pub fn generate_code() -> Result<String> {
    let mut code = String::with_capacity(CODE_DIGITS);
    for _ in 0..CODE_DIGITS {
        code.push(char::from(b'0' + crypto::random_below(10)? as u8));
    }
    Ok(code)
}

/// Accepts "4071-9325", "4071 9325", … Returns `None` unless exactly 8 digits.
pub fn normalize_code(input: &str) -> Option<String> {
    let digits: String = input.chars().filter(|c| c.is_ascii_digit()).collect();
    (digits.len() == CODE_DIGITS
        && input
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c.is_whitespace()))
    .then_some(digits)
}

pub fn format_code(code: &str) -> String {
    if code.len() == CODE_DIGITS {
        format!("{}-{}", &code[..4], &code[4..])
    } else {
        code.to_string()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JoinRequest {
    pub keys: DeviceKeys,
    pub name: String,
    pub platform: String,
    /// Joiner's signature over the Noise handshake hash.
    pub session_sig: Sig64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct JoinAccept {
    pub vault_id: VaultId,
    pub genesis: SignedOp,
    /// Roster ops from genesis through the joiner's `DeviceAdded`.
    pub proof: Vec<SignedOp>,
    #[serde(with = "serde_bytes")]
    pub vk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub nk: Vec<u8>,
    pub inviter: DeviceId,
    pub inviter_addrs: Vec<String>,
}

impl Drop for JoinAccept {
    fn drop(&mut self) {
        self.vk.zeroize();
        self.nk.zeroize();
    }
}

impl fmt::Debug for JoinAccept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinAccept")
            .field("vault_id", &self.vault_id)
            .field("inviter", &self.inviter)
            .field("proof_len", &self.proof.len())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "t")]
enum PairMsg {
    /// Only the vault id, which the joiner's keys are bound to. The inviter's identity comes
    /// with `Accept` and is checked against this session's Noise key.
    #[serde(rename = "offer")]
    Offer { vault_id: VaultId },
    #[serde(rename = "request")]
    Request(Box<JoinRequest>),
    #[serde(rename = "accept")]
    Accept(Box<JoinAccept>),
    #[serde(rename = "reject")]
    Reject { reason: String },
    #[serde(rename = "done")]
    Done,
}

/// Engine hooks for the inviting side.
pub trait InviteHandler: Send + Sync {
    /// Ask the user. On approval, author `DeviceAdded` and return the payload;
    /// `Ok(None)` means the user declined.
    fn approve(
        &self,
        request: JoinRequest,
    ) -> BoxFuture<std::result::Result<Option<JoinAccept>, String>>;
}

/// Everything the inviter's listener needs for one pairing attempt.
pub struct InviterParams<'a> {
    pub code: &'a str,
    pub vault_id: VaultId,
    pub me: DeviceId,
    pub noise_secret: &'a Key32,
    pub handler: &'a dyn InviteHandler,
    /// Op version (vault format) of this vault; a joiner of another format is refused.
    pub version: OpVersion,
}

fn spake_password(version: OpVersion, code: &str) -> Password {
    Password::new(format!("lp-pair-v2:{}:{code}", version.to_u8()).as_bytes())
}

fn confirm(key: &[u8], role: &[u8], transcript: &[u8]) -> [u8; 32] {
    hmac_sha256(key, &[CONFIRM_DOMAIN, role, transcript])
}

/// Format byte, SPAKE2 message A, SPAKE2 message B.
fn transcript(version: OpVersion, msg_a: &[u8], msg_b: &[u8]) -> Vec<u8> {
    [&[version.to_u8()][..], msg_a, msg_b].concat()
}

fn pair_prologue(version: OpVersion, transcript: &[u8]) -> Vec<u8> {
    let mut p = PAIR_PROLOGUE.to_vec();
    p.push(version.to_u8());
    p.extend_from_slice(&sha256(transcript));
    p
}

/// Joining side. `stream` must already have had its `LPP2` preamble answered. `version` is the
/// op version of the vault this device can join: an inviter of another version refuses before
/// the code is tried, and one whose genesis and proof have another version is refused (its
/// ops are never reinterpreted).
pub async fn run_joiner<S>(
    mut stream: S,
    code: &str,
    sk: &SigningKey,
    noise: &NoiseKeypair,
    name: &str,
    platform: &str,
    version: OpVersion,
) -> Result<JoinAccept>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // 0. Format, then 1. SPAKE2 + confirmation.
    let (state, msg_a) = Spake2::<Ed25519Group>::start_a(
        &spake_password(version, code),
        &Identity::new(ID_JOINER),
        &Identity::new(ID_INVITER),
    );
    write_frame(&mut stream, &[version.to_u8()]).await?;
    write_frame(&mut stream, &msg_a).await?;
    let mut msg_b = Vec::new();
    timeout(STEP_TIMEOUT, read_frame(&mut stream, &mut msg_b)).await??;
    if let Some(theirs) = msg_b.strip_prefix(FORMAT_REFUSAL) {
        return Err(SyncError::Pairing(format!(
            "{FORMAT_MISMATCH} (theirs {}, ours {})",
            theirs.first().copied().unwrap_or(0),
            version.to_u8()
        )));
    }
    let key = Zeroizing::new(
        state
            .finish(&msg_b)
            .map_err(|e| SyncError::Pairing(e.to_string()))?,
    );
    let transcript = transcript(version, &msg_a, &msg_b);
    write_frame(&mut stream, &confirm(&key, b"joiner", &transcript)).await?;
    let mut theirs = Vec::new();
    // The inviter closes the connection instead of confirming when the code is wrong.
    if timeout(STEP_TIMEOUT, read_frame(&mut stream, &mut theirs))
        .await
        .is_err()
        || !crypto::ct_eq(&theirs, &confirm(&key, b"inviter", &transcript))
    {
        return Err(SyncError::WrongCode);
    }

    // 2. Noise keyed by the SPAKE2 output.
    let psk = hkdf_sha256(&key[..], &transcript, PSK_INFO);
    let prologue = pair_prologue(version, &transcript);
    let mut ch = SecureChannel::initiate(stream, noise.secret(), &psk, &prologue).await?;

    // 3. Offer → Request → Accept → Done.
    let vault_id = match ch.recv().await? {
        PairMsg::Offer { vault_id } => vault_id,
        _ => return Err(SyncError::Protocol("expected offer".into())),
    };
    let inviter_noise = ch.remote_static();
    let request = JoinRequest {
        keys: DeviceKeys::new(sk, &vault_id, noise.public()),
        name: name.to_string(),
        platform: platform.to_string(),
        session_sig: sk.sign(JOIN_SIG_DOMAIN, ch.handshake_hash()),
    };
    ch.send(&PairMsg::Request(Box::new(request))).await?;
    let accept = match ch.recv_within(APPROVAL_TIMEOUT + STEP_TIMEOUT).await? {
        PairMsg::Accept(a) => *a,
        PairMsg::Reject { reason } => {
            return Err(SyncError::Pairing(format!(
                "the other device declined: {reason}"
            )));
        }
        _ => return Err(SyncError::Protocol("expected accept".into())),
    };
    if let Err(e) = validate_accept(&accept, vault_id, inviter_noise, &sk.device_id(), version) {
        let _ = ch
            .send(&PairMsg::Reject {
                reason: e.to_string(),
            })
            .await;
        return Err(e);
    }
    ch.send(&PairMsg::Done).await?;
    Ok(accept)
}

/// Connects to the first reachable inviter address and runs the joining side.
pub async fn join_via(
    addrs: &[SocketAddr],
    code: &str,
    sk: &SigningKey,
    noise: &NoiseKeypair,
    name: &str,
    platform: &str,
    version: OpVersion,
) -> Result<JoinAccept> {
    let mut last = SyncError::Pairing("no address for the other device".into());
    for addr in addrs {
        // The invite comes from a QR code or pasted text, which anyone can write: like every other
        // connection LocalPass makes, this one stays on the local network.
        if !is_local_ip(&addr.ip()) {
            last = SyncError::Pairing("that address is not on the local network".into());
            continue;
        }
        match timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
            Ok(Ok(mut stream)) => {
                let _ = stream.set_nodelay(true);
                // A version mismatch is reported as such before any code is tried.
                dial_preamble(&mut stream, PREAMBLE_PAIR).await?;
                return run_joiner(stream, code, sk, noise, name, platform, version).await;
            }
            Ok(Err(e)) => last = e.into(),
            Err(_) => last = SyncError::Timeout,
        }
    }
    Err(last)
}

/// Looks for open invites on the local network. Returns shortly after the
/// first one is found, or empty after `wait`.
pub async fn discover_inviters(wait: Duration) -> Result<Vec<SocketAddr>> {
    let discovery = Discovery::start()?;
    let mut rx = discovery.browse(PAIR_SERVICE)?;
    let mut found: Vec<SocketAddr> = Vec::new();
    let mut deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(DiscoveryEvent::Found(f))) => {
                for a in f.addrs {
                    if !found.contains(&a) {
                        found.push(a);
                        if found.len() == MAX_DISCOVERED_INVITE_ADDRS {
                            return Ok(found);
                        }
                    }
                }
                if !found.is_empty() {
                    deadline =
                        deadline.min(tokio::time::Instant::now() + Duration::from_millis(500));
                }
            }
            Ok(Some(DiscoveryEvent::Removed(_))) => {}
            Ok(None) | Err(_) => break,
        }
    }
    Ok(found)
}

fn validate_accept(
    a: &JoinAccept,
    vault_id: VaultId,
    inviter_noise: NoisePublicKey,
    me: &DeviceId,
    version: OpVersion,
) -> Result<()> {
    if a.vault_id != vault_id || a.vk.len() != 32 || a.nk.len() != 32 {
        return Err(SyncError::Pairing("inconsistent join data".into()));
    }
    if a.proof.len() >= MAX_PROOF_OPS {
        return Err(SyncError::Pairing("membership proof too long".into()));
    }
    if std::iter::once(&a.genesis)
        .chain(a.proof.iter())
        .any(|op| op.version() != version)
    {
        return Err(SyncError::Pairing(FORMAT_MISMATCH.into()));
    }
    let g = &a.genesis;
    if g.seq() != 1 || g.class() != OpClass::Roster || g.header().vault_id != vault_id {
        return Err(SyncError::Pairing("bad genesis op".into()));
    }
    let mut records = Vec::new();
    let mut seen = BTreeMap::new();
    for op in std::iter::once(g).chain(a.proof.iter()) {
        if op.header().vault_id != vault_id || op.class() != OpClass::Roster {
            return Err(SyncError::Pairing("bad proof op".into()));
        }
        op.verify_signature()
            .map_err(|_| SyncError::Pairing("bad proof signature".into()))?;
        if let Some(header) = seen.insert(op.op_ref(), op.header_bytes()) {
            if header != op.header_bytes() {
                return Err(SyncError::Pairing("contradictory membership proof".into()));
            }
            continue;
        }
        let decoded = op
            .decode_roster()
            .map_err(|_| SyncError::Pairing("bad proof op".into()))?;
        records.push(RosterRecord {
            author: op.author(),
            seq: op.seq(),
            op: decoded,
        });
    }
    match &records[0].op {
        RosterOp::Genesis {
            vault_id: v, keys, ..
        } if *v == vault_id && keys.sign_pk == g.author() => {}
        _ => return Err(SyncError::Pairing("bad genesis op".into())),
    }
    let view = RosterView::compute_for(version, vault_id, g.author(), &records)
        .ok_or_else(|| SyncError::Pairing("bad genesis op".into()))?;
    if !view.is_active(me) {
        return Err(SyncError::Pairing(
            "proof does not admit this device".into(),
        ));
    }
    // The inviter named in `Accept` is the active member behind this session's Noise key.
    match view.by_noise_key(&inviter_noise) {
        Some((id, _)) if id == a.inviter && view.is_active(&id) => Ok(()),
        _ => Err(SyncError::Pairing(
            "the inviting device is not a member of the vault it offered".into(),
        )),
    }
}

/// Why an inviter-side attempt ended without a new device.
#[derive(Debug)]
pub enum InviteFailure {
    WrongCode,
    Declined,
    Other(SyncError),
}

impl From<SyncError> for InviteFailure {
    fn from(e: SyncError) -> Self {
        InviteFailure::Other(e)
    }
}

impl From<std::io::Error> for InviteFailure {
    fn from(e: std::io::Error) -> Self {
        InviteFailure::Other(e.into())
    }
}

/// Inviting side. `stream` has already delivered the `LPP2` preamble and had it answered.
pub async fn run_inviter<S>(
    mut stream: S,
    p: &InviterParams<'_>,
) -> std::result::Result<DeviceId, InviteFailure>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut format = Vec::new();
    timeout(STEP_TIMEOUT, read_frame(&mut stream, &mut format))
        .await
        .map_err(SyncError::from)??;
    let mut msg_a = Vec::new();
    timeout(STEP_TIMEOUT, read_frame(&mut stream, &mut msg_a))
        .await
        .map_err(SyncError::from)??;
    if format.len() != 1 {
        return Err(SyncError::Protocol("bad pairing format frame".into()).into());
    }
    if format[0] != p.version.to_u8() {
        // Before the code is tried, so this is not a wrong code; nothing else is said.
        let refusal = [FORMAT_REFUSAL, &[p.version.to_u8()]].concat();
        let _ = write_frame(&mut stream, &refusal).await;
        return Err(SyncError::Pairing(format!(
            "{FORMAT_MISMATCH} (joiner {}, ours {})",
            format[0],
            p.version.to_u8()
        ))
        .into());
    }
    let (state, msg_b) = Spake2::<Ed25519Group>::start_b(
        &spake_password(p.version, p.code),
        &Identity::new(ID_JOINER),
        &Identity::new(ID_INVITER),
    );
    write_frame(&mut stream, &msg_b)
        .await
        .map_err(SyncError::from)?;
    let key = Zeroizing::new(
        state
            .finish(&msg_a)
            .map_err(|e| SyncError::Pairing(e.to_string()))?,
    );
    let transcript = transcript(p.version, &msg_a, &msg_b);
    let mut theirs = Vec::new();
    timeout(STEP_TIMEOUT, read_frame(&mut stream, &mut theirs))
        .await
        .map_err(SyncError::from)??;
    if !crypto::ct_eq(&theirs, &confirm(&key, b"joiner", &transcript)) {
        return Err(InviteFailure::WrongCode);
    }
    write_frame(&mut stream, &confirm(&key, b"inviter", &transcript))
        .await
        .map_err(SyncError::from)?;

    // Both confirmations succeeded once the Noise handshake completes: the joiner only starts
    // it after checking ours, and its PSK comes from the confirmed key.
    let psk = hkdf_sha256(&key[..], &transcript, PSK_INFO);
    let prologue = pair_prologue(p.version, &transcript);
    let mut ch = SecureChannel::respond(stream, p.noise_secret, &psk, &prologue).await?;
    ch.send(&PairMsg::Offer {
        vault_id: p.vault_id,
    })
    .await?;
    let request = match ch.recv().await? {
        PairMsg::Request(r) => *r,
        _ => return Err(SyncError::Protocol("expected join request".into()).into()),
    };
    let keys_ok = request.keys.noise_pk == ch.remote_static()
        && request.keys.verify_binding(&p.vault_id).is_ok()
        && crypto::verify(
            &request.keys.sign_pk,
            JOIN_SIG_DOMAIN,
            ch.handshake_hash(),
            &request.session_sig,
        )
        .is_ok();
    if !keys_ok {
        let _ = ch
            .send(&PairMsg::Reject {
                reason: "invalid device keys".into(),
            })
            .await;
        return Err(SyncError::Pairing("joiner sent invalid keys".into()).into());
    }
    let joiner = request.keys.sign_pk;
    let decision = timeout(APPROVAL_TIMEOUT, p.handler.approve(request)).await;
    let accept = match decision {
        Ok(Ok(Some(accept))) => accept,
        Ok(Ok(None)) | Err(_) => {
            let _ = ch
                .send(&PairMsg::Reject {
                    reason: "not approved".into(),
                })
                .await;
            return Err(InviteFailure::Declined);
        }
        Ok(Err(e)) => {
            let _ = ch.send(&PairMsg::Reject { reason: e.clone() }).await;
            return Err(SyncError::Pairing(e).into());
        }
    };
    ch.send(&PairMsg::Accept(Box::new(accept))).await?;
    match ch.recv().await? {
        PairMsg::Done => Ok(joiner),
        _ => Err(SyncError::Protocol("expected done".into()).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lp_core::op::create_versioned_roster_op;
    use std::sync::{Arc, Mutex};

    /// RB-9: a hostile QR code cannot make the joining device dial the internet.
    #[tokio::test]
    async fn joining_never_dials_an_address_outside_the_local_network() {
        let sk = SigningKey::generate().unwrap();
        let noise = NoiseKeypair::generate().unwrap();
        let addrs: Vec<SocketAddr> = vec![
            "203.0.113.5:47821".parse().unwrap(),
            "[2001:db8::1]:47821".parse().unwrap(),
        ];
        let start = std::time::Instant::now();
        let err = join_via(
            &addrs,
            "12345678",
            &sk,
            &noise,
            "Phone",
            "android",
            OpVersion::V2,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, SyncError::Pairing(m) if m.contains("local network")),
            "{err:?}"
        );
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "refused without dialing"
        );
    }

    #[test]
    fn codes() {
        let c = generate_code().unwrap();
        assert_eq!(c.len(), 8);
        assert_eq!(normalize_code(&format_code(&c)).unwrap(), c);
        assert_eq!(normalize_code(" 1234 5678 ").as_deref(), Some("12345678"));
        assert!(normalize_code("1234-567").is_none());
        assert!(normalize_code("1234-567x8").is_none());
    }

    struct Inviter {
        vault: VaultId,
        sk: SigningKey,
        noise: NoiseKeypair,
        genesis: SignedOp,
        seen: Mutex<Option<JoinRequest>>,
        approve: bool,
        version: OpVersion,
        /// Runs the session with this Noise key instead of the one in the roster.
        impostor: Option<NoiseKeypair>,
    }

    impl InviteHandler for Inviter {
        fn approve(
            &self,
            request: JoinRequest,
        ) -> BoxFuture<std::result::Result<Option<JoinAccept>, String>> {
            *self.seen.lock().unwrap() = Some(request.clone());
            if !self.approve {
                return Box::pin(async { Ok(None) });
            }
            let added = create_versioned_roster_op(
                self.version,
                self.vault,
                &self.sk,
                2,
                &RosterOp::DeviceAdded {
                    keys: request.keys.clone(),
                    added_ms: 0,
                },
            )
            .unwrap();
            let accept = JoinAccept {
                vault_id: self.vault,
                genesis: self.genesis.clone(),
                proof: vec![added],
                vk: vec![1; 32],
                nk: vec![2; 32],
                inviter: self.sk.device_id(),
                inviter_addrs: vec![],
            };
            Box::pin(async move { Ok(Some(accept)) })
        }
    }

    fn inviter(approve: bool) -> Arc<Inviter> {
        inviter_v(approve, OpVersion::V2)
    }

    fn inviter_v(approve: bool, version: OpVersion) -> Arc<Inviter> {
        let vault = VaultId::random().unwrap();
        let sk = SigningKey::generate().unwrap();
        let noise = NoiseKeypair::generate().unwrap();
        let keys = DeviceKeys::new(&sk, &vault, noise.public());
        let genesis = create_versioned_roster_op(
            version,
            vault,
            &sk,
            1,
            &RosterOp::Genesis {
                vault_id: vault,
                keys,
                created_ms: 0,
            },
        )
        .unwrap();
        Arc::new(Inviter {
            vault,
            sk,
            noise,
            genesis,
            seen: Mutex::new(None),
            approve,
            version,
            impostor: None,
        })
    }

    async fn attempt(
        inv: Arc<Inviter>,
        inviter_code: &'static str,
        joiner_code: &'static str,
    ) -> (
        std::result::Result<DeviceId, InviteFailure>,
        Result<JoinAccept>,
        DeviceId,
    ) {
        attempt_v(inv, inviter_code, joiner_code, OpVersion::V2).await
    }

    #[tokio::test]
    async fn pairing_proofs_share_the_sync_size_and_consistency_rules() {
        let inviter = inviter(true);
        let (_, accepted, joiner) = attempt(inviter.clone(), "12345678", "12345678").await;
        let mut accepted = accepted.unwrap();
        let check = |accept: &JoinAccept| {
            validate_accept(
                accept,
                inviter.vault,
                inviter.noise.public(),
                &joiner,
                inviter.version,
            )
        };

        accepted
            .proof
            .resize(MAX_PROOF_OPS - 1, accepted.proof[0].clone());
        check(&accepted).unwrap();
        accepted.proof.push(accepted.proof[0].clone());
        assert!(matches!(
            check(&accepted),
            Err(SyncError::Pairing(message)) if message == "membership proof too long"
        ));

        accepted.proof.truncate(1);
        let request = inviter.seen.lock().unwrap().clone().unwrap();
        let conflicting = create_versioned_roster_op(
            inviter.version,
            inviter.vault,
            &inviter.sk,
            accepted.proof[0].seq(),
            &RosterOp::DeviceAdded {
                keys: request.keys,
                added_ms: 1,
            },
        )
        .unwrap();
        accepted.proof.push(conflicting);
        assert!(matches!(
            check(&accepted),
            Err(SyncError::Pairing(message)) if message == "contradictory membership proof"
        ));
    }

    async fn attempt_v(
        inv: Arc<Inviter>,
        inviter_code: &'static str,
        joiner_code: &'static str,
        version: OpVersion,
    ) -> (
        std::result::Result<DeviceId, InviteFailure>,
        Result<JoinAccept>,
        DeviceId,
    ) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let inv2 = inv.clone();
        let t = tokio::spawn(async move {
            let p = InviterParams {
                code: inviter_code,
                vault_id: inv2.vault,
                me: inv2.sk.device_id(),
                noise_secret: inv2.impostor.as_ref().unwrap_or(&inv2.noise).secret(),
                handler: inv2.as_ref(),
                version: inv2.version,
            };
            run_inviter(b, &p).await
        });
        let sk = SigningKey::generate().unwrap();
        let noise = NoiseKeypair::generate().unwrap();
        let joined = run_joiner(
            a,
            joiner_code,
            &sk,
            &noise,
            "Work Laptop",
            "windows",
            version,
        )
        .await;
        (t.await.unwrap(), joined, sk.device_id())
    }

    #[tokio::test]
    async fn pairing_with_correct_code_admits_the_device() {
        let inv = inviter(true);
        let (inviter_res, joiner_res, joiner_id) =
            attempt(inv.clone(), "12345678", "12345678").await;
        assert_eq!(inviter_res.unwrap(), joiner_id);
        let accept = joiner_res.unwrap();
        assert_eq!(accept.vault_id, inv.vault);
        assert_eq!(accept.vk, vec![1; 32]);
        let seen = inv.seen.lock().unwrap().clone().unwrap();
        assert_eq!(seen.name, "Work Laptop");
        assert_eq!(seen.keys.sign_pk, joiner_id);
    }

    /// A joiner never takes a vault of another op version: its ops would otherwise be read
    /// with the wrong rules. Refused in both directions; the inviter is told.
    #[tokio::test]
    async fn a_joiner_refuses_an_inviter_of_another_format() {
        for (theirs, mine) in [
            (OpVersion::V1, OpVersion::V2),
            (OpVersion::V2, OpVersion::V1),
        ] {
            let inv = inviter_v(true, theirs);
            let (inviter_res, joiner_res, _) = attempt_v(inv, "12345678", "12345678", mine).await;
            assert!(
                matches!(&joiner_res, Err(SyncError::Pairing(m)) if m.contains("different format")),
                "{joiner_res:?}"
            );
            assert!(inviter_res.is_err());
        }
        // The same version pairs (legacy too).
        let inv = inviter_v(true, OpVersion::V1);
        let (inviter_res, joiner_res, _) =
            attempt_v(inv, "12345678", "12345678", OpVersion::V1).await;
        assert!(inviter_res.is_ok() && joiner_res.is_ok());
    }

    #[tokio::test]
    async fn wrong_code_is_detected_on_both_sides() {
        let inv = inviter(true);
        let (inviter_res, joiner_res, _) = attempt(inv.clone(), "12345678", "87654321").await;
        assert!(matches!(inviter_res, Err(InviteFailure::WrongCode)));
        assert!(matches!(joiner_res, Err(SyncError::WrongCode)));
        assert!(
            inv.seen.lock().unwrap().is_none(),
            "no request may reach the user"
        );
    }

    #[tokio::test]
    async fn declined_request_is_reported_to_joiner() {
        let inv = inviter(false);
        let (inviter_res, joiner_res, _) = attempt(inv, "11112222", "11112222").await;
        assert!(matches!(inviter_res, Err(InviteFailure::Declined)));
        assert!(matches!(joiner_res, Err(SyncError::Pairing(_))));
    }

    /// A joiner with a wrong code gets SPAKE2 message B and then a closed connection: nothing
    /// about the vault (no vault id, roster op, address, name or key) is ever sent to it.
    #[tokio::test]
    async fn a_wrong_code_gets_nothing_about_the_vault() {
        use tokio::io::AsyncReadExt;
        let inv = inviter(true);
        let (mut a, b) = tokio::io::duplex(1 << 16);
        let inv2 = inv.clone();
        let t = tokio::spawn(async move {
            let p = InviterParams {
                code: "12345678",
                vault_id: inv2.vault,
                me: inv2.sk.device_id(),
                noise_secret: inv2.noise.secret(),
                handler: inv2.as_ref(),
                version: OpVersion::V2,
            };
            run_inviter(b, &p).await
        });
        let (state, msg_a) = Spake2::<Ed25519Group>::start_a(
            &spake_password(OpVersion::V2, "87654321"),
            &Identity::new(ID_JOINER),
            &Identity::new(ID_INVITER),
        );
        write_frame(&mut a, &[2]).await.unwrap();
        write_frame(&mut a, &msg_a).await.unwrap();
        let mut msg_b = Vec::new();
        read_frame(&mut a, &mut msg_b).await.unwrap();
        assert_eq!(msg_b.len(), 33, "only SPAKE2 message B");
        let key = state.finish(&msg_b).unwrap();
        let transcript = transcript(OpVersion::V2, &msg_a, &msg_b);
        write_frame(&mut a, &confirm(&key, b"joiner", &transcript))
            .await
            .unwrap();
        assert!(matches!(t.await.unwrap(), Err(InviteFailure::WrongCode)));
        let mut rest = Vec::new();
        a.read_to_end(&mut rest).await.unwrap();
        assert!(
            rest.is_empty(),
            "the inviter sent {} more bytes",
            rest.len()
        );
        assert!(inv.seen.lock().unwrap().is_none());
    }

    /// A joiner of another format is refused before the code is tried (the inviter does not
    /// count it as a wrong code) and is told clearly.
    #[tokio::test]
    async fn a_format_mismatch_is_refused_before_the_code_and_is_not_a_wrong_code() {
        let inv = inviter_v(true, OpVersion::V2);
        let (inviter_res, joiner_res, _) =
            attempt_v(inv.clone(), "12345678", "12345678", OpVersion::V1).await;
        assert!(
            matches!(&joiner_res, Err(SyncError::Pairing(m)) if m.contains("different format")),
            "{joiner_res:?}"
        );
        assert!(
            matches!(&inviter_res, Err(InviteFailure::Other(SyncError::Pairing(m))) if m.contains("different format")),
            "{inviter_res:?}"
        );
        assert!(inv.seen.lock().unwrap().is_none());
    }

    /// The inviter named in `Accept` must be the vault member behind the session's Noise key.
    #[tokio::test]
    async fn a_joiner_refuses_an_inviter_whose_session_key_is_not_its_member_key() {
        let mut inv = inviter_v(true, OpVersion::V2);
        Arc::get_mut(&mut inv).unwrap().impostor = Some(NoiseKeypair::generate().unwrap());
        let (inviter_res, joiner_res, _) = attempt(inv, "12345678", "12345678").await;
        assert!(
            matches!(&joiner_res, Err(SyncError::Pairing(m)) if m.contains("not a member")),
            "{joiner_res:?}"
        );
        assert!(inviter_res.is_err());
    }
}
