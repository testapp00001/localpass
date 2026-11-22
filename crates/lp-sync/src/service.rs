//! Background sync: TCP listener, mDNS, scheduler and address book.
//!
//! The service runs whether the vault is locked or not; it only moves signed
//! ciphertext. Peers are dialed when they appear on the network, after local
//! edits, after we learn something new (so changes hop onward), and
//! periodically. Known addresses are retried after network changes, so a
//! device arriving home can reach the others even if mDNS is flaky.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lp_core::crypto::{Key32, NoiseKeypair};
use lp_core::hlc::now_ms;
use lp_core::ids::{DeviceId, OpRef};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::discovery::{
    Discovery, DiscoveryEvent, Found, SYNC_SERVICE, device_tag, epoch_of, nearby_epochs, vault_tag,
};
use crate::netutil::{self, is_local_ip, parse_dialable};
use crate::pairing::{self, InviteFailure, InviteHandler, InviterParams, MAX_FAILED_ATTEMPTS};
use crate::protocol::{
    self, AddrHint, Inbound, MAX_HINTS, PREAMBLE_BUSY, PREAMBLE_SYNC, answer_preamble,
};
use crate::replica::Replica;
use crate::session::{self, SessionOutcome, SessionParams};
use crate::{Result, SyncError};

pub const DEFAULT_PORT: u16 = 47821;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_INBOUND: usize = 16;
/// Inbound connections one address may hold at once, so a host that opens sockets and sends nothing
/// cannot use up every slot and lock out the user's other devices (a peer needs one or two).
const MAX_INBOUND_PER_IP: usize = 4;
const MAX_OUTBOUND: usize = 8;
/// Discovery-only dials leave room for manual and previously learned addresses.
const MAX_DISCOVERY_OUTBOUND: usize = 2;
const MAX_DISCOVERIES: usize = 64;
/// Leave room for advertisements whose device tag matches the vault's roster.
const MAX_UNKNOWN_DISCOVERIES: usize = 32;
const LOCAL_CHANGE_DEBOUNCE: Duration = Duration::from_millis(1500);
const BASE_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// An mDNS sighting counts as "visible" for this long unless removed.
const VISIBLE_FOR: Duration = Duration::from_secs(15 * 60);
/// Address-book hints older than this aren't passed on.
const HINT_MAX_AGE_MS: u64 = 14 * 24 * 60 * 60 * 1000;
/// Clock differences above this are reported.
pub const SKEW_WARN_MS: i64 = 60_000;

#[derive(Clone, Debug)]
pub struct SyncConfig {
    /// Preferred TCP port; falls back to an ephemeral port if taken. 0 = ephemeral.
    pub port: u16,
    /// Interface to listen on. `0.0.0.0` normally; loopback for tests.
    pub bind: Ipv4Addr,
    pub mdns: bool,
    pub tick: Duration,
    /// Re-sync a visible peer at least this often even without changes.
    pub resync_every: Duration,
    /// Retry stored addresses of not-visible peers this often.
    pub addrbook_every: Duration,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            bind: Ipv4Addr::UNSPECIFIED,
            mdns: true,
            tick: Duration::from_secs(10),
            resync_every: Duration::from_secs(300),
            addrbook_every: Duration::from_secs(600),
        }
    }
}

pub struct NetKeys {
    pub noise: NoiseKeypair,
    pub nk: Key32,
}

#[derive(Clone, Debug)]
pub enum SyncEvent {
    Listening {
        port: u16,
    },
    PeerDiscovered {
        device: Option<DeviceId>,
        addrs: Vec<SocketAddr>,
    },
    SyncCompleted {
        peer: DeviceId,
        addr: SocketAddr,
        received: usize,
        sent: usize,
        roster_changed: bool,
        clock_skew_ms: i64,
    },
    SyncFailed {
        addr: SocketAddr,
        device: Option<DeviceId>,
        error: String,
    },
    ForkDetected {
        op: OpRef,
        reported_by: DeviceId,
    },
    NetworkChanged {
        ips: Vec<IpAddr>,
    },
    InviteWrongCode {
        attempts_left: u32,
    },
    InviteFinished {
        device: Option<DeviceId>,
        error: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum PeerKey {
    Device(DeviceId),
    Addr(SocketAddr),
}

#[derive(Clone, Debug)]
struct Advertisement {
    fullname: String,
    addrs: Vec<SocketAddr>,
    seen: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerSource {
    Mdns,
    Manual,
    AddressBook,
    Inbound,
}

#[derive(Clone, Debug)]
struct PeerEntry {
    device: Option<DeviceId>,
    addrs: Vec<SocketAddr>,
    allow_public: bool,
    source: PeerSource,
    advertisement: Option<Advertisement>,
    attempt: Option<Instant>,
    ok: Option<Instant>,
    failures: u32,
    busy: bool,
    synced_counter: u64,
    addrbook_due: bool,
    last_error: Option<String>,
}

impl PeerEntry {
    fn new(
        device: Option<DeviceId>,
        addrs: Vec<SocketAddr>,
        source: PeerSource,
        allow_public: bool,
    ) -> Self {
        Self {
            device,
            addrs,
            allow_public,
            source,
            advertisement: None,
            attempt: None,
            ok: None,
            failures: 0,
            busy: false,
            synced_counter: 0,
            addrbook_due: false,
            last_error: None,
        }
    }

    fn visible(&self, now: Instant) -> bool {
        !self.discovered_addrs(now).is_empty()
    }

    fn discovered_addrs(&self, now: Instant) -> &[SocketAddr] {
        self.advertisement
            .as_ref()
            .filter(|ad| now.duration_since(ad.seen) < VISIBLE_FOR)
            .map_or(&[], |ad| ad.addrs.as_slice())
    }

    fn merge_addrs(&mut self, fresh: &[SocketAddr]) {
        let mut merged = fresh.to_vec();
        merged.extend(self.addrs.iter().filter(|a| !fresh.contains(a)));
        merged.truncate(8);
        self.addrs = merged;
    }
}

/// Status of one peer, for UIs and diagnostics.
#[derive(Clone, Debug)]
pub struct PeerSnapshot {
    pub device: Option<DeviceId>,
    pub addrs: Vec<SocketAddr>,
    pub source: PeerSource,
    pub visible: bool,
    pub busy: bool,
    pub last_ok_secs_ago: Option<u64>,
    pub failures: u32,
    pub last_error: Option<String>,
}

/// Result of one dial in [`SyncService::sync_now`].
#[derive(Clone, Debug)]
pub struct SyncAttempt {
    pub device: Option<DeviceId>,
    pub addr: SocketAddr,
    pub result: std::result::Result<(usize, usize), String>,
}

struct Invite {
    code: String,
    expires: Instant,
    failures: u32,
    handler: Arc<dyn InviteHandler>,
}

struct State {
    peers: BTreeMap<PeerKey, PeerEntry>,
    invite: Option<Invite>,
    ips: Vec<IpAddr>,
    addrbook_at: Option<Instant>,
    epoch: u64,
}

impl State {
    fn prune_discovery(&mut self, now: Instant) {
        self.peers.retain(|_, entry| {
            let visible = entry.visible(now);
            if !visible {
                entry.advertisement = None;
            }
            visible || entry.busy || entry.source != PeerSource::Mdns
        });
    }

    fn discovery_has_room(&self, key: PeerKey) -> bool {
        let mut total = 0;
        let mut unknown = 0;
        for (other, entry) in &self.peers {
            if entry.advertisement.is_none() && entry.source != PeerSource::Mdns {
                continue;
            }
            if *other == key {
                return true; // Refresh an existing slot.
            }
            total += 1;
            if matches!(other, PeerKey::Addr(_)) {
                unknown += 1;
            }
        }
        total < MAX_DISCOVERIES
            && (matches!(key, PeerKey::Device(_)) || unknown < MAX_UNKNOWN_DISCOVERIES)
    }
}

struct Inner {
    replica: Arc<Replica>,
    keys: NetKeys,
    config: SyncConfig,
    port: u16,
    events: broadcast::Sender<SyncEvent>,
    state: Mutex<State>,
    wake: Notify,
    counter: AtomicU64,
    inbound: Arc<Semaphore>,
    /// Inbound connections now open, by remote address (see `IpSlot`).
    inbound_by_ip: Arc<PerIp>,
    outbound: Semaphore,
    discovery_outbound: Semaphore,
    pairing: tokio::sync::Mutex<()>,
    discovery: Option<Discovery>,
    shutdown: watch::Sender<bool>,
    /// Sessions now running (dials, inbound connections, `sync_with`) and whether new ones are
    /// still let in; see [`SyncService::shutdown_and_wait`].
    sessions: watch::Sender<Sessions>,
    /// The runtime the service runs on. UI threads call into the service without being
    /// inside any runtime, so `tokio::spawn` there would panic.
    rt: tokio::runtime::Handle,
}

#[derive(Clone, Copy, Debug, Default)]
struct Sessions {
    open: usize,
    closed: bool,
}

/// One running session (a dial, an inbound connection or `sync_with`); counted while it lives.
struct SessionGuard(Arc<Inner>);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.sessions.send_modify(|s| s.open -= 1);
    }
}

pub struct SyncService {
    inner: Arc<Inner>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl SyncService {
    pub async fn start(replica: Arc<Replica>, keys: NetKeys, config: SyncConfig) -> Result<Self> {
        let listener = bind(config.bind, config.port).await?;
        let port = listener.local_addr()?.port();
        let discovery = if config.mdns {
            match Discovery::start() {
                Ok(d) => Some(d),
                Err(_) => {
                    warn!("mDNS unavailable; only known and manual addresses will be used");
                    None
                }
            }
        } else {
            None
        };

        let mut peers = BTreeMap::new();
        for m in replica.store().manual_peers()? {
            if let Ok(addr) = m.addr.parse::<SocketAddr>() {
                peers.insert(
                    PeerKey::Addr(addr),
                    PeerEntry::new(None, vec![addr], PeerSource::Manual, m.allow_public),
                );
            }
        }
        let (shutdown, _) = watch::channel(false);
        let (events, _) = broadcast::channel(256);
        let inner = Arc::new(Inner {
            replica,
            keys,
            config,
            port,
            events,
            state: Mutex::new(State {
                peers,
                invite: None,
                ips: netutil::local_ips(),
                addrbook_at: None,
                epoch: 0,
            }),
            wake: Notify::new(),
            counter: AtomicU64::new(0),
            inbound: Arc::new(Semaphore::new(MAX_INBOUND)),
            inbound_by_ip: Arc::new(PerIp::default()),
            outbound: Semaphore::new(MAX_OUTBOUND),
            discovery_outbound: Semaphore::new(MAX_DISCOVERY_OUTBOUND),
            pairing: tokio::sync::Mutex::new(()),
            discovery,
            shutdown,
            sessions: watch::Sender::new(Sessions::default()),
            rt: tokio::runtime::Handle::current(),
        });

        let mut tasks = vec![
            tokio::spawn(accept_loop(inner.clone(), listener)),
            tokio::spawn(scheduler_loop(inner.clone())),
        ];
        if let Some(d) = &inner.discovery {
            inner.advertise();
            match d.browse(SYNC_SERVICE) {
                Ok(rx) => tasks.push(tokio::spawn(mdns_loop(inner.clone(), rx))),
                Err(_) => warn!("mDNS browse failed"),
            }
        }
        info!(port, "sync service listening");
        let _ = inner.events.send(SyncEvent::Listening { port });
        Ok(Self {
            inner,
            tasks: Mutex::new(tasks),
        })
    }

    pub fn port(&self) -> u16 {
        self.inner.port
    }

    /// Local addresses peers can use to reach this device.
    pub fn listen_addrs(&self) -> Vec<SocketAddr> {
        self.inner.listen_addrs()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SyncEvent> {
        self.inner.events.subscribe()
    }

    pub fn replica(&self) -> &Arc<Replica> {
        &self.inner.replica
    }

    /// Call after writing local ops: peers are synced shortly (debounced).
    pub fn notify_local_change(&self) {
        self.inner.counter.fetch_add(1, Ordering::SeqCst);
        // Weak: a pending nudge must not keep a stopped service (and its store) alive.
        let inner = Arc::downgrade(&self.inner);
        self.inner.rt.spawn(async move {
            tokio::time::sleep(LOCAL_CHANGE_DEBOUNCE).await;
            if let Some(inner) = inner.upgrade() {
                inner.wake.notify_one();
            }
        });
    }

    /// Dials every reachable candidate now (visible, manual and stored
    /// addresses) and waits for all sessions to finish.
    pub async fn sync_now(&self) -> Vec<SyncAttempt> {
        self.inner.state.lock().expect("state").addrbook_at = None;
        self.inner.housekeeping();
        let now = Instant::now();
        let keys: Vec<PeerKey> = {
            let mut st = self.inner.state.lock().expect("state");
            st.peers
                .iter_mut()
                .filter(|(_, e)| {
                    !e.busy
                        && (!e.addrs.is_empty() || e.visible(now))
                        && (e.visible(now) || e.source == PeerSource::Manual || e.addrbook_due)
                })
                .map(|(k, e)| {
                    e.busy = true;
                    *k
                })
                .collect()
        };
        let handles: Vec<_> = keys
            .into_iter()
            .map(|k| {
                let inner = self.inner.clone();
                tokio::spawn(async move { inner.dial(k).await })
            })
            .collect();
        let mut out = Vec::new();
        for h in handles {
            if let Ok(Some(a)) = h.await {
                out.push(a);
            }
        }
        out
    }

    /// One-off sync with an explicit address.
    pub async fn sync_with(&self, addr: SocketAddr, allow_public: bool) -> Result<SessionOutcome> {
        if !allow_public && !is_local_ip(&addr.ip()) {
            return Err(SyncError::Protocol(format!(
                "{addr} is not a local-network address"
            )));
        }
        let Some(_session) = self.inner.enter_session() else {
            return Err(SyncError::Protocol("sync is stopping".into()));
        };
        let _outbound = self
            .inner
            .outbound
            .acquire()
            .await
            .map_err(|_| SyncError::Protocol("sync is stopping".into()))?;
        let counter = self.inner.counter.load(Ordering::SeqCst);
        let res = self.inner.connect_and_sync(&[addr], allow_public).await;
        let (addr, res) = match res {
            Ok((a, o)) => (a, Ok(o)),
            Err((a, e)) => (a, Err(e)),
        };
        self.inner
            .finish_session(None, addr, counter, &res, PeerSource::Manual);
        res
    }

    pub fn add_manual_peer(&self, addr: SocketAddr, allow_public: bool) -> Result<()> {
        self.inner
            .replica
            .store()
            .add_manual_peer(&addr.to_string(), allow_public)?;
        self.inner.state.lock().expect("state").peers.insert(
            PeerKey::Addr(addr),
            PeerEntry::new(None, vec![addr], PeerSource::Manual, allow_public),
        );
        self.inner.wake.notify_one();
        Ok(())
    }

    pub fn remove_manual_peer(&self, addr: SocketAddr) -> Result<()> {
        self.inner
            .replica
            .store()
            .remove_manual_peer(&addr.to_string())?;
        self.inner
            .state
            .lock()
            .expect("state")
            .peers
            .remove(&PeerKey::Addr(addr));
        Ok(())
    }

    /// Opens an invite for `code` (see [`pairing`]). Replaces any open invite.
    pub fn start_invite(&self, code: String, handler: Arc<dyn InviteHandler>) -> Result<()> {
        if let Some(d) = &self.inner.discovery
            && d.advertise_pairing(self.inner.port).is_err()
        {
            warn!("could not advertise the invite; joiner must use the address or QR code");
        }
        self.inner.state.lock().expect("state").invite = Some(Invite {
            code,
            expires: Instant::now() + pairing::INVITE_TTL,
            failures: 0,
            handler,
        });
        Ok(())
    }

    pub fn cancel_invite(&self) {
        self.inner.close_invite();
    }

    pub fn invite_active(&self) -> bool {
        self.inner
            .state
            .lock()
            .expect("state")
            .invite
            .as_ref()
            .is_some_and(|i| i.expires > Instant::now())
    }

    pub fn peers(&self) -> Vec<PeerSnapshot> {
        let now = Instant::now();
        let st = self.inner.state.lock().expect("state");
        st.peers
            .values()
            .map(|e| {
                let visible = e.visible(now);
                let mut addrs = e.addrs.clone();
                addrs.extend(
                    e.discovered_addrs(now)
                        .iter()
                        .filter(|a| !e.addrs.contains(a)),
                );
                PeerSnapshot {
                    device: e.device,
                    addrs,
                    source: if visible && e.source != PeerSource::Manual {
                        PeerSource::Mdns
                    } else {
                        e.source
                    },
                    visible,
                    busy: e.busy,
                    last_ok_secs_ago: e.ok.map(|t| now.duration_since(t).as_secs()),
                    failures: e.failures,
                    last_error: e.last_error.clone(),
                }
            })
            .collect()
    }

    /// Like [`Self::shutdown`], and also lets no new session start and waits, at most `limit`,
    /// until every session that was already running has ended (they are separate tasks that
    /// `shutdown` does not abort, and they can still store ops). True when none is left.
    /// The service's own loops are awaited too, so once this returns true no task of the
    /// service holds its replica any more.
    pub async fn shutdown_and_wait(&self, limit: Duration) -> bool {
        self.inner.sessions.send_modify(|s| s.closed = true);
        let loops: Vec<_> = self.tasks.lock().expect("tasks").drain(..).collect();
        for t in &loops {
            t.abort();
        }
        self.shutdown();
        let mut rx = self.inner.sessions.subscribe();
        let all_ended = async {
            for t in loops {
                let _ = t.await;
            }
            rx.wait_for(|s| s.open == 0).await.is_ok()
        };
        let done = matches!(timeout(limit, all_ended).await, Ok(true));
        if !done {
            let open = self.inner.sessions.borrow().open;
            warn!(
                open,
                "sync sessions were still running after the shutdown deadline"
            );
        }
        done
    }

    /// Sessions running now (dials, inbound connections, `sync_with`).
    pub fn sessions_running(&self) -> usize {
        self.inner.sessions.borrow().open
    }

    pub fn shutdown(&self) {
        let _ = self.inner.shutdown.send(true);
        self.inner.outbound.close();
        self.inner.discovery_outbound.close();
        for t in self.tasks.lock().expect("tasks").drain(..) {
            t.abort();
        }
        if let Some(d) = &self.inner.discovery {
            d.shutdown();
        }
    }
}

impl Drop for SyncService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn bind(ip: Ipv4Addr, port: u16) -> Result<TcpListener> {
    match TcpListener::bind((ip, port)).await {
        Ok(l) => Ok(l),
        Err(e) if port != 0 => {
            warn!(port, error = %e, "port unavailable; using an ephemeral port");
            Ok(TcpListener::bind((ip, 0)).await?)
        }
        Err(e) => Err(e.into()),
    }
}

/// How many inbound connections each remote address holds open.
#[derive(Default)]
struct PerIp {
    open: Mutex<HashMap<IpAddr, usize>>,
}

impl PerIp {
    fn take(self: &Arc<Self>, ip: IpAddr) -> Option<IpSlot> {
        let mut open = self.open.lock().expect("inbound");
        let count = open.entry(ip).or_insert(0);
        if *count >= MAX_INBOUND_PER_IP {
            return None;
        }
        *count += 1;
        Some(IpSlot {
            owner: self.clone(),
            ip,
        })
    }
}

/// One of the connections an address may hold open; given back when dropped.
struct IpSlot {
    owner: Arc<PerIp>,
    ip: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut open = self.owner.open.lock().expect("inbound");
        if let Some(count) = open.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

async fn accept_loop(inner: Arc<Inner>, listener: TcpListener) {
    let mut stop = inner.shutdown.subscribe();
    loop {
        tokio::select! {
            res = listener.accept() => match res {
                Ok((stream, remote)) => {
                    if inner.is_shutdown() {
                        break;
                    }
                    // A refused connection is told so (best effort), so the dialer does not
                    // take the closed socket for a version mismatch.
                    let Some(slot) = inner.inbound_by_ip.take(remote.ip()) else {
                        debug!("too many inbound sessions from one address; dropping");
                        let _ = stream.try_write(PREAMBLE_BUSY);
                        continue;
                    };
                    let Ok(permit) = inner.inbound.clone().try_acquire_owned() else {
                        debug!("too many inbound sessions; dropping");
                        let _ = stream.try_write(PREAMBLE_BUSY);
                        continue;
                    };
                    let Some(session) = inner.enter_session() else {
                        let _ = stream.try_write(PREAMBLE_BUSY);
                        break;
                    };
                    let inner = inner.clone();
                    tokio::spawn(async move {
                        let _session = session;
                        let _permit = permit;
                        let _slot = slot;
                        inner.handle_inbound(stream, remote).await;
                    });
                }
                Err(e) => {
                    warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            },
            _ = stop.changed() => break,
        }
    }
}

async fn scheduler_loop(inner: Arc<Inner>) {
    let mut stop = inner.shutdown.subscribe();
    loop {
        inner.housekeeping();
        for key in inner.due_peers() {
            let inner = inner.clone();
            tokio::spawn(async move {
                inner.dial(key).await;
            });
        }
        tokio::select! {
            _ = tokio::time::sleep(inner.config.tick) => {}
            _ = inner.wake.notified() => {}
            _ = stop.changed() => break,
        }
    }
}

async fn mdns_loop(inner: Arc<Inner>, mut rx: mpsc::Receiver<DiscoveryEvent>) {
    let mut stop = inner.shutdown.subscribe();
    loop {
        let ev = tokio::select! {
            ev = rx.recv() => match ev { Some(e) => e, None => break },
            _ = stop.changed() => break,
        };
        match ev {
            DiscoveryEvent::Found(f) => inner.on_found(f),
            DiscoveryEvent::Removed(name) => inner.on_removed(&name),
        }
    }
}

impl Inner {
    fn listen_addrs(&self) -> Vec<SocketAddr> {
        if self.config.bind.is_loopback() {
            vec![SocketAddr::from((self.config.bind, self.port))]
        } else {
            netutil::local_addrs(self.port)
        }
    }

    /// Counts a session for [`SyncService::shutdown_and_wait`]; `None` once that has closed
    /// the gate (nothing new starts).
    fn enter_session(self: &Arc<Self>) -> Option<SessionGuard> {
        let mut admitted = false;
        self.sessions.send_if_modified(|s| {
            if s.closed {
                return false;
            }
            s.open += 1;
            admitted = true;
            true
        });
        admitted.then(|| SessionGuard(self.clone()))
    }

    /// Set synchronously by `shutdown()`; nothing new starts afterwards.
    fn is_shutdown(&self) -> bool {
        *self.shutdown.borrow()
    }

    fn emit(&self, ev: SyncEvent) {
        let _ = self.events.send(ev);
    }

    fn session_params(&self) -> SessionParams<'_> {
        SessionParams {
            replica: &self.replica,
            noise_secret: self.keys.noise.secret(),
            nk: &self.keys.nk,
            listen: self
                .listen_addrs()
                .iter()
                .map(ToString::to_string)
                .collect(),
            hints: self.hints(),
        }
    }

    /// Recently seen addresses of other members, shared in `Hello`.
    fn hints(&self) -> Vec<AddrHint> {
        let me = self.replica.me();
        let cutoff = now_ms().saturating_sub(HINT_MAX_AGE_MS);
        let mut rows = self.replica.store().peers().unwrap_or_default();
        rows.retain(|r| {
            r.device != me && !r.addrs.is_empty() && r.last_seen_ms.is_some_and(|t| t >= cutoff)
        });
        rows.sort_by_key(|r| std::cmp::Reverse(r.last_seen_ms));
        rows.into_iter()
            .take(MAX_HINTS)
            .map(|r| AddrHint {
                device: r.device,
                addrs: r.addrs,
                seen_ms: r.last_seen_ms.unwrap_or(0),
            })
            .collect()
    }

    fn advertise(&self) {
        let Some(d) = &self.discovery else { return };
        let epoch = epoch_of(now_ms());
        let vt = vault_tag(&self.keys.nk, epoch);
        let dt = device_tag(&self.keys.nk, &self.replica.me(), epoch);
        match d.advertise_sync(self.port, &vt, &dt) {
            Ok(()) => self.state.lock().expect("state").epoch = epoch,
            Err(_) => warn!("mDNS advertise failed"),
        }
    }

    fn on_found(&self, mut f: Found) {
        if f.addrs.is_empty() {
            return;
        }
        let epochs = nearby_epochs(now_ms());
        let Some(vt) = f.vault_tag.as_deref() else {
            return;
        };
        if !epochs.iter().any(|e| vault_tag(&self.keys.nk, *e) == vt) {
            return; // another vault, or not a member
        }
        let view = self.replica.view();
        let device = f.device_tag.as_deref().and_then(|dt| {
            view.devices().map(|(id, _)| *id).find(|id| {
                epochs
                    .iter()
                    .any(|e| device_tag(&self.keys.nk, id, *e) == dt)
            })
        });
        if device == Some(self.replica.me()) {
            return;
        }
        if let Some(d) = device
            && !view.is_active(&d)
        {
            return;
        }
        netutil::rank_dial_addrs(&mut f.addrs);
        let key = device
            .map(PeerKey::Device)
            .unwrap_or(PeerKey::Addr(f.addrs[0]));
        let now = Instant::now();
        let news = {
            let mut st = self.state.lock().expect("state");
            if !st.discovery_has_room(key) {
                st.prune_discovery(now);
                if !st.discovery_has_room(key) {
                    return;
                }
            }
            let entry = st
                .peers
                .entry(key)
                .or_insert_with(|| PeerEntry::new(device, Vec::new(), PeerSource::Mdns, false));
            let news = entry.discovered_addrs(now) != f.addrs;
            entry.advertisement = Some(Advertisement {
                fullname: f.fullname,
                addrs: f.addrs.clone(),
                seen: now,
            });
            news
        };
        if news {
            debug!("peer discovered");
            self.emit(SyncEvent::PeerDiscovered {
                device,
                addrs: f.addrs,
            });
            self.wake.notify_one();
        }
    }

    fn on_removed(&self, fullname: &str) {
        let mut st = self.state.lock().expect("state");
        for entry in st.peers.values_mut() {
            if entry
                .advertisement
                .as_ref()
                .is_some_and(|ad| ad.fullname == fullname)
            {
                entry.advertisement = None;
            }
        }
        st.prune_discovery(Instant::now());
    }

    /// Periodic upkeep: network changes, tag rotation, invite expiry, address book.
    fn housekeeping(&self) {
        let now = Instant::now();
        let ips = netutil::local_ips();
        let (changed, epoch_stale, expired, addrbook_due) = {
            let mut st = self.state.lock().expect("state");
            st.prune_discovery(now);
            let changed = ips != st.ips;
            if changed {
                st.ips = ips.clone();
                st.addrbook_at = None;
            }
            let epoch_stale = self.discovery.is_some() && st.epoch != epoch_of(now_ms());
            let expired = st.invite.as_ref().is_some_and(|i| i.expires <= now);
            let addrbook_due = st
                .addrbook_at
                .is_none_or(|t| now.duration_since(t) >= self.config.addrbook_every);
            if addrbook_due {
                st.addrbook_at = Some(now);
            }
            (changed, epoch_stale, expired, addrbook_due)
        };
        if changed {
            info!("network changed");
            self.emit(SyncEvent::NetworkChanged { ips });
        }
        if epoch_stale || changed {
            self.advertise();
        }
        if expired {
            self.close_invite();
            self.emit(SyncEvent::InviteFinished {
                device: None,
                error: Some("invite expired".into()),
            });
        }
        if addrbook_due {
            self.load_address_book(now);
        }
    }

    fn load_address_book(&self, now: Instant) {
        let rows = self.replica.store().peers().unwrap_or_default();
        let view = self.replica.view();
        let me = self.replica.me();
        let mut st = self.state.lock().expect("state");
        for row in rows {
            if row.device == me || !view.is_active(&row.device) {
                continue;
            }
            let addrs = parse_dialable(&row.addrs, false);
            if addrs.is_empty() {
                continue;
            }
            let entry = st
                .peers
                .entry(PeerKey::Device(row.device))
                .or_insert_with(|| {
                    PeerEntry::new(Some(row.device), Vec::new(), PeerSource::AddressBook, false)
                });
            let mut merged = entry.addrs.clone();
            merged.extend(addrs.into_iter().filter(|a| !entry.addrs.contains(a)));
            merged.truncate(8);
            entry.addrs = merged;
            if entry.source == PeerSource::Mdns {
                entry.source = PeerSource::AddressBook;
            }
            if !entry.visible(now) {
                entry.addrbook_due = true;
            }
        }
    }

    /// Peers worth dialing now; marks them busy.
    fn due_peers(&self) -> Vec<PeerKey> {
        if self.is_shutdown() {
            return Vec::new();
        }
        let now = Instant::now();
        let counter = self.counter.load(Ordering::SeqCst);
        let mut st = self.state.lock().expect("state");
        let mut due = Vec::new();
        for (key, e) in st.peers.iter_mut() {
            if e.busy || (e.addrs.is_empty() && !e.visible(now)) {
                continue;
            }
            if !(e.visible(now) || e.source == PeerSource::Manual || e.addrbook_due) {
                continue;
            }
            if e.failures > 0 {
                let backoff = BASE_BACKOFF
                    .saturating_mul(1 << (e.failures - 1).min(8))
                    .min(MAX_BACKOFF);
                if e.attempt.is_some_and(|t| now.duration_since(t) < backoff) {
                    continue;
                }
            }
            let dirty = e.synced_counter < counter;
            let stale =
                e.ok.is_none_or(|t| now.duration_since(t) >= self.config.resync_every);
            if dirty || stale || e.addrbook_due {
                e.busy = true;
                due.push(*key);
            }
        }
        due
    }

    async fn dial(self: &Arc<Self>, key: PeerKey) -> Option<SyncAttempt> {
        let _session = self.enter_session()?;
        let attempt = self.dial_peer(key).await;
        let mut st = self.state.lock().expect("state");
        if let Some(e) = st.peers.get_mut(&key) {
            e.busy = false;
        }
        attempt
    }

    async fn dial_peer(self: &Arc<Self>, key: PeerKey) -> Option<SyncAttempt> {
        let discovery_only = self
            .state
            .lock()
            .expect("state")
            .peers
            .get(&key)?
            .addrs
            .is_empty();
        let _discovery = if discovery_only {
            Some(self.discovery_outbound.acquire().await.ok()?)
        } else {
            None
        };
        let _outbound = self.outbound.acquire().await.ok()?;
        let (trusted, fallback, allow_public, source) = {
            let mut st = self.state.lock().expect("state");
            let e = st.peers.get_mut(&key)?;
            let now = Instant::now();
            let fallback = e
                .discovered_addrs(now)
                .iter()
                .copied()
                .filter(|a| !e.addrs.contains(a))
                .collect::<Vec<_>>();
            if e.addrs.is_empty() && fallback.is_empty() {
                return None;
            }
            e.attempt = Some(now);
            e.addrbook_due = false;
            (e.addrs.clone(), fallback, e.allow_public, e.source)
        };
        let counter = self.counter.load(Ordering::SeqCst);
        let res = if trusted.is_empty() {
            self.connect_and_sync(&fallback, false).await
        } else {
            match self.connect_and_sync(&trusted, allow_public).await {
                Err(_) if !fallback.is_empty() => self.connect_and_sync(&fallback, false).await,
                result => result,
            }
        };
        let (addr, res) = match res {
            Ok((a, o)) => (a, Ok(o)),
            Err((a, e)) => (a, Err(e)),
        };
        Some(self.finish_session(Some(key), addr, counter, &res, source))
    }

    async fn connect_and_sync(
        &self,
        addrs: &[SocketAddr],
        allow_public: bool,
    ) -> std::result::Result<(SocketAddr, SessionOutcome), (SocketAddr, SyncError)> {
        let mut last = None;
        let mut addrs = addrs.to_vec();
        netutil::rank_dial_addrs(&mut addrs);
        for addr in addrs
            .iter()
            .filter(|a| allow_public || is_local_ip(&a.ip()))
        {
            if self.is_shutdown() {
                return Err((*addr, SyncError::Protocol("sync is stopping".into())));
            }
            match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(mut stream)) => {
                    let _ = stream.set_nodelay(true);
                    // Nothing but the preamble goes out until the listener confirms it speaks
                    // this protocol version.
                    if let Err(e) = protocol::dial_preamble(&mut stream, PREAMBLE_SYNC).await {
                        last = Some((*addr, e));
                        continue;
                    }
                    let params = self.session_params();
                    return session::run_initiator(stream, &params)
                        .await
                        .map(|o| (*addr, o))
                        .map_err(|e| (*addr, e));
                }
                Ok(Err(e)) => last = Some((*addr, SyncError::Io(e))),
                Err(_) => last = Some((*addr, SyncError::Timeout)),
            }
        }
        Err(last.unwrap_or_else(|| {
            (
                SocketAddr::from(([0, 0, 0, 0], 0)),
                SyncError::Protocol("no dialable address".into()),
            )
        }))
    }

    async fn handle_inbound(self: &Arc<Self>, mut stream: TcpStream, remote: SocketAddr) {
        let _ = stream.set_nodelay(true);
        let mut pre = [0u8; 4];
        if !matches!(
            timeout(PREAMBLE_TIMEOUT, stream.read_exact(&mut pre)).await,
            Ok(Ok(_))
        ) {
            return;
        }
        if self.is_shutdown() {
            let _ = stream.write_all(PREAMBLE_BUSY).await;
            return;
        }
        // Answered before anything else: the same preamble, or the refusal marker.
        let kind = match answer_preamble(&mut stream, &pre).await {
            Ok(kind) => kind,
            Err(e) => {
                debug!(error = %e, "could not answer the preamble");
                return;
            }
        };
        match kind {
            Inbound::Sync => {
                let counter = self.counter.load(Ordering::SeqCst);
                let params = self.session_params();
                let res = session::run_responder(stream, &params).await;
                drop(params);
                self.finish_session(None, remote, counter, &res, PeerSource::Inbound);
            }
            Inbound::Pair => self.handle_pairing(stream).await,
            Inbound::Legacy => {
                info!("refused a peer that runs an older LocalPass (protocol 1); update it");
            }
            Inbound::Unknown => {
                info!("refused a connection with an unknown LocalPass protocol version");
            }
        }
    }

    /// Records the result of a session in memory, the address book and events.
    fn finish_session(
        &self,
        key: Option<PeerKey>,
        addr: SocketAddr,
        counter_at_start: u64,
        res: &Result<SessionOutcome>,
        source: PeerSource,
    ) -> SyncAttempt {
        let now = Instant::now();
        match res {
            Ok(out) => {
                let peer = out.peer.expect("set on success");
                let me = self.replica.me();
                let view = self.replica.view();
                let mut addrs: Vec<String> = parse_dialable(&out.peer_listen, false)
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                if source != PeerSource::Inbound {
                    let dialed = addr.to_string();
                    addrs.retain(|a| *a != dialed);
                    addrs.insert(0, dialed);
                }
                {
                    let store = self.replica.store();
                    let _ = store.peer_seen(&peer, &addrs, now_ms());
                    let _ = store.peer_sync_result(&peer, None, now_ms());
                    for h in &out.peer_hints {
                        if h.device != me && h.device != peer && view.is_known(&h.device) {
                            let hinted: Vec<String> = parse_dialable(&h.addrs, false)
                                .iter()
                                .map(ToString::to_string)
                                .collect();
                            let _ = store.peer_hint(&h.device, &hinted);
                        }
                    }
                }
                {
                    let mut st = self.state.lock().expect("state");
                    let dialable = parse_dialable(&addrs, false);
                    let entry = st
                        .peers
                        .entry(PeerKey::Device(peer))
                        .or_insert_with(|| PeerEntry::new(Some(peer), Vec::new(), source, false));
                    entry.merge_addrs(&dialable);
                    if entry.source == PeerSource::Mdns {
                        entry.source = PeerSource::AddressBook;
                    }
                    entry.ok = Some(now);
                    entry.failures = 0;
                    entry.last_error = None;
                    entry.synced_counter = entry.synced_counter.max(counter_at_start);
                    if let Some(k @ PeerKey::Addr(_)) = key
                        && let Some(e) = st.peers.get_mut(&k)
                    {
                        e.device = Some(peer);
                        e.ok = Some(now);
                        e.failures = 0;
                        e.last_error = None;
                        e.synced_counter = e.synced_counter.max(counter_at_start);
                    }
                }
                if out.received > 0 {
                    // New information: pass it on to everyone else soon.
                    self.counter.fetch_add(1, Ordering::SeqCst);
                    self.wake.notify_one();
                }
                for op in &out.forks {
                    warn!("fork detected");
                    self.emit(SyncEvent::ForkDetected {
                        op: *op,
                        reported_by: peer,
                    });
                }
                if out.clock_skew_ms.abs() > SKEW_WARN_MS {
                    warn!(skew_ms = out.clock_skew_ms, "peer clock differs");
                }
                info!(received = out.received, sent = out.sent, "sync completed");
                self.emit(SyncEvent::SyncCompleted {
                    peer,
                    addr,
                    received: out.received,
                    sent: out.sent,
                    roster_changed: out.roster_changed,
                    clock_skew_ms: out.clock_skew_ms,
                });
                SyncAttempt {
                    device: Some(peer),
                    addr,
                    result: Ok((out.received, out.sent)),
                }
            }
            Err(e) => {
                let msg = e.to_string();
                let device = match key {
                    Some(PeerKey::Device(d)) => Some(d),
                    _ => None,
                };
                {
                    let mut st = self.state.lock().expect("state");
                    if let Some(k) = key
                        && let Some(entry) = st.peers.get_mut(&k)
                    {
                        entry.failures = entry.failures.saturating_add(1);
                        entry.last_error = Some(msg.clone());
                    }
                }
                if let Some(d) = device {
                    let _ = self
                        .replica
                        .store()
                        .peer_sync_result(&d, Some(&msg), now_ms());
                }
                debug!("sync failed");
                self.emit(SyncEvent::SyncFailed {
                    addr,
                    device,
                    error: msg.clone(),
                });
                SyncAttempt {
                    device,
                    addr,
                    result: Err(msg),
                }
            }
        }
    }

    fn close_invite(&self) {
        self.state.lock().expect("state").invite = None;
        if let Some(d) = &self.discovery {
            d.stop_pairing();
        }
    }

    async fn handle_pairing(self: &Arc<Self>, stream: TcpStream) {
        let Ok(_guard) = self.pairing.try_lock() else {
            return;
        };
        let (code, handler) = {
            let st = self.state.lock().expect("state");
            match &st.invite {
                Some(inv) if inv.expires > Instant::now() => {
                    (inv.code.clone(), inv.handler.clone())
                }
                _ => return,
            }
        };
        let params = InviterParams {
            code: &code,
            vault_id: self.replica.vault_id(),
            me: self.replica.me(),
            noise_secret: self.keys.noise.secret(),
            handler: handler.as_ref(),
            version: self.replica.op_version(),
        };
        match pairing::run_inviter(stream, &params).await {
            Ok(device) => {
                self.close_invite();
                info!("device joined");
                self.emit(SyncEvent::InviteFinished {
                    device: Some(device),
                    error: None,
                });
                self.counter.fetch_add(1, Ordering::SeqCst);
                self.wake.notify_one();
            }
            Err(InviteFailure::WrongCode) => {
                let left = {
                    let mut st = self.state.lock().expect("state");
                    match st.invite.as_mut() {
                        Some(inv) => {
                            inv.failures += 1;
                            MAX_FAILED_ATTEMPTS.saturating_sub(inv.failures)
                        }
                        None => 0,
                    }
                };
                if left == 0 {
                    self.close_invite();
                    self.emit(SyncEvent::InviteFinished {
                        device: None,
                        error: Some("too many wrong codes; start a new invite".into()),
                    });
                } else {
                    self.emit(SyncEvent::InviteWrongCode {
                        attempts_left: left,
                    });
                }
            }
            Err(InviteFailure::Declined) => {
                self.close_invite();
                self.emit(SyncEvent::InviteFinished {
                    device: None,
                    error: Some("declined".into()),
                });
            }
            Err(InviteFailure::Other(_)) => {
                debug!("pairing attempt failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RB-4: a host that opens sockets and sends nothing can hold only its own share of the slots.
    #[test]
    fn one_address_cannot_use_up_the_inbound_slots() {
        let counts = Arc::new(PerIp::default());
        let attacker: IpAddr = "192.168.1.66".parse().unwrap();
        let phone: IpAddr = "192.168.1.20".parse().unwrap();
        let held: Vec<_> = (0..MAX_INBOUND_PER_IP)
            .map(|_| counts.take(attacker).expect("within its share"))
            .collect();
        assert!(counts.take(attacker).is_none(), "its share is used up");
        assert!(
            counts.take(phone).is_some(),
            "other devices are still served"
        );
        // Slots come back when connections end, and the table does not grow without bound.
        drop(held);
        let live = counts.take(attacker).expect("a slot came back");
        assert_eq!(
            counts.open.lock().unwrap().len(),
            1,
            "only the live slot is counted"
        );
        drop(live);
        assert!(counts.open.lock().unwrap().is_empty());
        const _: () = assert!(MAX_INBOUND_PER_IP * 2 <= MAX_INBOUND);
    }

    use crate::channel::SecureChannel;
    use crate::pairing::{BoxFuture, JoinAccept, JoinRequest};
    use crate::protocol::{Auth, PROTO_VERSION, State, SyncMsg, dial_preamble, sync_prologue};
    use lp_core::crypto::SigningKey;
    use lp_core::ids::VaultId;
    use lp_core::model::{DeviceKeys, RosterOp};
    use lp_core::op::{OpVersion, SignedOp, create_versioned_roster_op};
    use lp_store::Store;
    use tokio::net::TcpListener;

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
    }

    /// A format 2 vault of A (genesis) and B, served by A's sync service on loopback, mDNS off.
    /// Returns the service, the network key, B's genuine proof and the vault id.
    async fn service_of_a() -> (SyncService, Key32, Vec<SignedOp>, VaultId, Dev) {
        let v = VaultId::random().unwrap();
        let (a, b) = (Dev::new(), Dev::new());
        let keys = |d: &Dev| DeviceKeys::new(&d.sk, &v, d.noise.public());
        let genesis = create_versioned_roster_op(
            OpVersion::V2,
            v,
            &a.sk,
            1,
            &RosterOp::Genesis {
                vault_id: v,
                keys: keys(&a),
                created_ms: 0,
            },
        )
        .unwrap();
        let add_b = create_versioned_roster_op(
            OpVersion::V2,
            v,
            &a.sk,
            2,
            &RosterOp::DeviceAdded {
                keys: keys(&b),
                added_ms: 0,
            },
        )
        .unwrap();
        let mut store = Store::open_in_memory().unwrap();
        store
            .append_batch(&[genesis.clone(), add_b.clone()], 0)
            .unwrap();
        let replica = Replica::open(
            Arc::new(Mutex::new(store)),
            v,
            a.sk.device_id(),
            a.sk.device_id(),
            OpVersion::V2,
        )
        .unwrap();
        let nk = Key32::random().unwrap();
        let config = SyncConfig {
            port: 0,
            bind: Ipv4Addr::LOCALHOST,
            mdns: false,
            ..Default::default()
        };
        let svc = SyncService::start(
            Arc::new(replica),
            NetKeys {
                noise: a.noise,
                nk: nk.clone(),
            },
            config,
        )
        .await
        .unwrap();
        (svc, nk, vec![genesis, add_b], v, b)
    }

    #[tokio::test]
    async fn discovery_expires_without_losing_verified_addresses() {
        let (svc, nk, _, _, b) = service_of_a().await;
        let device = b.sk.device_id();
        let key = PeerKey::Device(device);
        let trusted = SocketAddr::from(([192, 168, 1, 1], DEFAULT_PORT));
        svc.replica()
            .store()
            .peer_seen(&device, &[trusted.to_string()], now_ms())
            .unwrap();
        svc.inner.load_address_book(Instant::now());

        let epoch = epoch_of(now_ms());
        let vault_tag = Some(vault_tag(&nk, epoch));
        for n in 0..=MAX_UNKNOWN_DISCOVERIES {
            svc.inner.on_found(Found {
                fullname: format!("lp-{n}.{SYNC_SERVICE}"),
                addrs: vec![SocketAddr::from(([192, 168, 2, n as u8 + 1], DEFAULT_PORT))],
                vault_tag: vault_tag.clone(),
                device_tag: None,
            });
        }
        let mut ad = Found {
            fullname: format!("lp-old.{SYNC_SERVICE}"),
            addrs: vec![SocketAddr::from(([192, 168, 3, 1], DEFAULT_PORT))],
            vault_tag,
            device_tag: Some(device_tag(&nk, &device, epoch)),
        };
        svc.inner.on_found(ad.clone());
        let old_name = ad.fullname.clone();
        ad.fullname = format!("lp-current.{SYNC_SERVICE}");
        svc.inner.on_found(ad.clone());
        svc.inner.on_removed(&old_name);

        let mut state = svc.inner.state.lock().unwrap();
        assert_eq!(state.peers.len(), MAX_UNKNOWN_DISCOVERIES + 1);
        let entry = &state.peers[&key];
        assert_eq!(entry.addrs, [trusted]);
        assert_eq!(entry.discovered_addrs(Instant::now()), ad.addrs);
        state.prune_discovery(Instant::now() + VISIBLE_FOR);
        assert_eq!(state.peers.len(), 1);
        assert_eq!(state.peers[&key].addrs, [trusted]);
        assert!(state.peers[&key].advertisement.is_none());
    }

    #[tokio::test]
    async fn queued_discovery_dials_leave_outbound_capacity_and_stop_on_shutdown() {
        let (svc, _, _, _, _) = service_of_a().await;
        let _discovery = svc
            .inner
            .discovery_outbound
            .acquire_many(MAX_DISCOVERY_OUTBOUND as u32)
            .await
            .unwrap();
        let key = PeerKey::Addr(SocketAddr::from(([192, 168, 1, 1], DEFAULT_PORT)));
        let mut entry = PeerEntry::new(None, Vec::new(), PeerSource::Mdns, false);
        entry.busy = true;
        svc.inner.state.lock().unwrap().peers.insert(key, entry);
        let inner = svc.inner.clone();
        let pending = tokio::spawn(async move { inner.dial(key).await });

        until(|| svc.sessions_running() == 1).await;
        assert_eq!(svc.inner.outbound.available_permits(), MAX_OUTBOUND);
        assert!(svc.shutdown_and_wait(Duration::from_secs(1)).await);
        assert!(pending.await.unwrap().is_none());
        let state = svc.inner.state.lock().unwrap();
        assert!(!state.peers[&key].busy);
        assert!(state.peers[&key].attempt.is_none());
    }

    fn pushy_state() -> SyncMsg {
        SyncMsg::State(State {
            now_ms: now_ms(),
            vv: vec![],
            listen: vec!["127.0.0.1:5555".into()],
            hints: vec![AddrHint {
                device: SigningKey::generate().unwrap().device_id(),
                addrs: vec!["127.0.0.1:6666".into()],
                seen_ms: now_ms(),
            }],
        })
    }

    fn stolen_auth(proof: &[SignedOp]) -> SyncMsg {
        SyncMsg::Auth(Auth {
            proto: PROTO_VERSION,
            format: OpVersion::V2.to_u8(),
            proof: proof.to_vec(),
        })
    }

    /// At most the `not_member` error. Over real TCP the error can be lost: the refusing side
    /// closes while the pushed `State` is still unread, and the reset may discard it. Never
    /// anything else (no `Auth`, `State` or ops).
    fn only_a_refusal(got: &[SyncMsg]) {
        assert!(got.len() <= 1, "{got:?}");
        for m in got {
            assert!(
                matches!(m, SyncMsg::Error { code, .. } if code == "not_member"),
                "{got:?}"
            );
        }
    }

    fn nothing_recorded(svc: &SyncService) {
        assert!(svc.replica().store().peers().unwrap().is_empty());
        assert!(svc.peers().is_empty(), "{:?}", svc.peers());
    }

    /// Inbound: a dialer that holds the network key but is no member (it replays B's proof)
    /// and pushes addresses anyway gets only an error, and nothing reaches the address book.
    #[tokio::test]
    async fn addresses_from_an_unverified_dialer_never_reach_the_address_book() {
        let (svc, nk, proof, v, _b) = service_of_a().await;
        let mut events = svc.subscribe();
        let c = Dev::new();
        let mut s = TcpStream::connect(("127.0.0.1", svc.port())).await.unwrap();
        dial_preamble(&mut s, PREAMBLE_SYNC).await.unwrap();
        let mut ch =
            SecureChannel::initiate(s, c.noise.secret(), &nk, &sync_prologue(&v, OpVersion::V2))
                .await
                .unwrap();
        ch.send(&stolen_auth(&proof)).await.unwrap();
        let _ = ch.send(&pushy_state()).await;
        let mut got = Vec::new();
        while let Ok(m) = ch.recv_within::<SyncMsg>(Duration::from_secs(2)).await {
            got.push(m);
        }
        only_a_refusal(&got);
        loop {
            match timeout(Duration::from_secs(5), events.recv()).await {
                Ok(Ok(SyncEvent::SyncFailed { .. })) => break,
                Ok(Ok(_)) => continue,
                other => panic!("no failure event: {other:?}"),
            }
        }
        nothing_recorded(&svc);
        svc.shutdown();
    }

    /// Outbound: a listener that is no member answers with a replayed proof and pushes state;
    /// the dial fails as `NotMember` and nothing reaches the address book.
    #[tokio::test]
    async fn addresses_from_an_unverified_listener_never_reach_the_address_book() {
        let (svc, nk, proof, v, _b) = service_of_a().await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let fake = tokio::spawn(async move {
            let c = Dev::new();
            let (mut s, _) = l.accept().await.unwrap();
            let mut pre = [0u8; 4];
            s.read_exact(&mut pre).await.unwrap();
            assert_eq!(&pre, PREAMBLE_SYNC);
            s.write_all(&pre).await.unwrap();
            let mut ch =
                SecureChannel::respond(s, c.noise.secret(), &nk, &sync_prologue(&v, OpVersion::V2))
                    .await
                    .unwrap();
            let first: SyncMsg = ch.recv().await.unwrap();
            assert!(matches!(first, SyncMsg::Auth(_)), "{first:?}");
            ch.send(&stolen_auth(&proof)).await.unwrap();
            let _ = ch.send(&pushy_state()).await;
            let mut got = Vec::new();
            while let Ok(m) = ch.recv_within::<SyncMsg>(Duration::from_secs(2)).await {
                got.push(m);
            }
            got
        });
        let err = svc.sync_with(addr, false).await.unwrap_err();
        assert!(matches!(err, SyncError::NotMember), "{err:?}");
        let got = fake.await.unwrap();
        only_a_refusal(&got);
        nothing_recorded(&svc);
        svc.shutdown();
    }

    /// The real listener refuses an older build's preambles (and garbage) with the marker and
    /// nothing else; a v2 dialer against a listener of an older build reports the version.
    #[tokio::test]
    async fn the_listener_refuses_old_preambles_and_the_dialer_reports_old_listeners() {
        let (svc, ..) = service_of_a().await;
        for pre in [b"LPS1", b"LPP1", b"XXXX"] {
            let mut s = TcpStream::connect(("127.0.0.1", svc.port())).await.unwrap();
            s.write_all(pre).await.unwrap();
            let mut got = Vec::new();
            timeout(Duration::from_secs(5), s.read_to_end(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, protocol::PREAMBLE_REFUSED, "{pre:?}");
        }
        // An older build reads 4 bytes and closes on a preamble it does not know.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut pre = [0u8; 4];
            let _ = s.read_exact(&mut pre).await;
        });
        let err = svc.sync_with(addr, false).await.unwrap_err();
        assert!(
            matches!(&err, SyncError::Version(m) if m.contains("different LocalPass version")),
            "{err:?}"
        );
        nothing_recorded(&svc);
        svc.shutdown();
    }

    async fn until(what: impl Fn() -> bool) {
        timeout(Duration::from_secs(5), async {
            while !what() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("in time");
    }

    /// `shutdown_and_wait` waits for sessions that were already running (an inbound connection
    /// and a dial, both separate tasks that `shutdown` does not abort), reports one that is
    /// still running at the deadline, and lets no new one start.
    #[tokio::test]
    async fn shutting_down_waits_for_running_sessions() {
        let (svc, ..) = service_of_a().await;
        let svc = Arc::new(svc);
        // Inbound: a connection that has sent nothing yet.
        let quiet = TcpStream::connect(("127.0.0.1", svc.port())).await.unwrap();
        until(|| svc.sessions_running() == 1).await;
        // Outbound: a listener that takes the preamble and answers only when told to.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut pre = [0u8; 4];
            s.read_exact(&mut pre).await.unwrap();
            let _ = wait.await;
            // Closing the connection ends the dial with an error.
        });
        let dial = {
            let svc = svc.clone();
            tokio::spawn(async move { svc.sync_with(addr, false).await })
        };
        until(|| svc.sessions_running() == 2).await;

        // Both still running at the deadline: reported, not waited for longer.
        assert!(!svc.shutdown_and_wait(Duration::from_millis(200)).await);
        assert_eq!(svc.sessions_running(), 2);
        // Nothing new starts once the gate is closed.
        let late = svc.sync_with(addr, false).await.unwrap_err();
        assert!(
            matches!(&late, SyncError::Protocol(m) if m.contains("stopping")),
            "{late:?}"
        );

        // The sessions end while it waits: it returns once both have.
        let waiter = {
            let svc = svc.clone();
            tokio::spawn(async move { svc.shutdown_and_wait(Duration::from_secs(10)).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiter.is_finished(), "it waits while sessions run");
        drop(quiet);
        let _ = go.send(());
        assert!(waiter.await.unwrap());
        assert_eq!(svc.sessions_running(), 0);
        assert!(dial.await.unwrap().is_err());
    }

    struct CountingHandler(Mutex<u32>);

    impl InviteHandler for CountingHandler {
        fn approve(
            &self,
            _request: JoinRequest,
        ) -> BoxFuture<std::result::Result<Option<JoinAccept>, String>> {
            *self.0.lock().unwrap() += 1;
            Box::pin(async { Ok(None) })
        }
    }

    /// Three wrong codes close the invite; the right code afterwards gets nowhere and no
    /// request ever reaches the user.
    #[tokio::test]
    async fn three_wrong_codes_close_the_invite() {
        let (svc, ..) = service_of_a().await;
        let handler = Arc::new(CountingHandler(Mutex::new(0)));
        svc.start_invite("12345678".into(), handler.clone())
            .unwrap();
        let mut events = svc.subscribe();
        let addr: SocketAddr = ([127, 0, 0, 1], svc.port()).into();
        let joiner = Dev::new();
        for left in (0..MAX_FAILED_ATTEMPTS).rev() {
            let err = pairing::join_via(
                &[addr],
                "87654321",
                &joiner.sk,
                &joiner.noise,
                "Laptop",
                "windows",
                OpVersion::V2,
            )
            .await
            .unwrap_err();
            assert!(matches!(err, SyncError::WrongCode), "{err:?}");
            loop {
                match timeout(Duration::from_secs(5), events.recv()).await {
                    Ok(Ok(SyncEvent::InviteWrongCode { attempts_left })) => {
                        assert_eq!(attempts_left, left);
                        break;
                    }
                    Ok(Ok(SyncEvent::InviteFinished { device: None, .. })) if left == 0 => break,
                    Ok(Ok(_)) => continue,
                    other => panic!("no invite event: {other:?}"),
                }
            }
        }
        assert!(!svc.invite_active());
        let res = pairing::join_via(
            &[addr],
            "12345678",
            &joiner.sk,
            &joiner.noise,
            "Laptop",
            "windows",
            OpVersion::V2,
        )
        .await;
        assert!(res.is_err());
        assert_eq!(*handler.0.lock().unwrap(), 0);
        svc.shutdown();
    }
}
