//! The LocalPass engine: one API for the desktop app, the Android worker and
//! the CLI. It owns the store, the unlocked session and the sync service.
//!
//! Sync runs whenever a vault exists, locked or not (it only moves
//! ciphertext). Unlocking decrypts the log into memory; locking wipes it.

/// Public for the integration tests, which open a backup to look inside it.
#[doc(hidden)]
pub mod backup;
pub mod credentials;
pub mod devices;
pub mod duplicates;
pub mod error;
pub mod format;
mod generation;
pub mod import_export;
pub mod items;
pub mod keys;
pub mod provider;
pub mod recovery;
pub mod secret;
mod session;
pub mod snapshot;
pub mod survivor;
pub mod webauthn_json;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use lp_core::cbor;
use lp_core::clock::{LamportClock, OpClock, OpTime};
use lp_core::crypto::{KdfParams, Key32, NoiseKeypair, SigningKey, derive_kek, random_bytes};
use lp_core::hlc::{Hlc, HlcClock, now_ms};
use lp_core::ids::{DeviceId, FolderId, ItemId, VaultId};
use lp_core::materialize::{ItemState, VaultState};
use lp_core::model::{DataOp, DeviceKeys, FieldSet, FieldValue, RosterOp, keys as fkeys};
use lp_core::op::{OpVersion, SignedOp, create_versioned_data_op, create_versioned_roster_op};
use lp_core::passgen::{self, PasswordOptions};
use lp_core::totp::TotpSpec;
use lp_store::Store;
use lp_sync::Replica;
use lp_sync::pairing::{self, JoinAccept, JoinRequest};
use lp_sync::protocol::MAX_PROOF_OPS;
use lp_sync::replica::META_JOIN_PROOF;
use lp_sync::service::{NetKeys, PeerSnapshot, SyncAttempt, SyncConfig, SyncEvent, SyncService};
use serde::Serialize;
use tokio::sync::{broadcast, oneshot};
use tracing::{info, warn};
use zeroize::Zeroizing;

pub use credentials::{
    LoginFill, LoginMatch, PasskeyAssertRequest, PasskeyAssertion, PasskeyCandidate,
    PasskeyCreateRequest, PasskeyCreated, SaveChange, SaveLoginOutcome, SavePlan, SaveStatus,
};
pub use devices::{DeviceInfo, InviteInfo, PairingRequest};
pub use duplicates::{DuplicateGroup, DuplicateItem};
pub use error::{EngineError, Result};
pub use format::{CURRENT_VAULT_FORMAT, FormatState, LEGACY_VAULT_FORMAT, LOGICAL_VAULT_FORMAT};
pub use import_export::ImportReport;
pub use items::{
    CardPatch, CustomFieldPatch, FieldPatch, FolderView, ItemDetail, ItemInput, ItemPatch,
    ItemQuery, ItemSecret, ItemSummary, ItemView, PasskeyView, TotpCode,
};
pub use recovery::{
    RecoveredFrom, RecoveryArchive, RecoveryCounts, RecoveryDevice, RecoveryEffects,
    RecoveryPreview, RecoveryReport, RecoveryReview, RecoverySource, RecoveryStatus,
    ThisDeviceInfo,
};
#[cfg(all(target_os = "linux", feature = "keyring"))]
pub use secret::SecretServiceKeys;
pub use secret::{
    DeviceSecretStore, FileSecretStore, KeyedProtector, LocalKeySource, LocalProtect,
    PlatformProtect, ProvidedSecret, platform_protector, protect_local, unprotect_local,
};
pub use survivor::{
    SurvivorChange, SurvivorEffects, SurvivorNewVault, SurvivorPreview, SurvivorReport,
    SurvivorSkipped, SurvivorThisVault,
};

use keys::{VaultKeys, meta};
use session::Unlocked;

const MIN_PASSWORD_LEN: usize = 8;

#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub data_dir: PathBuf,
    /// "windows", "android", …
    pub platform: String,
    pub sync: SyncConfig,
    /// Argon2id cost for new vaults and password changes.
    pub kdf: KdfParams,
    /// Approve join requests without asking (CLI `invite --yes`, tests).
    pub auto_approve_joins: bool,
    /// The format this engine treats as current. Always [`CURRENT_VAULT_FORMAT`] outside tests:
    /// only [`EngineConfig::with_current_vault_format`] (test builds) changes it.
    current_vault_format: u32,
}

impl EngineConfig {
    pub fn new(data_dir: impl Into<PathBuf>, platform: impl Into<String>) -> Self {
        Self {
            data_dir: data_dir.into(),
            platform: platform.into(),
            sync: SyncConfig::default(),
            kdf: KdfParams::DEFAULT,
            auto_approve_joins: false,
            current_vault_format: CURRENT_VAULT_FORMAT,
        }
    }

    /// The vault format this engine creates and syncs.
    pub fn current_vault_format(&self) -> u32 {
        self.current_vault_format
    }

    /// Tests only: pretend this build's current format is `format`, so a legacy vault becomes
    /// migration-required (or a marked one unsupported). Not reachable from a release build.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_current_vault_format(mut self, format: u32) -> Self {
        self.current_vault_format = format;
        self
    }
}

/// Defined in `lp-core` so the broker's clients can name it without the engine.
pub use lp_core::status::VaultStatus;

#[derive(Clone, Debug)]
pub enum EngineEvent {
    Status(VaultStatus),
    /// Items, folders or devices changed (locally or from sync).
    VaultChanged,
    Sync(SyncEvent),
    PairingRequest(PairingRequest),
    PairingFinished {
        device: Option<String>,
        error: Option<String>,
    },
    /// A recovery (or a survivor's rejoin) replaced this device's vault with a new one (vault
    /// and device ids in hex; this device has a new identity in the new vault).
    /// `Status(Unlocked)` and `VaultChanged` follow. Clients drop anything tied to the old vault
    /// or the old device id (browser sessions, a quick-unlock credential named after it).
    VaultReplaced {
        old_vault: String,
        new_vault: String,
        old_device: String,
        new_device: String,
    },
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    pub running: bool,
    pub port: Option<u16>,
    pub listen_addrs: Vec<String>,
    pub peers: Vec<PeerStatus>,
    pub invite_active: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerStatus {
    pub device: Option<String>,
    pub name: Option<String>,
    pub addrs: Vec<String>,
    pub source: String,
    pub visible: bool,
    pub busy: bool,
    pub last_ok_secs_ago: Option<u64>,
    pub failures: u32,
    pub last_error: Option<String>,
}

struct VaultCtx {
    vault_id: VaultId,
    me: DeviceId,
    /// Holds its own store handle: this generation's file, never another one.
    replica: Arc<Replica>,
    /// Network keys; missing if the device secret changed (repaired on unlock).
    net: Mutex<Option<(Key32, NoiseKeypair)>>,
    /// The stored format against this build's: fixed when the vault is loaded.
    format: FormatState,
    /// The op version of the vault's log: every op it stores, accepts or writes has it.
    op_version: OpVersion,
    /// The vault generation on disk (see `generation.rs`); 0 is `vault.db`.
    generation: u64,
    /// [`PHASE_LIVE`], [`PHASE_FROZEN`] (a recovery is replacing it) or [`PHASE_RETIRED`] (it
    /// was replaced: a ctx kept from before can no longer write).
    phase: AtomicU8,
}

const PHASE_LIVE: u8 = 0;
const PHASE_FROZEN: u8 = 1;
const PHASE_RETIRED: u8 = 2;

impl VaultCtx {
    fn new(
        vault_id: VaultId,
        me: DeviceId,
        replica: Arc<Replica>,
        net: Option<(Key32, NoiseKeypair)>,
        format: FormatState,
        op_version: OpVersion,
        generation: u64,
    ) -> Self {
        Self {
            vault_id,
            me,
            replica,
            net: Mutex::new(net),
            format,
            op_version,
            generation,
            phase: AtomicU8::new(PHASE_LIVE),
        }
    }

    /// Fails while a recovery replaces this vault, and for good once it was replaced.
    fn check_live(&self) -> Result<()> {
        match self.phase.load(Ordering::SeqCst) {
            PHASE_LIVE => Ok(()),
            PHASE_FROZEN => Err(EngineError::RecoveryInProgress),
            _ => Err(EngineError::VaultReplaced),
        }
    }

    /// `Ok` when ops may be appended and sync may run for this vault.
    fn check_writable(&self) -> Result<()> {
        self.check_live()?;
        self.format.check_writable()
    }
}

pub(crate) struct Inner {
    config: EngineConfig,
    secrets: Arc<dyn DeviceSecretStore>,
    /// The active generation's store. A recovery replaces the handle (never the store inside
    /// it), so a replica or ctx kept from before only ever reaches its own generation's file.
    store: RwLock<Arc<Mutex<Store>>>,
    events: broadcast::Sender<EngineEvent>,
    vault: RwLock<Option<Arc<VaultCtx>>>,
    session: Mutex<Option<Unlocked>>,
    sync: Mutex<Option<Arc<SyncService>>>,
    /// Someone asked for sync to stay on (`start_sync`) rather than for one round (`sync_once`): the
    /// background round must then leave the service running when it ends.
    sync_wanted: AtomicBool,
    /// A recovery preview is being made or is pending (`recovery.rs`): sync stays off so no
    /// incoming change makes the preview stale. Writes still work (and make it stale).
    sync_paused: AtomicBool,
    approvals: Mutex<BTreeMap<u64, oneshot::Sender<bool>>>,
    next_request: AtomicU64,
    /// The session generation (9.3b): grows on every unlock, lock and vault replacement, so an
    /// approval given in one session can be told apart from the next one. Changed only while the
    /// session lock is held (or the vault slot is being emptied).
    session_generation: AtomicU64,
    /// The one pending recovery preview (its secrets are wiped on drop).
    preview: Mutex<Option<recovery::Preview>>,
    /// The one open survivor review (`survivor.rs`): its staged generation is rolled back and
    /// its values wiped when it is dropped unused.
    survivor: Mutex<Option<survivor::Review>>,
    /// Serializes read-modify-write of the `generations` state file.
    generations: Mutex<()>,
    #[cfg(test)]
    hooks: Mutex<recovery::Hooks>,
}

#[derive(Clone)]
pub struct Engine {
    pub(crate) inner: Arc<Inner>,
}

impl Engine {
    pub fn open(config: EngineConfig, secrets: Arc<dyn DeviceSecretStore>) -> Result<Self> {
        std::fs::create_dir_all(&config.data_dir)?;
        // Finishes or rolls back an interrupted recovery first, so a partial generation is
        // never selected; then opens the active generation.
        let state = generation::resume(&config.data_dir)?;
        let store = Store::open(&generation::db_path(&config.data_dir, state.active))?;
        let (events, _) = broadcast::channel(256);
        let engine = Engine {
            inner: Arc::new(Inner {
                config,
                secrets,
                store: RwLock::new(Arc::new(Mutex::new(store))),
                events,
                vault: RwLock::new(None),
                session: Mutex::new(None),
                sync: Mutex::new(None),
                sync_wanted: AtomicBool::new(false),
                sync_paused: AtomicBool::new(false),
                approvals: Mutex::new(BTreeMap::new()),
                next_request: AtomicU64::new(1),
                session_generation: AtomicU64::new(0),
                preview: Mutex::new(None),
                survivor: Mutex::new(None),
                generations: Mutex::new(()),
                #[cfg(test)]
                hooks: Mutex::new(recovery::Hooks::default()),
            }),
        };
        engine.load_vault(state.active)?;
        Ok(engine)
    }

    fn load_vault(&self, generation: u64) -> Result<()> {
        let handle = self.store_handle();
        let (vault_id, genesis, me, net_blob, found) = {
            let store = handle.lock().expect("store");
            let Some(vault) = store.meta_get(meta::VAULT_ID)? else {
                return Ok(());
            };
            let genesis = store
                .meta_get(meta::GENESIS)?
                .ok_or_else(|| EngineError::Invalid("missing genesis".into()))?;
            let me = store
                .meta_get(meta::DEVICE_ID)?
                .ok_or_else(|| EngineError::Invalid("missing device id".into()))?;
            (
                VaultId::from_slice(&vault)?,
                DeviceId::from_slice(&genesis)?,
                DeviceId::from_slice(&me)?,
                store.meta_get(meta::KEYS_NET)?,
                format::decode(store.meta_get(format::META_VAULT_FORMAT)?.as_deref()),
            )
        };
        let format_state = format::classify(found, self.inner.config.current_vault_format);
        let op_version = match format::op_version(found) {
            Some(v) => v,
            // A format this build does not know is never unlocked, written or synced; read its
            // roster with its genesis op's own version so the device list still shows. Its ops
            // are not interpreted otherwise.
            None => handle
                .lock()
                .expect("store")
                .get_op(&genesis, 1)?
                .map_or(OpVersion::V1, |g| g.version()),
        };
        // A marker that does not match the stored genesis op's version fails here (no genesis).
        let replica = Arc::new(Replica::open(handle, vault_id, genesis, me, op_version)?);
        let net = match net_blob {
            Some(blob) => match self
                .inner
                .secrets
                .load_or_create()
                .and_then(|ds| keys::open_net(&ds, &vault_id, &me, &blob))
            {
                Ok(n) => Some(n),
                Err(e) => {
                    warn!(error = %e, "network keys unavailable until next unlock");
                    None
                }
            },
            None => None,
        };
        *self.inner.vault.write().expect("vault") = Some(Arc::new(VaultCtx::new(
            vault_id,
            me,
            replica,
            net,
            format_state,
            op_version,
            generation,
        )));
        if !format_state.is_current() {
            warn!(
                ?format_state,
                "vault format is not current: changes and sync are off"
            );
        }
        Ok(())
    }

    /// The active generation's store handle. Code that holds a ctx uses `ctx.replica.store()`
    /// instead, so it stays on that ctx's generation.
    fn store_handle(&self) -> Arc<Mutex<Store>> {
        self.inner.store.read().expect("store").clone()
    }

    fn with_store<T>(&self, f: impl FnOnce(&mut Store) -> T) -> T {
        let handle = self.store_handle();
        let mut store = handle.lock().expect("store");
        f(&mut store)
    }

    /// Whether `ctx` is still the vault this engine serves (a recovery replaces it).
    fn is_active(&self, ctx: &Arc<VaultCtx>) -> bool {
        self.inner
            .vault
            .read()
            .expect("vault")
            .as_ref()
            .is_some_and(|c| Arc::ptr_eq(c, ctx))
    }

    /// A panic can leave partially changed decrypted state behind. Never reuse
    /// that state: even status reads must discard it so auto-lock can proceed.
    fn session(&self) -> std::sync::MutexGuard<'_, Option<Unlocked>> {
        match self.inner.session.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                drop(guard.take());
                self.session_changed();
                self.inner.session.clear_poison();
                self.emit(EngineEvent::Status(VaultStatus::Locked));
                guard
            }
        }
    }

    fn ctx(&self) -> Result<Arc<VaultCtx>> {
        self.inner
            .vault
            .read()
            .expect("vault")
            .clone()
            .ok_or(EngineError::NoVault)
    }

    fn emit(&self, ev: EngineEvent) {
        let _ = self.inner.events.send(ev);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.inner.events.subscribe()
    }

    pub fn config(&self) -> &EngineConfig {
        &self.inner.config
    }

    /// Records that the session changed (unlocked, locked, replaced, or the vault left).
    pub(crate) fn session_changed(&self) {
        self.inner.session_generation.fetch_add(1, Ordering::SeqCst);
    }

    /// The session generation (9.3b): a number that changes on every unlock, lock and vault
    /// replacement (not the vault generation on disk, see `generation.rs`). Whoever asks the user
    /// to approve something records it with the question and accepts the answer only while it is
    /// unchanged, so a dialog left open over a lock (or a replacement) can no longer approve.
    pub fn session_generation(&self) -> u64 {
        self.inner.session_generation.load(Ordering::SeqCst)
    }

    /// The session generation and the status read together (under the session lock), so an
    /// unlock or lock cannot fall between the two reads.
    pub fn session_state(&self) -> (u64, VaultStatus) {
        let has_vault = self.inner.vault.read().expect("vault").is_some();
        let guard = self.session();
        let generation = self.session_generation();
        let status = if !has_vault {
            VaultStatus::NoVault
        } else if guard.is_some() {
            VaultStatus::Unlocked
        } else {
            VaultStatus::Locked
        };
        (generation, status)
    }

    pub fn status(&self) -> VaultStatus {
        if self.inner.vault.read().expect("vault").is_none() {
            VaultStatus::NoVault
        } else if self.session().is_some() {
            VaultStatus::Unlocked
        } else {
            VaultStatus::Locked
        }
    }

    /// The vault's format against this build's, or `None` without a vault.
    pub fn format_state(&self) -> Option<FormatState> {
        self.inner
            .vault
            .read()
            .expect("vault")
            .as_ref()
            .map(|c| c.format)
    }

    /// Fails with [`EngineError::MigrationRequired`] or [`EngineError::UnsupportedVaultFormat`]
    /// when this vault takes no changes and no sync. `Ok` without a vault (the operation itself
    /// then reports [`EngineError::NoVault`]). Callers that ask the user before a change call it
    /// first, so nobody is asked for a change that would be refused.
    pub fn ensure_writable(&self) -> Result<()> {
        match self.ctx() {
            Ok(ctx) => ctx.check_writable(),
            Err(_) => Ok(()),
        }
    }

    /// The format `create_vault` and `join` make: this engine's current one, which must be one
    /// this build can write. Always format 2 outside tests (tests may pick legacy to build
    /// fixtures); any other value is refused before anything is stored or sent.
    fn ensure_creates_current(&self) -> Result<(u32, OpVersion)> {
        let format = self.inner.config.current_vault_format;
        format::op_version(format)
            .map(|v| (format, v))
            .ok_or_else(|| {
                EngineError::Unsupported(format!(
                    "this version of LocalPass cannot create or join a vault in format {format}"
                ))
            })
    }

    /// The op version of this device's vault, if it has one.
    pub fn op_version(&self) -> Option<OpVersion> {
        self.ctx().ok().map(|c| c.op_version)
    }

    /// Whether a device can be removed with [`Engine::revoke`]: only in a legacy vault. In format
    /// 2 a device is removed by replacing the vault through recovery
    /// ([`Engine::recovery_preview`], [`Engine::recovery_commit`]).
    pub fn device_removal_supported(&self) -> bool {
        self.op_version() == Some(OpVersion::V1)
    }

    /// This device's id (hex), if it belongs to a vault.
    pub fn device_id(&self) -> Option<String> {
        self.ctx().ok().map(|c| c.me.to_hex())
    }

    pub fn device_name(&self) -> Option<String> {
        self.with_store(|s| s.meta_get(meta::DEVICE_NAME))
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
    }

    // ---- vault lifecycle ----

    /// Creates a new vault with this device as its first member. Leaves it unlocked.
    pub fn create_vault(&self, password: &str, device_name: &str) -> Result<()> {
        if self.status() != VaultStatus::NoVault {
            return Err(EngineError::AlreadyHasVault);
        }
        let (format, version) = self.ensure_creates_current()?;
        check_password(password)?;
        let vault_id = VaultId::random()?;
        let sk = SigningKey::generate()?;
        let noise = NoiseKeypair::generate()?;
        let keys = VaultKeys {
            vk: Key32::random()?,
            nk: Key32::random()?,
            noise: noise.clone(),
            sk,
        };
        let device_keys = DeviceKeys::new(&keys.sk, &vault_id, noise.public());
        let genesis = create_versioned_roster_op(
            version,
            vault_id,
            &keys.sk,
            1,
            &RosterOp::Genesis {
                vault_id,
                keys: device_keys,
                created_ms: now_ms(),
            },
        )?;
        let me = keys.sk.device_id();
        self.persist_new_vault(
            format,
            vault_id,
            me,
            keys,
            password,
            device_name,
            &[genesis],
            None,
        )?;
        self.write_device_meta(device_name)?;
        info!("vault created");
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_new_vault(
        &self,
        format: u32,
        vault_id: VaultId,
        genesis: DeviceId,
        keys: VaultKeys,
        password: &str,
        device_name: &str,
        initial_ops: &[SignedOp],
        join_proof: Option<&[SignedOp]>,
    ) -> Result<()> {
        let me = keys.sk.device_id();
        let op_version = format::op_version(format)
            .ok_or_else(|| EngineError::Unsupported(format!("unknown vault format {format}")))?;
        if initial_ops.iter().any(|op| op.version() != op_version) {
            return Err(EngineError::Invalid(
                "the vault's ops do not match its format".into(),
            ));
        }
        let salt: [u8; 16] = random_bytes()?;
        let kek = derive_kek(password, &salt, self.inner.config.kdf)?;
        let handle = self.store_handle();
        self.write_new_vault(
            &handle,
            NewVault {
                format,
                vault_id,
                genesis,
                keys: &keys,
                salt: &salt,
                kek: &kek,
                device_name,
                initial_ops,
                join_proof,
            },
        )?;
        let replica = Arc::new(Replica::open(handle, vault_id, genesis, me, op_version)?);
        let ctx = Arc::new(VaultCtx::new(
            vault_id,
            me,
            replica.clone(),
            Some((keys.nk.clone(), keys.noise.clone())),
            // `create_vault` and `join` pass this engine's current format, so this is `Current`.
            format::classify(format, self.inner.config.current_vault_format),
            op_version,
            generation::load(&self.inner.config.data_dir)?.active,
        ));
        *self.inner.vault.write().expect("vault") = Some(ctx);
        let clock = match op_version {
            OpVersion::V1 => OpClock::Legacy(HlcClock::new(Hlc::default())),
            OpVersion::V2 => OpClock::Logical(LamportClock::new(0)),
        };
        let session = Unlocked::load(keys.vk, keys.sk, &replica, clock)?;
        {
            let mut guard = self.session();
            *guard = Some(session);
            self.session_changed();
        }
        self.emit(EngineEvent::Status(VaultStatus::Unlocked));
        Ok(())
    }

    /// Writes a new vault into `handle`'s store: its initial ops, then its keys and meta in one
    /// transaction with the vault id last (its presence marks a complete vault). `keys.vault`
    /// is sealed with `kek` (derived from the master password and `salt` with this engine's KDF
    /// parameters), `keys.net` with the device secret. Used for the active generation
    /// ([`Engine::persist_new_vault`]) and for a survivor's staged generation (`survivor.rs`).
    pub(crate) fn write_new_vault(
        &self,
        handle: &Arc<Mutex<Store>>,
        v: NewVault<'_>,
    ) -> Result<()> {
        let me = v.keys.sk.device_id();
        let format_marker = format::encode(v.format);
        let vault_blob = keys::seal_vault_keys(v.kek, b"vault", &v.vault_id, v.keys)?;
        let ds = self.inner.secrets.load_or_create()?;
        let net_blob = keys::seal_net(&ds, &v.vault_id, &me, &v.keys.nk, &v.keys.noise)?;
        let params_cbor = cbor::to_vec(&self.inner.config.kdf)?;
        let proof_cbor = v.join_proof.map(cbor::to_vec).transpose()?;
        let mut store = handle.lock().expect("store");
        store.append_batch(v.initial_ops, now_ms())?;
        let mut entries: Vec<(&str, &[u8])> = vec![
            (meta::GENESIS, v.genesis.as_bytes()),
            (meta::DEVICE_ID, me.as_bytes()),
            (meta::DEVICE_NAME, v.device_name.as_bytes()),
            (meta::KDF_PARAMS, &params_cbor),
            (meta::KDF_SALT, v.salt),
            (meta::KEYS_VAULT, &vault_blob),
            (meta::KEYS_NET, &net_blob),
        ];
        if let Some(p) = &proof_cbor {
            entries.push((META_JOIN_PROOF, p));
        }
        // A legacy vault has no marker (absent = legacy); every later format stores it in
        // the same transaction as its keys and before the vault id that completes it.
        if v.format != LEGACY_VAULT_FORMAT {
            entries.push((format::META_VAULT_FORMAT, &format_marker));
        }
        // The vault id goes last: its presence marks a complete vault.
        entries.push((meta::VAULT_ID, v.vault_id.as_bytes()));
        store.meta_set_many(&entries)?;
        Ok(())
    }

    /// Unlocks with the master password (runs Argon2id: call off the UI thread).
    pub fn unlock(&self, password: &str) -> Result<()> {
        let ctx = self.ctx()?;
        ctx.format.check_readable()?;
        if self.status() == VaultStatus::Unlocked {
            return Ok(());
        }
        let (salt, params, blob) = unlock_meta(&ctx)?;
        let kek = derive_kek(password, &salt, params)?;
        let keys = keys::open_vault_keys(&kek, b"vault", &ctx.vault_id, &ctx.me, &blob)?;
        self.finish_unlock(&ctx, keys)
    }

    /// Checks the master password without changing any state (the vault stays locked or
    /// unlocked as it is). `Ok(false)` is a wrong password; runs Argon2id: call off the UI thread.
    pub fn verify_password(&self, password: &str) -> Result<bool> {
        let ctx = self.ctx()?;
        ctx.format.check_readable()?;
        let (salt, params, blob) = unlock_meta(&ctx)?;
        let kek = derive_kek(password, &salt, params)?;
        match keys::open_vault_keys(&kek, b"vault", &ctx.vault_id, &ctx.me, &blob) {
            Ok(_) => Ok(true),
            Err(EngineError::WrongPassword) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn finish_unlock(&self, ctx: &Arc<VaultCtx>, keys: VaultKeys) -> Result<()> {
        // A replaced vault gets no session.
        if ctx.phase.load(Ordering::SeqCst) == PHASE_RETIRED {
            return Err(EngineError::VaultReplaced);
        }
        {
            let mut net = ctx.net.lock().expect("net");
            if net.is_none() {
                let ds = self.inner.secrets.load_or_create()?;
                let blob = keys::seal_net(&ds, &ctx.vault_id, &ctx.me, &keys.nk, &keys.noise)?;
                ctx.replica.store().meta_set(meta::KEYS_NET, &blob)?;
                *net = Some((keys.nk.clone(), keys.noise.clone()));
                info!("network keys repaired");
            }
        }
        let clock = load_clock(ctx)?;
        let session = Unlocked::load(keys.vk, keys.sk, &ctx.replica, clock)?;
        {
            let mut guard = self.session();
            if !self.is_active(ctx) {
                return Err(EngineError::VaultReplaced);
            }
            *guard = Some(session);
            self.session_changed();
        }
        self.emit(EngineEvent::Status(VaultStatus::Unlocked));
        self.emit(EngineEvent::VaultChanged);
        Ok(())
    }

    /// Wipes decrypted data from memory. Sync keeps running. A pending recovery preview is
    /// discarded.
    pub fn lock(&self) {
        self.discard_preview(true);
        // An open survivor review needs this session: it is rolled back first.
        self.discard_survivor_review();
        let was = {
            let mut guard = self.session();
            let was = guard.take();
            if was.is_some() {
                self.session_changed();
            }
            was
        };
        if was.is_some() {
            drop(was);
            self.emit(EngineEvent::Status(VaultStatus::Locked));
        }
    }

    pub fn change_master_password(&self, old: &str, new: &str) -> Result<()> {
        check_password(new)?;
        let ctx = self.ctx()?;
        // Rewraps the local keys (meta only, no op): allowed while a migration is pending, not
        // while a recovery (which reuses the current password) replaces the vault.
        ctx.format.check_readable()?;
        ctx.check_live()?;
        let (salt, params, blob) = unlock_meta(&ctx)?;
        let keys = keys::open_vault_keys(
            &derive_kek(old, &salt, params)?,
            b"vault",
            &ctx.vault_id,
            &ctx.me,
            &blob,
        )?;
        let new_salt: [u8; 16] = random_bytes()?;
        let new_params = self.inner.config.kdf;
        let new_blob = keys::seal_vault_keys(
            &derive_kek(new, &new_salt, new_params)?,
            b"vault",
            &ctx.vault_id,
            &keys,
        )?;
        let params_cbor = cbor::to_vec(&new_params)?;
        ctx.replica.store().meta_set_many(&[
            (meta::KDF_SALT, &new_salt),
            (meta::KDF_PARAMS, &params_cbor),
            (meta::KEYS_VAULT, &new_blob),
        ])?;
        Ok(())
    }

    // ---- quick unlock (biometrics) ----

    /// Stores the vault keys sealed with a platform-protected quick-unlock key.
    pub fn quick_unlock_enable(&self, quick_key: &Key32) -> Result<()> {
        let ctx = self.ctx()?;
        ctx.format.check_readable()?;
        ctx.check_live()?;
        self.with_session(|s, ctx| {
            let (nk, noise) = ctx
                .net
                .lock()
                .expect("net")
                .clone()
                .ok_or(EngineError::Locked)?;
            let keys = VaultKeys {
                vk: s.vk.clone(),
                sk: SigningKey::from_bytes(&s.sk.to_bytes()),
                nk,
                noise,
            };
            let blob = keys::seal_vault_keys(quick_key, b"quick", &ctx.vault_id, &keys)?;
            ctx.replica.store().meta_set(meta::KEYS_QUICK, &blob)?;
            Ok(())
        })
    }

    pub fn quick_unlock_disable(&self) -> Result<()> {
        Ok(self.with_store(|s| s.meta_delete(meta::KEYS_QUICK))?)
    }

    pub fn quick_unlock_enabled(&self) -> bool {
        self.with_store(|s| s.meta_get(meta::KEYS_QUICK))
            .ok()
            .flatten()
            .is_some()
    }

    pub fn unlock_quick(&self, quick_key: &Key32) -> Result<()> {
        let ctx = self.ctx()?;
        ctx.format.check_readable()?;
        let blob = ctx
            .replica
            .store()
            .meta_get(meta::KEYS_QUICK)?
            .ok_or_else(|| EngineError::Invalid("quick unlock is off".into()))?;
        let keys = keys::open_vault_keys(quick_key, b"quick", &ctx.vault_id, &ctx.me, &blob)?;
        self.finish_unlock(&ctx, keys)
    }

    /// Removes this device from its vault locally: deletes all data and keys of the active
    /// generation. Recovery archives (earlier generations) stay where they are; they are
    /// removed only with [`Engine::delete_recovery_archive`].
    pub fn leave_vault(&self) -> Result<()> {
        // Not in the middle of a recovery: it would activate a new generation after this.
        if let Ok(ctx) = self.ctx()
            && ctx.phase.load(Ordering::SeqCst) == PHASE_FROZEN
        {
            return Err(EngineError::RecoveryInProgress);
        }
        self.stop_sync();
        self.lock();
        *self.inner.vault.write().expect("vault") = None;
        self.session_changed();
        self.with_store(|s| s.wipe())?;
        self.inner.secrets.delete()?;
        self.emit(EngineEvent::Status(VaultStatus::NoVault));
        Ok(())
    }

    // ---- session helpers ----

    fn with_session<T>(&self, f: impl FnOnce(&mut Unlocked, &VaultCtx) -> Result<T>) -> Result<T> {
        let ctx = self.ctx()?;
        self.with_ctx_session(&ctx, f)
    }

    /// [`Engine::with_session`] for a ctx taken earlier: fails without touching anything when
    /// a recovery replaced that vault meanwhile (the session belongs to the active one).
    fn with_ctx_session<T>(
        &self,
        ctx: &Arc<VaultCtx>,
        f: impl FnOnce(&mut Unlocked, &VaultCtx) -> Result<T>,
    ) -> Result<T> {
        let mut guard = self.session();
        if !self.is_active(ctx) {
            return Err(EngineError::VaultReplaced);
        }
        let s = guard.as_mut().ok_or(EngineError::Locked)?;
        // Ops may have arrived through sync since we last looked.
        if s.seen_version != ctx.replica.version() {
            s.catch_up(&ctx.replica)?;
        }
        f(s, ctx)
    }

    fn write_data(s: &mut Unlocked, ctx: &VaultCtx, op: DataOp<OpTime>) -> Result<()> {
        Self::write_data_with_meta(s, ctx, op, &[])
    }

    fn write_data_with_meta(
        s: &mut Unlocked,
        ctx: &VaultCtx,
        op: DataOp<OpTime>,
        local_meta: &[(&str, &[u8])],
    ) -> Result<()> {
        // Every public write checks first; this is the backstop before any op is signed.
        ctx.check_writable()?;
        // Format 2: the Lamport value is stored before the op that uses it, so after a crash
        // the clock never hands it out again (the op, if it was written, also carries it).
        if let Some(OpTime::Logical(t)) = op.time() {
            ctx.replica
                .store()
                .meta_set(meta::CLOCK_LAMPORT, &t.lamport.to_be_bytes())?;
        }
        let build =
            |seq| create_versioned_data_op(ctx.op_version, ctx.vault_id, &s.vk, &s.sk, seq, &op);
        let seq = if local_meta.is_empty() {
            ctx.replica.append_local(build)?.seq()
        } else {
            let signed = ctx
                .replica
                .append_local_data_batch(local_meta, |seq| Ok(vec![build(seq)?]))?;
            signed[0].seq()
        };
        s.state.apply(ctx.me, seq, &op);
        s.applied.insert(ctx.me, seq);
        Ok(())
    }

    /// Persists the legacy clock, nudges sync and tells the UI.
    fn after_local_write(&self) {
        let hlc = self.session().as_ref().and_then(|s| s.clock.last_hlc());
        if let Some(h) = hlc
            && let Ok(bytes) = cbor::to_vec(&h)
            && let Ok(ctx) = self.ctx()
            && ctx.check_live().is_ok()
        {
            let _ = ctx.replica.store().meta_set(meta::HLC_LAST, &bytes);
        }
        if let Some(sync) = self.sync_service() {
            sync.notify_local_change();
        }
        self.emit(EngineEvent::VaultChanged);
    }

    fn write_device_meta(&self, name: &str) -> Result<()> {
        self.ensure_writable()?;
        let platform = self.inner.config.platform.clone();
        self.with_session(|s, ctx| {
            let hlc = s.tick()?;
            Self::write_data_with_meta(
                s,
                ctx,
                DataOp::DeviceMetaSet {
                    device: ctx.me,
                    hlc,
                    name: name.to_string(),
                    platform,
                },
                &[(meta::DEVICE_NAME, name.as_bytes())],
            )
        })?;
        self.after_local_write();
        Ok(())
    }

    /// Applies ops that arrived through sync to the unlocked session.
    pub fn catch_up(&self) -> Result<bool> {
        let ctx = self.ctx()?;
        let mut guard = self.session();
        // Replaced meanwhile: the session is the new vault's, the ctx the old one's.
        if !self.is_active(&ctx) {
            return Ok(false);
        }
        match guard.as_mut() {
            Some(s) => s.catch_up(&ctx.replica),
            None => Ok(false),
        }
    }

    // ---- items ----

    pub fn list_items(&self, query: &ItemQuery) -> Result<Vec<ItemSummary>> {
        self.with_session(|s, _| {
            let mut out: Vec<ItemSummary> = s
                .state
                .items
                .values()
                .filter(|i| items::matches(i, query))
                .map(items::summary)
                .collect();
            out.sort_by_key(|i| (!i.favorite, i.title.to_lowercase()));
            Ok(out)
        })
    }

    fn with_item<T>(
        &self,
        id: &str,
        f: impl FnOnce(&VaultState, &ItemState) -> Result<T>,
    ) -> Result<T> {
        let id = ItemId::parse(id)?;
        self.with_session(|s, _| {
            let item = s
                .state
                .items
                .get(&id)
                .ok_or_else(|| EngineError::NotFound("item".into()))?;
            if item.text(fkeys::KIND) == Some("file") {
                return Err(EngineError::Invalid(
                    "this item type is no longer supported".into(),
                ));
            }
            f(&s.state, item)
        })
    }

    pub fn get_item(&self, id: &str) -> Result<ItemView> {
        self.with_item(id, |state, item| Ok(items::view(state, item)))
    }

    pub fn item_detail(&self, id: &str) -> Result<ItemDetail> {
        self.with_item(id, |state, item| Ok(items::detail(state, item)))
    }

    pub fn reveal_item_secret(&self, id: &str, secret: &ItemSecret) -> Result<String> {
        self.with_item(id, |_, item| items::reveal(item, secret))
    }

    /// Writes only requested fields, using the current state under the session lock.
    pub fn patch_item(&self, id: &str, patch: &ItemPatch) -> Result<()> {
        self.ensure_writable()?;
        let id = ItemId::parse(id)?;
        let changed = self.with_session(|s, ctx| {
            let item = s
                .state
                .items
                .get(&id)
                .ok_or_else(|| EngineError::NotFound("item".into()))?;
            if item.text(fkeys::KIND) == Some("file") {
                return Err(EngineError::Invalid(
                    "this item type is no longer supported".into(),
                ));
            }
            let fields = items::patch_fields(item, patch)?;
            if fields.is_empty() {
                return Ok(false);
            }
            let hlc = s.tick()?;
            Self::write_data(
                s,
                ctx,
                DataOp::ItemSet {
                    item: id,
                    hlc,
                    fields,
                },
            )?;
            Ok(true)
        })?;
        if changed {
            self.after_local_write();
        }
        Ok(())
    }

    /// Creates (no id) or updates an item. Only changed fields are written.
    pub fn save_item(&self, input: &ItemInput) -> Result<String> {
        self.ensure_writable()?;
        let desired = items::input_fields(input)?;
        let (id, changed) = self.with_session(|s, ctx| {
            let (id, sets) = match input.id.as_deref().filter(|i| !i.is_empty()) {
                Some(raw) => {
                    let id = ItemId::parse(raw)?;
                    let cur = s
                        .state
                        .items
                        .get(&id)
                        .ok_or_else(|| EngineError::NotFound("item".into()))?;
                    if cur.text(fkeys::KIND) == Some("file") {
                        return Err(EngineError::Invalid(
                            "this item type is no longer supported".into(),
                        ));
                    }
                    (id, items::diff(cur, desired))
                }
                None => (
                    ItemId::random()?,
                    desired
                        .into_iter()
                        .filter(|(_, v)| !v.is_null())
                        .map(|(key, value)| FieldSet {
                            key,
                            value,
                            base: None,
                        })
                        .collect(),
                ),
            };
            if sets.is_empty() {
                return Ok((id, false));
            }
            let hlc = s.tick()?;
            Self::write_data(
                s,
                ctx,
                DataOp::ItemSet {
                    item: id,
                    hlc,
                    fields: sets,
                },
            )?;
            Ok((id, true))
        })?;
        if changed {
            self.after_local_write();
        }
        Ok(id.to_string())
    }

    fn set_flag(&self, id: &str, key: &str, value: bool) -> Result<()> {
        self.ensure_writable()?;
        let id = ItemId::parse(id)?;
        self.with_session(|s, ctx| {
            let item = s
                .state
                .items
                .get(&id)
                .ok_or_else(|| EngineError::NotFound("item".into()))?;
            let base = item.winner(key).map(|w| w.stamp.op_ref());
            let hlc = s.tick()?;
            let fields = vec![FieldSet {
                key: key.to_string(),
                value: FieldValue::Bool(value),
                base,
            }];
            Self::write_data(
                s,
                ctx,
                DataOp::ItemSet {
                    item: id,
                    hlc,
                    fields,
                },
            )
        })?;
        self.after_local_write();
        Ok(())
    }

    /// Moves an item to the trash (recoverable).
    pub fn trash_item(&self, id: &str) -> Result<()> {
        self.set_flag(id, fkeys::TRASHED, true)
    }

    pub fn restore_item(&self, id: &str) -> Result<()> {
        self.set_flag(id, fkeys::TRASHED, false)
    }

    pub fn set_favorite(&self, id: &str, favorite: bool) -> Result<()> {
        self.set_flag(id, fkeys::FAVORITE, favorite)
    }

    /// Deletes an item permanently on every device.
    pub fn purge_item(&self, id: &str) -> Result<()> {
        self.ensure_writable()?;
        let id = ItemId::parse(id)?;
        self.with_session(|s, ctx| {
            if !s.state.items.contains_key(&id) {
                return Err(EngineError::NotFound("item".into()));
            }
            let hlc = s.tick()?;
            Self::write_data(s, ctx, DataOp::ItemPurge { item: id, hlc })
        })?;
        self.after_local_write();
        Ok(())
    }

    pub fn empty_trash(&self) -> Result<usize> {
        self.ensure_writable()?;
        let trashed: Vec<ItemId> = self.with_session(|s, _| {
            Ok(s.state
                .items
                .values()
                .filter(|i| i.is_trashed())
                .map(|i| i.id)
                .collect())
        })?;
        for id in &trashed {
            self.purge_item(&id.to_string())?;
        }
        Ok(trashed.len())
    }

    /// Keeps `chosen` (an op id from `ItemView.conflicts`) as the field's value.
    pub fn resolve_conflict(&self, id: &str, field: &str, chosen: &str) -> Result<()> {
        self.ensure_writable()?;
        let id = ItemId::parse(id)?;
        let chosen = items::decode_op_ref(chosen)?;
        self.with_session(|s, ctx| {
            let item = s
                .state
                .items
                .get(&id)
                .ok_or_else(|| EngineError::NotFound("item".into()))?;
            let entries = item
                .fields
                .get(field)
                .ok_or_else(|| EngineError::NotFound("field".into()))?;
            let pick = entries
                .iter()
                .find(|e| e.stamp.op_ref() == chosen)
                .ok_or_else(|| EngineError::NotFound("value".into()))?;
            let winner = entries.last().expect("non-empty").stamp.op_ref();
            let fields = vec![FieldSet {
                key: field.to_string(),
                value: pick.value.clone(),
                base: Some(winner),
            }];
            let hlc = s.tick()?;
            Self::write_data(
                s,
                ctx,
                DataOp::ItemSet {
                    item: id,
                    hlc,
                    fields,
                },
            )
        })?;
        self.after_local_write();
        Ok(())
    }

    /// Secret value of a field for copying (`totp` yields the current code).
    pub fn field_secret(&self, id: &str, field: &str) -> Result<Zeroizing<String>> {
        if field == "file.key" {
            return Err(EngineError::Invalid("this field cannot be copied".into()));
        }
        if field == fkeys::PASSKEY_PRIVATE_KEY {
            // Only a backup carries it (see import_export.rs); the interface never copies it.
            return Err(EngineError::Invalid(
                "a passkey's private key cannot be copied".into(),
            ));
        }
        let id = ItemId::parse(id)?;
        self.with_session(|s, _| {
            let item = s
                .state
                .items
                .get(&id)
                .ok_or_else(|| EngineError::NotFound("item".into()))?;
            let value = item
                .get(field)
                .ok_or_else(|| EngineError::NotFound("field".into()))?;
            let text = match (field, value) {
                (fkeys::TOTP, FieldValue::Text(uri)) => {
                    TotpSpec::parse(uri)?.code_at(now_ms() / 1000)
                }
                (_, FieldValue::Text(t)) => t.clone(),
                (_, FieldValue::Custom(c)) => c.value.clone(),
                (_, FieldValue::List(l)) => l.join("\n"),
                _ => return Err(EngineError::Invalid("field has no copyable value".into())),
            };
            Ok(Zeroizing::new(text))
        })
    }

    pub fn totp_code(&self, id: &str) -> Result<TotpCode> {
        let id = ItemId::parse(id)?;
        self.with_session(|s, _| {
            let item = s
                .state
                .items
                .get(&id)
                .ok_or_else(|| EngineError::NotFound("item".into()))?;
            let uri = item
                .text(fkeys::TOTP)
                .ok_or_else(|| EngineError::NotFound("2FA secret".into()))?;
            let spec = TotpSpec::parse(uri)?;
            let now = now_ms() / 1000;
            Ok(TotpCode {
                code: spec.code_at(now),
                period: spec.period,
                remaining: spec.seconds_remaining(now),
            })
        })
    }

    pub fn generate_password(opts: &PasswordOptions) -> Result<Zeroizing<String>> {
        Ok(passgen::generate_password(opts)?)
    }

    // ---- folders ----

    pub fn folders(&self) -> Result<Vec<FolderView>> {
        self.with_session(|s, _| {
            let mut out: Vec<FolderView> = s
                .state
                .folders
                .iter()
                .filter_map(|(id, f)| {
                    let name = f.name.clone()?;
                    let id_s = id.to_string();
                    let items = s
                        .state
                        .items
                        .values()
                        .filter(|i| !i.is_trashed() && i.text(fkeys::FOLDER) == Some(id_s.as_str()))
                        .count();
                    Some(FolderView {
                        id: id_s,
                        name,
                        items,
                    })
                })
                .collect();
            out.sort_by_key(|f| f.name.to_lowercase());
            Ok(out)
        })
    }

    /// Creates (no id) or renames a folder.
    pub fn save_folder(&self, id: Option<&str>, name: &str) -> Result<String> {
        self.ensure_writable()?;
        let name = name.trim();
        if name.is_empty() {
            return Err(EngineError::Invalid("folder name is required".into()));
        }
        let folder = match id {
            Some(id) => FolderId::parse(id)?,
            None => FolderId::random()?,
        };
        self.with_session(|s, ctx| {
            let hlc = s.tick()?;
            Self::write_data(
                s,
                ctx,
                DataOp::FolderSet {
                    folder,
                    hlc,
                    name: Some(name.to_string()),
                },
            )
        })?;
        self.after_local_write();
        Ok(folder.to_string())
    }

    pub fn delete_folder(&self, id: &str) -> Result<()> {
        self.ensure_writable()?;
        let folder = FolderId::parse(id)?;
        self.with_session(|s, ctx| {
            let hlc = s.tick()?;
            Self::write_data(
                s,
                ctx,
                DataOp::FolderSet {
                    folder,
                    hlc,
                    name: None,
                },
            )
        })?;
        self.after_local_write();
        Ok(())
    }

    // ---- devices ----

    pub fn devices(&self) -> Result<Vec<DeviceInfo>> {
        let ctx = self.ctx()?;
        let view = ctx.replica.view();
        let rows = ctx.replica.store().peers()?;
        let online: Vec<DeviceId> = self
            .sync_service()
            .map(|s| {
                s.peers()
                    .into_iter()
                    .filter(|p| p.visible || p.last_ok_secs_ago.is_some_and(|a| a < 120))
                    .filter_map(|p| p.device)
                    .collect()
            })
            .unwrap_or_default();
        let names: BTreeMap<DeviceId, (String, String)> = self
            .session()
            .as_ref()
            .map(|s| {
                s.state
                    .devices
                    .iter()
                    .map(|(id, d)| (*id, (d.name.clone(), d.platform.clone())))
                    .collect()
            })
            .unwrap_or_default();
        let my_name = self.device_name().unwrap_or_default();
        let removal = ctx.op_version == OpVersion::V1;
        let label = |id: &DeviceId| -> String {
            names
                .get(id)
                .map(|n| n.0.clone())
                .or_else(|| (*id == ctx.me).then(|| my_name.clone()))
                .unwrap_or_else(|| format!("Device {}", &id.fingerprint()[..4]))
        };
        let mut out: Vec<DeviceInfo> = view
            .devices()
            .map(|(id, rec)| {
                let row = rows.iter().find(|r| r.device == *id);
                DeviceInfo {
                    id: id.to_hex(),
                    fingerprint: id.fingerprint(),
                    name: label(id),
                    platform: names.get(id).map(|n| n.1.clone()).unwrap_or_default(),
                    status: devices::status_name(rec.status).to_string(),
                    this_device: *id == ctx.me,
                    genesis: rec.is_genesis,
                    added_by: rec.added_by.as_ref().map(label),
                    added_ms: rec.added_ms,
                    last_seen_ms: row.and_then(|r| r.last_seen_ms),
                    last_sync_ms: row.and_then(|r| r.last_sync_ms),
                    last_error: row.and_then(|r| r.last_error.clone()),
                    online: online.contains(id),
                    addrs: row.map(|r| r.addrs.clone()).unwrap_or_default(),
                    removable: removal
                        && *id != ctx.me
                        && rec.status == lp_core::roster::DeviceStatus::Active,
                }
            })
            .collect();
        out.sort_by_key(|d| (!d.this_device, d.status != "active", d.name.to_lowercase()));
        Ok(out)
    }

    pub fn rename_this_device(&self, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() {
            return Err(EngineError::Invalid("device name is required".into()));
        }
        self.write_device_meta(name)
    }

    /// Revokes a lost device on every member. It can no longer connect, and
    /// devices it adds afterwards are void.
    ///
    /// Legacy vaults only. In format 2 revocation ops change no membership (audit M-1), so this
    /// refuses before anything is written: a device is removed by replacing the vault.
    pub fn revoke(&self, device: &str) -> Result<()> {
        self.ensure_writable()?;
        if self.ctx()?.op_version != OpVersion::V1 {
            return Err(EngineError::Unsupported(
                "removing a single device is not available in this vault format: a device is \
                 removed by replacing the vault through recovery, after which the devices to \
                 keep join the new vault again"
                    .into(),
            ));
        }
        let target = DeviceId::from_hex(device)?;
        self.with_session(|s, ctx| {
            ctx.check_writable()?;
            if target == ctx.me {
                return Err(EngineError::Invalid(
                    "to remove this device, use 'leave vault'".into(),
                ));
            }
            if !ctx.replica.view().is_known(&target) {
                return Err(EngineError::NotFound("device".into()));
            }
            let cutoff_seq = ctx.replica.store().max_seq(&target)?;
            let op = RosterOp::DeviceRevoked {
                device: target,
                cutoff_seq,
                revoked_ms: now_ms(),
            };
            ctx.replica.append_local(|seq| {
                create_versioned_roster_op(ctx.op_version, ctx.vault_id, &s.sk, seq, &op)
            })?;
            s.catch_up(&ctx.replica)?;
            Ok(())
        })?;
        self.after_local_write();
        Ok(())
    }

    // ---- pairing ----

    /// Opens an invite. Show `code_display` / `qr_svg` to the user.
    pub fn invite_start(&self) -> Result<InviteInfo> {
        self.ensure_writable()?;
        if self.status() != VaultStatus::Unlocked {
            return Err(EngineError::Locked);
        }
        let sync = self.sync_service().ok_or(EngineError::SyncNotRunning)?;
        let code = pairing::generate_code()?;
        let handler = Arc::new(devices::EngineInviteHandler {
            engine: Arc::downgrade(&self.inner),
        });
        sync.start_invite(code.clone(), handler)?;
        let addrs: Vec<String> = sync
            .listen_addrs()
            .iter()
            .map(ToString::to_string)
            .collect();
        let qr_text = format!("localpass://pair?c={code}&a={}", addrs.join(","));
        Ok(InviteInfo {
            code_display: pairing::format_code(&code),
            code,
            qr_svg: devices::qr_svg(&qr_text)?,
            qr_text,
            addrs,
            expires_in_secs: pairing::INVITE_TTL.as_secs(),
        })
    }

    pub fn invite_cancel(&self) {
        if let Some(s) = self.sync_service() {
            s.cancel_invite();
        }
        for (_, tx) in std::mem::take(&mut *self.inner.approvals.lock().expect("approvals")) {
            let _ = tx.send(false);
        }
    }

    /// Answers a [`EngineEvent::PairingRequest`].
    pub fn invite_respond(&self, request_id: u64, approve: bool) -> Result<()> {
        self.ensure_writable()?;
        let tx = self
            .inner
            .approvals
            .lock()
            .expect("approvals")
            .remove(&request_id)
            .ok_or_else(|| EngineError::NotFound("pairing request".into()))?;
        let _ = tx.send(approve);
        Ok(())
    }

    pub(crate) fn register_pairing_request(&self, req: &JoinRequest) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        let id = self.inner.next_request.fetch_add(1, Ordering::SeqCst);
        self.inner
            .approvals
            .lock()
            .expect("approvals")
            .insert(id, tx);
        self.emit(EngineEvent::PairingRequest(PairingRequest {
            request_id: id,
            device_name: req.name.clone(),
            platform: req.platform.clone(),
            fingerprint: req.keys.sign_pk.fingerprint(),
        }));
        rx
    }

    /// Inviter side of an approved join: records the device and hands over keys.
    pub(crate) fn author_device_added(&self, req: &JoinRequest) -> Result<JoinAccept> {
        let inviter_addrs: Vec<String> = self
            .sync_service()
            .map(|s| s.listen_addrs().iter().map(ToString::to_string).collect())
            .unwrap_or_default();
        self.ensure_writable()?;
        let accept = self.with_session(|s, ctx| {
            ctx.check_writable()?;
            let mut proof = ctx.replica.membership_proof()?;
            let genesis = match proof.first() {
                Some(g) if g.seq() == 1 && g.author() == ctx.replica.genesis() => proof.remove(0),
                _ => ctx
                    .replica
                    .store()
                    .get_op(&ctx.replica.genesis(), 1)?
                    .ok_or_else(|| EngineError::Invalid("missing genesis op".into()))?,
            };
            // Sync counts the genesis record and the joiner's DeviceAdded in its proof limit.
            if proof.len() + 2 > MAX_PROOF_OPS {
                return Err(EngineError::Invalid("membership proof too long".into()));
            }
            let op = RosterOp::DeviceAdded {
                keys: req.keys.clone(),
                added_ms: now_ms(),
            };
            let added = ctx.replica.append_local(|seq| {
                create_versioned_roster_op(ctx.op_version, ctx.vault_id, &s.sk, seq, &op)
            })?;
            let hlc = s.tick()?;
            Self::write_data(
                s,
                ctx,
                DataOp::DeviceMetaSet {
                    device: req.keys.sign_pk,
                    hlc,
                    name: req.name.clone(),
                    platform: req.platform.clone(),
                },
            )?;
            proof.push(added);
            let (nk, _) = ctx
                .net
                .lock()
                .expect("net")
                .clone()
                .ok_or(EngineError::SyncNotRunning)?;
            Ok(JoinAccept {
                vault_id: ctx.vault_id,
                genesis,
                proof,
                vk: s.vk.as_bytes().to_vec(),
                nk: nk.as_bytes().to_vec(),
                inviter: ctx.me,
                inviter_addrs,
            })
        })?;
        self.after_local_write();
        self.emit(EngineEvent::PairingFinished {
            device: Some(req.keys.sign_pk.to_hex()),
            error: None,
        });
        Ok(accept)
    }

    /// Joins an existing vault. `input` is the 8-digit code or a scanned QR
    /// payload; `extra_addrs` are typed addresses of the inviting device.
    pub async fn join(
        &self,
        input: &str,
        extra_addrs: &[String],
        password: &str,
        device_name: &str,
    ) -> Result<()> {
        if self.status() != VaultStatus::NoVault {
            return Err(EngineError::AlreadyHasVault);
        }
        let (format, version) = self.ensure_creates_current()?;
        check_password(password)?;
        let (code, mut addrs) = devices::parse_join_input(input, extra_addrs)?;
        if addrs.is_empty() {
            addrs = pairing::discover_inviters(Duration::from_secs(8)).await?;
        }
        if addrs.is_empty() {
            return Err(EngineError::NoInviterFound);
        }
        let sk = SigningKey::generate()?;
        let noise = NoiseKeypair::generate()?;
        let accept = pairing::join_via(
            &addrs,
            &code,
            &sk,
            &noise,
            device_name,
            &self.inner.config.platform,
            version,
        )
        .await?;
        let keys = VaultKeys {
            vk: Key32::from_slice(&accept.vk)?,
            nk: Key32::from_slice(&accept.nk)?,
            noise,
            sk,
        };
        let mut proof = vec![accept.genesis.clone()];
        proof.extend(accept.proof.iter().cloned());
        let mut dial: Vec<SocketAddr> = accept
            .inviter_addrs
            .iter()
            .filter_map(|a| a.parse().ok())
            .collect();
        for a in &addrs {
            if !dial.contains(a) {
                dial.push(*a);
            }
        }

        let this = self.clone();
        let (password, name) = (
            Zeroizing::new(password.to_string()),
            device_name.to_string(),
        );
        let (vault_id, genesis) = (accept.vault_id, accept.genesis.clone());
        tokio::task::spawn_blocking(move || {
            this.persist_new_vault(
                format,
                vault_id,
                genesis.author(),
                keys,
                &password,
                &name,
                &[genesis],
                Some(&proof),
            )
        })
        .await
        .map_err(|e| EngineError::Invalid(e.to_string()))??;
        self.write_device_meta(device_name)?;
        info!("joined vault");

        self.start_sync().await?;
        let mut synced = false;
        for addr in &dial {
            match self.sync_with(*addr, false).await {
                Ok(()) => {
                    synced = true;
                    break;
                }
                Err(_) => warn!("first sync attempt failed"),
            }
        }
        if !synced {
            self.retry_first_sync(dial);
        }
        Ok(())
    }

    /// The first sync after joining can fail: the other device may be busy or restarting,
    /// or the network may block discovery, in which case nothing else would ever find it.
    /// Keep trying for a few minutes; once one succeeds the normal scheduler takes over.
    fn retry_first_sync(&self, addrs: Vec<SocketAddr>) {
        let engine = self.clone();
        tokio::spawn(async move {
            let mut delay = Duration::from_secs(3);
            for _ in 0..10 {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(60));
                if !engine.sync_running() {
                    return;
                }
                for addr in &addrs {
                    if engine.sync_with(*addr, false).await.is_ok() {
                        return;
                    }
                }
            }
        });
    }

    // ---- sync ----

    fn sync_service(&self) -> Option<Arc<SyncService>> {
        self.inner.sync.lock().expect("sync").clone()
    }

    pub fn sync_running(&self) -> bool {
        self.inner.sync.lock().expect("sync").is_some()
    }

    /// Starts background sync (works while locked) and keeps it on until [`Engine::stop_sync`].
    /// While a recovery preview is pending, sync is only noted as wanted and starts when the
    /// preview ends.
    pub async fn start_sync(&self) -> Result<()> {
        self.ensure_sync_allowed()?;
        self.inner.sync_wanted.store(true, Ordering::SeqCst);
        if self.sync_paused() {
            return Ok(());
        }
        self.start_service().await
    }

    pub(crate) async fn start_service(&self) -> Result<()> {
        // The single path that starts the listener, dialer, mDNS and scheduler.
        self.ensure_sync_allowed()?;
        if self.sync_paused() {
            return Err(EngineError::RecoveryInProgress);
        }
        if self.sync_running() {
            return Ok(());
        }
        let ctx = self.ctx()?;
        let (nk, noise) = ctx
            .net
            .lock()
            .expect("net")
            .clone()
            .ok_or_else(|| EngineError::Secret("unlock once to repair sync keys".into()))?;
        let svc = Arc::new(
            SyncService::start(
                ctx.replica.clone(),
                NetKeys { noise, nk },
                self.inner.config.sync.clone(),
            )
            .await?,
        );
        let mut rx = svc.subscribe();
        {
            let mut slot = self.inner.sync.lock().expect("sync");
            if slot.is_some() {
                svc.shutdown();
                return Ok(());
            }
            // A preview that started pausing meanwhile: its shutdown took the slot already.
            if self.inner.sync_paused.load(Ordering::SeqCst) {
                svc.shutdown();
                return Err(EngineError::RecoveryInProgress);
            }
            *slot = Some(svc);
        }
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            loop {
                let ev = rx.recv().await;
                let Some(inner) = weak.upgrade() else { break };
                let engine = Engine { inner };
                match ev {
                    Ok(ev) => engine.on_sync_event(ev),
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if engine.catch_up().unwrap_or(false) {
                            engine.emit(EngineEvent::VaultChanged);
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        Ok(())
    }

    fn on_sync_event(&self, ev: SyncEvent) {
        match &ev {
            SyncEvent::SyncCompleted {
                received,
                roster_changed,
                ..
            } if *received > 0 || *roster_changed => match self.catch_up() {
                Ok(true) => self.emit(EngineEvent::VaultChanged),
                Ok(false) => {}
                Err(e) => warn!(error = %e, "applying synced ops failed"),
            },
            SyncEvent::InviteFinished {
                device: None,
                error,
            } => {
                self.emit(EngineEvent::PairingFinished {
                    device: None,
                    error: error.clone(),
                });
            }
            _ => {}
        }
        self.emit(EngineEvent::Sync(ev));
    }

    /// Refuses network sync for a vault that is not in the current format, and stops a service
    /// that is somehow running for one.
    fn ensure_sync_allowed(&self) -> Result<()> {
        let res = self.ensure_writable();
        if res.is_err() {
            self.shut_down_service();
        }
        res
    }

    pub fn stop_sync(&self) {
        self.inner.sync_wanted.store(false, Ordering::SeqCst);
        self.shut_down_service();
    }

    fn shut_down_service(&self) {
        if let Some(s) = self.inner.sync.lock().expect("sync").take() {
            s.shutdown();
        }
    }

    /// Stops sync and waits, at most `limit`, until every sync session that was already running
    /// has ended. True when none is left (or sync was not running).
    pub(crate) async fn shut_down_service_and_wait(&self, limit: Duration) -> bool {
        let svc = self.inner.sync.lock().expect("sync").take();
        match svc {
            Some(s) => s.shutdown_and_wait(limit).await,
            None => true,
        }
    }

    /// Syncs with every reachable peer now and waits.
    pub async fn sync_now(&self) -> Result<Vec<SyncAttempt>> {
        self.ensure_sync_allowed()?;
        if self.sync_paused() {
            return Err(EngineError::RecoveryInProgress);
        }
        let sync = self.sync_service().ok_or(EngineError::SyncNotRunning)?;
        let res = sync.sync_now().await;
        if self.catch_up().unwrap_or(false) {
            self.emit(EngineEvent::VaultChanged);
        }
        Ok(res)
    }

    pub async fn sync_with(&self, addr: SocketAddr, allow_public: bool) -> Result<()> {
        self.ensure_sync_allowed()?;
        if self.sync_paused() {
            return Err(EngineError::RecoveryInProgress);
        }
        let sync = self.sync_service().ok_or(EngineError::SyncNotRunning)?;
        sync.sync_with(addr, allow_public).await?;
        if self.catch_up().unwrap_or(false) {
            self.emit(EngineEvent::VaultChanged);
        }
        Ok(())
    }

    /// One background round (Android worker): discover, sync with everyone, stop.
    pub async fn sync_once(&self, discovery_wait: Duration) -> Result<Vec<SyncAttempt>> {
        /// Stops a service this call started, even if the caller drops the future (a timeout), unless
        /// the app asked for sync to stay on meanwhile (the user opened it during the round).
        struct StopOnDrop<'a>(Option<&'a Engine>);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                if let Some(engine) = self.0
                    && !engine.inner.sync_wanted.load(Ordering::SeqCst)
                {
                    engine.shut_down_service();
                }
            }
        }

        let started_here = !self.sync_running();
        self.start_service().await?;
        let _stop = StopOnDrop(started_here.then_some(self));
        tokio::time::sleep(discovery_wait).await;
        self.sync_now().await
    }

    pub fn add_manual_peer(&self, addr: &str, allow_public: bool) -> Result<()> {
        self.ensure_sync_allowed()?;
        let addr = devices::parse_addr(addr)
            .ok_or_else(|| EngineError::Invalid("expected ip or ip:port".into()))?;
        match self.sync_service() {
            Some(s) => s.add_manual_peer(addr, allow_public)?,
            None => self.with_store(|s| s.add_manual_peer(&addr.to_string(), allow_public))?,
        }
        Ok(())
    }

    pub fn sync_status(&self) -> SyncStatus {
        let names: BTreeMap<DeviceId, String> = self
            .session()
            .as_ref()
            .map(|s| {
                s.state
                    .devices
                    .iter()
                    .map(|(id, d)| (*id, d.name.clone()))
                    .collect()
            })
            .unwrap_or_default();
        match self.sync_service() {
            None => SyncStatus {
                running: false,
                port: None,
                listen_addrs: vec![],
                peers: vec![],
                invite_active: false,
            },
            Some(s) => SyncStatus {
                running: true,
                port: Some(s.port()),
                listen_addrs: s.listen_addrs().iter().map(ToString::to_string).collect(),
                peers: s
                    .peers()
                    .into_iter()
                    .map(|p| peer_status(p, &names))
                    .collect(),
                invite_active: s.invite_active(),
            },
        }
    }
}

fn peer_status(p: PeerSnapshot, names: &BTreeMap<DeviceId, String>) -> PeerStatus {
    PeerStatus {
        device: p.device.map(|d| d.to_hex()),
        name: p.device.and_then(|d| names.get(&d).cloned()),
        addrs: p.addrs.iter().map(ToString::to_string).collect(),
        source: format!("{:?}", p.source).to_lowercase(),
        visible: p.visible,
        busy: p.busy,
        last_ok_secs_ago: p.last_ok_secs_ago,
        failures: p.failures,
        last_error: p.last_error,
    }
}

/// What [`Engine::write_new_vault`] writes.
pub(crate) struct NewVault<'a> {
    format: u32,
    vault_id: VaultId,
    genesis: DeviceId,
    keys: &'a VaultKeys,
    salt: &'a [u8],
    kek: &'a Key32,
    device_name: &'a str,
    initial_ops: &'a [SignedOp],
    join_proof: Option<&'a [SignedOp]>,
}

/// The salt, KDF parameters and sealed key bundle `unlock` needs, from `ctx`'s own generation.
fn unlock_meta(ctx: &VaultCtx) -> Result<(Vec<u8>, KdfParams, Vec<u8>)> {
    let store = ctx.replica.store();
    let salt = store
        .meta_get(meta::KDF_SALT)?
        .ok_or_else(|| EngineError::Invalid("missing salt".into()))?;
    let params: KdfParams = cbor::from_slice(
        &store
            .meta_get(meta::KDF_PARAMS)?
            .ok_or_else(|| EngineError::Invalid("missing KDF params".into()))?,
    )?;
    let blob = store
        .meta_get(meta::KEYS_VAULT)?
        .ok_or_else(|| EngineError::Invalid("missing keys".into()))?;
    Ok((salt, params, blob))
}

/// The persisted clock for the vault's format; the session then moves it past every applied op
/// before any local write.
fn load_clock(ctx: &VaultCtx) -> Result<OpClock> {
    let store = ctx.replica.store();
    Ok(match ctx.op_version {
        OpVersion::V1 => {
            let last_hlc: Hlc = store
                .meta_get(meta::HLC_LAST)?
                .and_then(|b| cbor::from_slice(&b).ok())
                .unwrap_or_default();
            OpClock::Legacy(HlcClock::new(last_hlc))
        }
        OpVersion::V2 => {
            let stored = store.meta_get(meta::CLOCK_LAMPORT)?;
            let last = match stored.as_deref().map(<[u8; 8]>::try_from) {
                None => 0,
                Some(Ok(b)) => u64::from_be_bytes(b),
                Some(Err(_)) => {
                    // Every value that went into an op is also in the log, which the session
                    // folds in next, so starting from the log alone reuses none of them.
                    warn!("stored logical clock is unreadable; starting from the log");
                    0
                }
            };
            OpClock::Logical(LamportClock::new(last))
        }
    })
}

fn check_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(EngineError::Invalid(format!(
            "master password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod format_tests;
#[cfg(test)]
mod recovery_tests;
#[cfg(test)]
mod snapshot_tests;
#[cfg(test)]
mod survivor_tests;

#[cfg(test)]
mod legacy_items_tests {
    use super::*;

    #[test]
    fn locking_discards_a_poisoned_session_and_allows_unlocking_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = EngineConfig::new(dir.path(), "audit-test");
        config.kdf = KdfParams::insecure_for_tests();
        let engine = Engine::open(
            config,
            Arc::new(FileSecretStore::new(dir.path().join("device.key"))),
        )
        .unwrap();
        engine
            .create_vault("audit master password", "Audit")
            .unwrap();
        for check_status_first in [false, true] {
            let poisoned = engine.clone();
            assert!(
                std::thread::spawn(move || {
                    let _guard = poisoned.inner.session.lock().unwrap();
                    panic!("simulate a panicking request while holding the session");
                })
                .join()
                .is_err()
            );
            assert!(engine.inner.session.is_poisoned());
            if check_status_first {
                assert_eq!(engine.status(), VaultStatus::Locked);
            }
            engine.lock();
            assert!(!engine.inner.session.is_poisoned());
            assert!(engine.inner.session.lock().unwrap().is_none());
            assert_eq!(engine.status(), VaultStatus::Locked);
            engine.unlock("audit master password").unwrap();
            assert_eq!(engine.status(), VaultStatus::Unlocked);
        }
    }

    #[test]
    fn removed_file_records_stay_private_and_are_not_destroyed() {
        let dir = tempfile::tempdir().unwrap();
        let old_content = dir.path().join("files");
        std::fs::create_dir(&old_content).unwrap();
        std::fs::write(old_content.join("legacy-blob"), b"sealed content").unwrap();
        let mut config = EngineConfig::new(dir.path(), "test");
        config.kdf = KdfParams::insecure_for_tests();
        let engine = Engine::open(
            config,
            Arc::new(FileSecretStore::new(dir.path().join("device.key"))),
        )
        .unwrap();
        engine.create_vault("test master pw", "Test").unwrap();
        // Model a record written by the former development build, without its removed APIs.
        let id = ItemId::random().unwrap();
        engine
            .with_session(|s, ctx| {
                let hlc = s.tick()?;
                Engine::write_data(
                    s,
                    ctx,
                    DataOp::ItemSet {
                        item: id,
                        hlc,
                        fields: [
                            (fkeys::KIND, "file"),
                            (fkeys::TITLE, "Legacy document"),
                            ("file.key", "private key"),
                        ]
                        .into_iter()
                        .map(|(key, value)| FieldSet {
                            key: key.into(),
                            value: FieldValue::Text(value.into()),
                            base: None,
                        })
                        .collect(),
                    },
                )
            })
            .unwrap();
        assert!(engine.list_items(&ItemQuery::default()).unwrap().is_empty());
        assert!(engine.export_items(false).unwrap().is_empty());
        assert!(engine.export_items(true).unwrap().is_empty());
        assert!(engine.get_item(&id.to_string()).is_err());
        assert!(engine.field_secret(&id.to_string(), "file.key").is_err());
        assert!(fkeys::is_secret("file.key"));
        assert!(
            engine
                .save_item(&ItemInput {
                    kind: "file".into(),
                    title: "New file".into(),
                    ..Default::default()
                })
                .is_err()
        );
        assert!(
            engine
                .save_item(&ItemInput {
                    id: Some(id.to_string()),
                    title: "Overwrite".into(),
                    ..Default::default()
                })
                .is_err()
        );
        engine.trash_item(&id.to_string()).unwrap();
        assert!(
            engine
                .list_items(&ItemQuery {
                    trash: true,
                    ..Default::default()
                })
                .unwrap()
                .is_empty()
        );
        engine.lock();
        engine.unlock("test master pw").unwrap();
        engine
            .with_session(|s, _| {
                assert!(s.state.items.contains_key(&id));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            std::fs::read(old_content.join("legacy-blob")).unwrap(),
            b"sealed content"
        );
    }
}
