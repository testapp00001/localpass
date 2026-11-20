//! Survivor review and import (Phase 9.2, task 3b).
//!
//! A device of a vault that another device replaced through recovery (`recovery.rs`) still has
//! the old vault, often with changes the recovering device never saw. [`Engine::survivor_join`]
//! pairs it with the new vault into a staged generation (`generation.rs`) WITHOUT switching to
//! it, syncs that generation once with the inviter and lists this device's changes that are not
//! in the new vault, computed against the recovery's baseline (the `VaultRecovered` record's
//! version vector). [`Engine::survivor_commit`] writes the selected ones as new ops of this
//! device's new identity into the staged generation, verifies it from disk and activates it with
//! 3a's machinery (Prepared, the activation write, the in-process switch); the old vault becomes
//! an inert archive. [`Engine::survivor_cancel`], [`Engine::lock`], the review's expiry and
//! engine drop roll the staged generation back and leave the old vault as it was.
//!
//! Rules:
//!
//! * Nothing of the old vault's membership is carried over: no roster op, no `DeviceMetaSet` of
//!   an old device, no old key. The new device's only statement about its old identity is one
//!   [`DataOp::DeviceRejoined`] record, signed by the old key, which other devices show as
//!   "rejoined" on their outstanding recovery steps (display only).
//! * A value both sides changed since the baseline is never overwritten silently: its import
//!   gets the same base as the new vault's current value, so the materializer lists both as a
//!   conflict and the new vault's value stays available (`ItemState::conflicts`).
//! * Something the new vault deleted for good is never brought back; something this device
//!   deleted for good is only moved to the new vault's trash.
//! * The old vault is frozen (no writes, sync or pairing) from the start of the join until the
//!   review is committed or rolled back. A crash leaves the state file at `Staging` (rolled back
//!   at the next start) or `Prepared` (completed), as in 3a.
//!
//! A cancelled or failed join leaves this device's `DeviceAdded` in the new vault's roster with
//! keys nobody holds any more (they were wiped with the staged generation). It cannot be undone
//! (format 2 has no revocation); it authorizes nothing, and the next recovery of the new vault
//! leaves it behind.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use lp_core::cbor;
use lp_core::clock::{LamportClock, OpClock, OpTime};
use lp_core::crypto::{Key32, NoiseKeypair, SigningKey, derive_kek, random_bytes};
use lp_core::hlc::now_ms;
use lp_core::ids::{DeviceId, FolderId, ItemId, VaultId};
use lp_core::materialize::{FieldEntry, ItemState, Stamp, VaultState};
use lp_core::model::{
    DataOp, FieldSet, FieldValue, MAX_DATA_OP_LEN, RecoveryRecord, RejoinRecord, keys as fkeys,
    kinds,
};
use lp_core::op::{OpClass, OpVersion, create_versioned_data_op};
use lp_core::snapshot::{ReplayTarget, SnapshotSource};
use lp_store::Store;
use lp_sync::Replica;
use lp_sync::pairing;
use lp_sync::service::{NetKeys, SyncConfig, SyncService};
use serde::Serialize;
use tracing::{info, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::format::{self, LEGACY_VAULT_FORMAT, LOGICAL_VAULT_FORMAT};
use crate::generation::{self, Pending, Stage};
use crate::keys::{self, VaultKeys, meta};
use crate::recovery::{Abort, Step, Verified, fingerprint, vault_recovery_record};
use crate::session::Unlocked;
use crate::{
    Engine, EngineError, Inner, NewVault, PHASE_FROZEN, PHASE_LIVE, Result, VaultCtx, VaultStatus,
    devices, unlock_meta,
};

/// How long a review can be committed.
pub const REVIEW_TTL: Duration = Duration::from_secs(10 * 60);

/// Characters of a non-secret value shown in a review.
pub const MAX_SHOWN_CHARS: usize = 200;

// ---- DTOs (serde camelCase; never a secret value) ----

/// What joining the new vault would bring along. `token` commits it ([`Engine::survivor_commit`]).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SurvivorPreview {
    pub token: String,
    pub new_vault: SurvivorNewVault,
    pub this_vault: SurvivorThisVault,
    pub changes: Vec<SurvivorChange>,
    pub skipped: SurvivorSkipped,
    pub effects: SurvivorEffects,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SurvivorNewVault {
    pub fingerprint: String,
    /// The new vault was made by a recovery (it has its own recovery record).
    pub recovered: bool,
    /// It was recovered from this device's vault, so only changes after the recovery's
    /// baseline are listed. False: every current value of this device is a candidate.
    pub baseline_applies: bool,
    /// The vault it was recovered from.
    pub source_fingerprint: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SurvivorThisVault {
    pub fingerprint: String,
    pub format: u32,
}

/// One change of this device that the new vault does not have.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SurvivorChange {
    /// Stable id, passed back in `selected`.
    pub id: String,
    /// `newItem`, `changedField`, `deletedForGood` or `folder`.
    pub kind: String,
    /// Both sides changed it since the baseline: importing keeps both values as a conflict.
    pub conflict: bool,
    pub item_id: Option<String>,
    /// The item's current title here (for `deletedForGood`: in the new vault), display text.
    pub item_title: Option<String>,
    pub field: Option<String>,
    pub field_label: Option<String>,
    /// A secret field: no value is shown.
    pub secret: bool,
    /// This device's value (non-secret fields and folder names only, cut).
    pub this_value: Option<String>,
    /// The new vault's value (non-secret fields and folder names only, cut).
    pub new_vault_value: Option<String>,
    pub note: Option<String>,
}

/// What is not offered, with the reason.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SurvivorSkipped {
    /// Changes whose result the new vault already has.
    pub identical: usize,
    /// Items changed here that the new vault deleted for good (never brought back).
    pub purged_in_new_vault: usize,
    /// Changes this device never decrypted (they stay in the archive).
    pub undecryptable: usize,
    /// New passkeys whose credential the new vault already has under another item.
    pub passkey_already_there: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SurvivorEffects {
    pub source_kept_as_archive: bool,
    pub quick_unlock_will_be_disabled: bool,
    pub browser_and_provider_sessions_close: bool,
}

/// What a commit did.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SurvivorReport {
    pub new_vault_fingerprint: String,
    pub new_generation: u64,
    pub archived_generation: u64,
    /// Selected changes written.
    pub imported: usize,
    /// Offered changes not selected (they stay in the archive).
    pub skipped: usize,
    /// Imported changes that are now conflicts to resolve.
    pub conflicts: usize,
    pub quick_unlock_was_enabled: bool,
    pub warnings: Vec<String>,
}

// ---- the open review ----

/// A value to write, kept until the commit. Wiped on drop.
struct Candidate {
    id: String,
    conflict: bool,
    write: Write,
}

enum Write {
    Fields {
        item: ItemId,
        fields: Vec<FieldSet>,
    },
    Folder {
        folder: FolderId,
        name: Option<String>,
    },
}

impl Drop for Candidate {
    fn drop(&mut self) {
        match &mut self.write {
            Write::Fields { fields, .. } => fields.iter_mut().for_each(|f| f.value.wipe()),
            Write::Folder { name, .. } => {
                if let Some(n) = name {
                    n.zeroize();
                }
            }
        }
    }
}

/// The staged generation opened with the new vault's keys.
struct Side {
    ctx: Arc<VaultCtx>,
    session: Unlocked,
}

/// An open review: the frozen source, the staged generation and the values to import. Dropping
/// it unused (cancel, expiry, [`Engine::lock`], engine drop) rolls the staged generation back
/// while it is still `Staging`; secrets are wiped (`Unlocked`, `Key32`, candidates).
pub(crate) struct Review {
    engine: Weak<Inner>,
    token: [u8; 16],
    created: Instant,
    ttl: Duration,
    source: Arc<VaultCtx>,
    sync_wanted: bool,
    rt: tokio::runtime::Handle,
    dir: PathBuf,
    target: u64,
    /// Rolls the staged generation back on drop (until `Prepared` is on disk).
    armed: bool,
    side: Option<Side>,
    candidates: Vec<Candidate>,
    /// The record's source vault (this device's vault): a `DeviceRejoined` is written.
    rejoin_source: Option<Vec<u8>>,
    genesis: DeviceId,
    kek: Key32,
    device_name: String,
    quick_was_enabled: bool,
}

impl Review {
    /// Undoes the staged generation if it is still `Staging` (closes it, clears the state file's
    /// entry, deletes its files). False when the state file could not be read or written: then
    /// it is unknown what is on disk and the next start resolves it.
    fn roll_back(&mut self) -> bool {
        let inner = self.engine.upgrade();
        let _generations = inner
            .as_ref()
            .map(|i| i.generations.lock().expect("generations"));
        self.roll_back_held()
    }

    /// [`Review::roll_back`] for a caller that holds the `generations` mutex (or at engine
    /// drop, when nobody else can).
    fn roll_back_held(&mut self) -> bool {
        drop(self.side.take());
        if !std::mem::replace(&mut self.armed, false) {
            return true;
        }
        roll_back_staging(&self.dir, self.target)
    }
}

impl Drop for Review {
    fn drop(&mut self) {
        if !self.roll_back() {
            warn!(
                target = self.target,
                "a survivor review could not be undone; the next start does"
            );
        }
    }
}

fn roll_back_staging(dir: &Path, target: u64) -> bool {
    let mut state = match generation::load(dir) {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "could not read the generation state to undo a survivor review");
            return false;
        }
    };
    if !state
        .pending
        .as_ref()
        .is_some_and(|p| p.target == target && p.stage == Stage::Staging)
    {
        return true;
    }
    state.pending = None;
    if let Err(e) = generation::save(dir, &state) {
        warn!(error = %e, "could not clear a survivor review");
        return false;
    }
    if let Err(e) = generation::delete_files(dir, target) {
        warn!(error = %e, target, "could not remove a survivor review's files yet");
    }
    info!(target, "a survivor review was rolled back");
    true
}

// ---- the baseline ----

/// The recovery's baseline as this device's state sees it.
struct Baseline {
    /// Highest seq per source author that the new vault was built from (author bytes).
    seqs: BTreeMap<Vec<u8>, u64>,
    /// The new vault's genesis device and its last replayed seq: its entries up to there carry
    /// the baseline's content. `None` when the baseline does not apply.
    replayed: Option<(DeviceId, u64)>,
}

impl Baseline {
    fn of(record: Option<&RecoveryRecord>, genesis: DeviceId) -> Self {
        match record {
            Some(r) => Self {
                seqs: r
                    .baseline
                    .iter()
                    .map(|v| (v.device.as_bytes().to_vec(), v.seq))
                    .collect(),
                replayed: Some((genesis, r.replay_through)),
            },
            None => Self {
                seqs: BTreeMap::new(),
                replayed: None,
            },
        }
    }

    /// A change of this device's state the new vault was not built from.
    fn after(&self, stamp: &Stamp) -> bool {
        stamp.seq
            > self
                .seqs
                .get(stamp.author.as_bytes().as_slice())
                .copied()
                .unwrap_or(0)
    }

    /// A value of the new vault that is still the baseline's (carried over by the recovery).
    fn replayed(&self, stamp: &Stamp) -> bool {
        self.replayed
            .is_some_and(|(g, through)| stamp.author == g && stamp.seq <= through)
    }
}

// ---- engine ----

impl Engine {
    fn review_ttl(&self) -> Duration {
        #[cfg(test)]
        if let Some(t) = self.inner.hooks.lock().expect("hooks").ttl {
            return t;
        }
        REVIEW_TTL
    }

    /// Joins the new vault that `input` (an invite code or QR payload; `extra_addrs` typed
    /// addresses of the inviter) belongs to, for a device that still has its old vault, and
    /// lists this device's changes that the new vault does not have. Nothing is switched yet:
    /// the old vault stays active but frozen (no writes, sync or pairing) until
    /// [`Engine::survivor_commit`] or [`Engine::survivor_cancel`], [`Engine::lock`] or
    /// [`REVIEW_TTL`] ends the review. `password` must be this vault's master password; it
    /// becomes the new vault's password on this device. Needs an unlocked vault that is current
    /// or migration-required.
    pub async fn survivor_join(
        &self,
        input: &str,
        extra_addrs: &[String],
        password: &str,
        device_name: &str,
    ) -> Result<SurvivorPreview> {
        self.ensure_recovery_target()?;
        self.expire_survivor_review();
        let ctx = self.ctx()?;
        ctx.format.check_readable()?;
        ctx.check_live()?;
        if self.status() != VaultStatus::Unlocked {
            return Err(EngineError::Locked);
        }
        let dir = self.inner.config.data_dir.clone();
        if self.inner.survivor.lock().expect("survivor").is_some()
            || generation::load(&dir)?.pending.is_some()
        {
            return Err(EngineError::RecoveryInProgress);
        }
        let device_name = device_name.trim().to_string();
        if device_name.is_empty() {
            return Err(EngineError::Invalid("device name is required".into()));
        }
        let (code, mut addrs) = devices::parse_join_input(input, extra_addrs)?;
        if addrs.is_empty() {
            addrs = pairing::discover_inviters(Duration::from_secs(8)).await?;
        }
        if addrs.is_empty() {
            return Err(EngineError::NoInviterFound);
        }

        // Re-authenticate and derive the new key-encryption key over a fresh salt (two Argon2id
        // runs), off the async thread.
        let (salt, params, blob) = unlock_meta(&ctx)?;
        let (pw, kdf) = (Zeroizing::new(password.to_string()), self.inner.config.kdf);
        let (vault_id, me) = (ctx.vault_id, ctx.me);
        let (new_salt, kek) = tokio::task::spawn_blocking(move || -> Result<_> {
            drop(keys::open_vault_keys(
                &derive_kek(&pw, &salt, params)?,
                b"vault",
                &vault_id,
                &me,
                &blob,
            )?);
            let new_salt = Zeroizing::new(random_bytes::<16>()?);
            let kek = derive_kek(&pw, &*new_salt, kdf)?;
            Ok((new_salt, kek))
        })
        .await
        .map_err(|e| EngineError::Invalid(e.to_string()))??;
        self.discard_preview();

        // Freeze exactly like a recovery commit.
        if ctx
            .phase
            .compare_exchange(PHASE_LIVE, PHASE_FROZEN, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(ctx
                .check_live()
                .err()
                .unwrap_or(EngineError::RecoveryInProgress));
        }
        let sync_wanted = self.inner.sync_wanted.load(Ordering::SeqCst);
        let rt = tokio::runtime::Handle::current();
        self.invite_cancel();
        if !self.shut_down_service_and_wait(self.sync_drain()).await {
            self.release(&ctx, sync_wanted, &rt);
            return Err(EngineError::SyncStillRunning);
        }
        let staged = self
            .stage_survivor(
                &ctx,
                sync_wanted,
                rt.clone(),
                &code,
                &addrs,
                &new_salt[..],
                kek,
                device_name,
            )
            .await;
        match staged {
            Ok((review, preview)) => {
                *self.inner.survivor.lock().expect("survivor") = Some(review);
                Ok(preview)
            }
            Err(e) => {
                // The review, if it got that far, was dropped and rolled back.
                let clean = {
                    let _generations = self.inner.generations.lock().expect("generations");
                    roll_back_staging_if_ours(&dir, &ctx)
                };
                if clean {
                    self.release(&ctx, sync_wanted, &rt);
                }
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_survivor(
        &self,
        ctx: &Arc<VaultCtx>,
        sync_wanted: bool,
        rt: tokio::runtime::Handle,
        code: &str,
        addrs: &[SocketAddr],
        new_salt: &[u8],
        kek: Key32,
        device_name: String,
    ) -> Result<(Review, SurvivorPreview)> {
        let dir = self.inner.config.data_dir.clone();
        let source_format = match ctx.op_version {
            OpVersion::V1 => LEGACY_VAULT_FORMAT,
            OpVersion::V2 => LOGICAL_VAULT_FORMAT,
        };
        let revision = self.with_ctx_session(ctx, |s, ctx| {
            Ok(SnapshotSource::new(ctx.vault_id, source_format, &s.applied, 0)?.revision)
        })?;
        let quick_was_enabled = ctx.replica.store().meta_get(meta::KEYS_QUICK)?.is_some();

        // The staged generation (same state-file machinery as a recovery).
        let target = {
            let _generations = self.inner.generations.lock().expect("generations");
            let mut state = generation::load(&dir)?;
            if state.pending.is_some() || state.active != ctx.generation {
                return Err(EngineError::RecoveryInProgress);
            }
            let target = state.next_generation()?;
            state.last = target;
            state.pending = Some(Pending {
                target,
                source: ctx.generation,
                stage: Stage::Staging,
                source_vault: ctx.vault_id.to_hex(),
                source_format,
                revision: HEXLOWER.encode(&revision),
                started_ms: now_ms(),
            });
            generation::save(&dir, &state)?;
            target
        };
        let mut review = Review {
            engine: Arc::downgrade(&self.inner),
            token: random_bytes()?,
            created: Instant::now(),
            ttl: self.review_ttl(),
            source: ctx.clone(),
            sync_wanted,
            rt,
            dir: dir.clone(),
            target,
            armed: true,
            side: None,
            candidates: Vec::new(),
            rejoin_source: None,
            genesis: ctx.me,
            kek,
            device_name: device_name.clone(),
            quick_was_enabled,
        };

        // Pair with fresh keys (format 2) and write the joined vault into generation N.
        let sk = SigningKey::generate()?;
        let noise = NoiseKeypair::generate()?;
        let accept = pairing::join_via(
            addrs,
            code,
            &sk,
            &noise,
            &device_name,
            &self.inner.config.platform,
            OpVersion::V2,
        )
        .await?;
        if accept.vault_id == ctx.vault_id {
            return Err(EngineError::Invalid(
                "this device already belongs to that vault".into(),
            ));
        }
        let new_keys = VaultKeys {
            vk: Key32::from_slice(&accept.vk)?,
            nk: Key32::from_slice(&accept.nk)?,
            noise,
            sk,
        };
        let new_me = new_keys.sk.device_id();
        let genesis = accept.genesis.author();
        review.genesis = genesis;
        let mut proof = vec![accept.genesis.clone()];
        proof.extend(accept.proof.iter().cloned());
        let handle = Arc::new(Mutex::new(Store::open(&generation::db_path(&dir, target))?));
        self.write_new_vault(
            &handle,
            NewVault {
                format: LOGICAL_VAULT_FORMAT,
                vault_id: accept.vault_id,
                genesis,
                keys: &new_keys,
                salt: new_salt,
                kek: &review.kek,
                device_name: &device_name,
                initial_ops: std::slice::from_ref(&accept.genesis),
                join_proof: Some(&proof),
            },
        )?;
        let replica = Arc::new(Replica::open(
            handle,
            accept.vault_id,
            genesis,
            new_me,
            OpVersion::V2,
        )?);
        let side_ctx = Arc::new(VaultCtx::new(
            accept.vault_id,
            new_me,
            replica.clone(),
            Some((new_keys.nk.clone(), new_keys.noise.clone())),
            format::classify(
                LOGICAL_VAULT_FORMAT,
                self.inner.config.current_vault_format(),
            ),
            OpVersion::V2,
            target,
        ));

        // First sync of generation N with the inviter, on a temporary service (no mDNS, loopback
        // listener; it only dials). It moves ciphertext only.
        let mut dial: Vec<SocketAddr> = accept
            .inviter_addrs
            .iter()
            .filter_map(|a| a.parse().ok())
            .collect();
        for a in addrs {
            if !dial.contains(a) {
                dial.push(*a);
            }
        }
        let svc = SyncService::start(
            replica.clone(),
            NetKeys {
                noise: new_keys.noise.clone(),
                nk: new_keys.nk.clone(),
            },
            SyncConfig {
                port: 0,
                bind: std::net::Ipv4Addr::LOCALHOST,
                mdns: false,
                ..self.inner.config.sync.clone()
            },
        )
        .await?;
        let mut synced = Err(EngineError::Invalid(
            "no address for the other device".into(),
        ));
        for addr in &dial {
            match svc.sync_with(*addr, false).await {
                Ok(_) => {
                    synced = Ok(());
                    break;
                }
                Err(e) => {
                    warn!(%addr, error = %e, "survivor's first sync attempt failed");
                    synced = Err(e.into());
                }
            }
        }
        let drained = svc.shutdown_and_wait(self.sync_drain()).await;
        drop(svc);
        synced.map_err(|e| {
            EngineError::Invalid(format!(
                "joined, but the first sync with the other device failed ({e}); nothing was \
                 changed here, try again"
            ))
        })?;
        if !drained {
            return Err(EngineError::SyncStillRunning);
        }

        // The new vault's state, with its keys (no extra Argon2: the pairing handed them over).
        let side_session = Unlocked::load(
            new_keys.vk.clone(),
            SigningKey::from_bytes(&new_keys.sk.to_bytes()),
            &replica,
            OpClock::Logical(LamportClock::new(0)),
        )?;
        drop(new_keys);
        let record = vault_recovery_record(&side_session, &side_ctx);
        let baseline_applies = record
            .as_ref()
            .is_some_and(|r| r.source_vault == ctx.vault_id.as_bytes());
        let baseline = Baseline::of(record.as_ref().filter(|_| baseline_applies), genesis);
        let (candidates, changes, skipped) = self.with_ctx_session(ctx, |s, _| {
            Ok(compute_review(
                &s.state,
                s.undecryptable,
                &side_session.state,
                &baseline,
            ))
        })?;
        review.rejoin_source = baseline_applies.then(|| ctx.vault_id.as_bytes().to_vec());
        review.candidates = candidates;
        review.side = Some(Side {
            ctx: side_ctx,
            session: side_session,
        });
        let preview = SurvivorPreview {
            token: HEXLOWER.encode(&review.token),
            new_vault: SurvivorNewVault {
                fingerprint: fingerprint(accept.vault_id.as_bytes()),
                recovered: record.is_some(),
                baseline_applies,
                source_fingerprint: record.as_ref().map(|r| fingerprint(&r.source_vault)),
            },
            this_vault: SurvivorThisVault {
                fingerprint: fingerprint(ctx.vault_id.as_bytes()),
                format: source_format,
            },
            changes,
            skipped,
            effects: SurvivorEffects {
                source_kept_as_archive: true,
                quick_unlock_will_be_disabled: quick_was_enabled,
                browser_and_provider_sessions_close: true,
            },
        };
        info!(
            target,
            changes = preview.changes.len(),
            "survivor review opened"
        );
        Ok((review, preview))
    }

    /// Imports the changes `selected` (ids from [`SurvivorPreview::changes`]) of the review
    /// `token` into the new vault and switches this device to it; the old vault becomes an
    /// archive. Single use. An unknown id answers [`EngineError::Invalid`] and keeps the
    /// review; an unknown, used or expired token answers [`EngineError::StalePreview`] (an
    /// expired review is rolled back).
    pub async fn survivor_commit(
        &self,
        token: &str,
        selected: &[String],
    ) -> Result<SurvivorReport> {
        let selected: BTreeSet<String> = selected.iter().cloned().collect();
        let review = self.take_review(token, |r| {
            let known: BTreeSet<&str> = r.candidates.iter().map(|c| c.id.as_str()).collect();
            match selected.iter().find(|id| !known.contains(id.as_str())) {
                Some(id) => Err(EngineError::Invalid(format!(
                    "unknown change {id:?}; nothing was imported"
                ))),
                None => Ok(()),
            }
        })?;
        let (source, sync_wanted, rt) =
            (review.source.clone(), review.sync_wanted, review.rt.clone());
        let this = self.clone();
        let outcome =
            tokio::task::spawn_blocking(move || this.survivor_commit_blocking(review, &selected))
                .await
                .map_err(|e| {
                    EngineError::Invalid(format!(
                        "joining the new vault stopped unexpectedly ({e}); restart LocalPass \
                         to finish it"
                    ))
                })?;
        match outcome {
            Ok(mut report) => {
                if sync_wanted && let Err(e) = self.start_service().await {
                    warn!(error = %e, "sync did not start on the joined vault");
                    report
                        .warnings
                        .push(format!("Sync did not start on the new vault: {e}"));
                }
                Ok(report)
            }
            Err(Abort::Clean(e)) => {
                self.release(&source, sync_wanted, &rt);
                Err(e)
            }
            Err(Abort::Stuck(e)) => Err(e),
            Err(Abort::Crash) => Err(EngineError::Invalid("joining stopped (test crash)".into())),
        }
    }

    /// Ends the review `token` without importing anything: the staged generation is rolled
    /// back and this vault is writable (and syncing, if it was) again.
    pub fn survivor_cancel(&self, token: &str) -> Result<()> {
        let review = self.take_review(token, |_| Ok(()))?;
        self.abandon(review)
    }

    /// Takes the open review if `token` names it and `check` passes; an expired one is rolled
    /// back ([`EngineError::StalePreview`]). A failed `check` keeps the review.
    fn take_review(
        &self,
        token: &str,
        check: impl FnOnce(&Review) -> Result<()>,
    ) -> Result<Review> {
        let given = HEXLOWER.decode(token.trim().to_ascii_lowercase().as_bytes());
        let review = {
            let mut slot = self.inner.survivor.lock().expect("survivor");
            if slot
                .as_ref()
                .is_none_or(|r| given.as_deref() != Ok(&r.token[..]))
            {
                return Err(EngineError::StalePreview);
            }
            let expired = slot.as_ref().is_some_and(|r| r.created.elapsed() > r.ttl);
            if !expired {
                check(slot.as_ref().expect("checked"))?;
            }
            let review = slot.take().ok_or(EngineError::StalePreview)?;
            if !expired {
                return Ok(review);
            }
            review
        };
        self.abandon(review)?;
        Err(EngineError::StalePreview)
    }

    /// Rolls back a review whose time is up (also called by [`Engine::recovery_status`]).
    pub(crate) fn expire_survivor_review(&self) {
        let expired = {
            let mut slot = self.inner.survivor.lock().expect("survivor");
            match slot.as_ref() {
                Some(r) if r.created.elapsed() > r.ttl => slot.take(),
                _ => None,
            }
        };
        if let Some(r) = expired
            && let Err(e) = self.abandon(r)
        {
            warn!(error = %e, "an expired survivor review could not be undone");
        }
    }

    /// [`Engine::lock`]: an open review is rolled back.
    pub(crate) fn discard_survivor_review(&self) {
        let open = self.inner.survivor.lock().expect("survivor").take();
        if let Some(r) = open
            && let Err(e) = self.abandon(r)
        {
            warn!(error = %e, "a survivor review could not be undone");
        }
    }

    /// Rolls a review back and gives the source back. If the state file could not be updated
    /// the source stays frozen (the next start resolves it).
    fn abandon(&self, mut review: Review) -> Result<()> {
        if !review.roll_back() {
            return Err(EngineError::Invalid(
                "joining the new vault could not be undone now; restart LocalPass to finish \
                 undoing it"
                    .into(),
            ));
        }
        self.release(&review.source, review.sync_wanted, &review.rt);
        Ok(())
    }

    /// Unfreezes `source` and starts sync again if it was on (on the runtime the join ran on,
    /// so this also works from a thread outside it).
    fn release(&self, source: &Arc<VaultCtx>, sync_wanted: bool, rt: &tokio::runtime::Handle) {
        let _ = source.phase.compare_exchange(
            PHASE_FROZEN,
            PHASE_LIVE,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        if sync_wanted && self.is_active(source) {
            let engine = self.clone();
            rt.spawn(async move {
                if let Err(e) = engine.start_service().await {
                    warn!(error = %e, "sync did not start again after a survivor review");
                }
            });
        }
    }

    /// Test-only: drops the open review as a killed process would (files and the state file
    /// stay as they are; only the file handles close).
    #[cfg(test)]
    pub(crate) fn crash_survivor_review(&self) {
        if let Some(mut r) = self.inner.survivor.lock().expect("survivor").take() {
            r.armed = false;
            drop(r);
        }
    }

    fn survivor_commit_blocking(
        &self,
        mut review: Review,
        selected: &BTreeSet<String>,
    ) -> std::result::Result<SurvivorReport, Abort> {
        match self.survivor_import(&mut review, selected) {
            Ok(report) => Ok(report),
            Err(Abort::Clean(e)) => {
                if review.roll_back() {
                    Err(Abort::Clean(e))
                } else {
                    review.armed = false;
                    Err(Abort::Stuck(EngineError::Invalid(format!(
                        "joining the new vault failed ({e}) and could not be undone; restart \
                         LocalPass to finish undoing it"
                    ))))
                }
            }
            Err(other) => {
                // Unknown or deliberately left state: never undone here.
                review.armed = false;
                Err(other)
            }
        }
    }

    /// Writes the selected changes, verifies, activates and switches (see the module notes).
    fn survivor_import(
        &self,
        review: &mut Review,
        selected: &BTreeSet<String>,
    ) -> std::result::Result<SurvivorReport, Abort> {
        let source = review.source.clone();
        let guard = self.session();
        if !self.is_active(&source) {
            return Err(Abort::Clean(EngineError::VaultReplaced));
        }
        let old_sk = {
            let s = guard.as_ref().ok_or(EngineError::Locked)?;
            SigningKey::from_bytes(&s.sk.to_bytes())
        };
        let side = review
            .side
            .as_mut()
            .ok_or_else(|| EngineError::Invalid("the review has no staged vault".into()))?;
        let n = side.ctx.clone();
        n.check_writable()?;
        let platform = self.inner.config.platform.clone();

        // The new ops, all of this device's new identity, after everything observed in N.
        let mut ops: Vec<DataOp<OpTime>> = vec![DataOp::DeviceMetaSet {
            device: n.me,
            hlc: side.session.tick()?,
            name: review.device_name.clone(),
            platform,
        }];
        let mut by_item: BTreeMap<ItemId, Vec<FieldSet>> = BTreeMap::new();
        let mut folders: Vec<(FolderId, Option<String>)> = Vec::new();
        let (mut imported, mut conflicts) = (0usize, 0usize);
        for c in review
            .candidates
            .iter()
            .filter(|c| selected.contains(&c.id))
        {
            imported += 1;
            conflicts += usize::from(c.conflict);
            match &c.write {
                Write::Fields { item, fields } => {
                    by_item
                        .entry(*item)
                        .or_default()
                        .extend(fields.iter().cloned());
                }
                Write::Folder { folder, name } => folders.push((*folder, name.clone())),
            }
        }
        let mut expected: Vec<(ItemId, String, FieldValue)> = Vec::new();
        for (item, fields) in &by_item {
            for f in fields {
                expected.push((*item, f.key.clone(), f.value.clone()));
            }
        }
        for (item, fields) in by_item {
            let whole = DataOp::ItemSet {
                item,
                hlc: side.session.tick()?,
                fields,
            };
            if cbor::to_vec(&whole)?.len() <= MAX_DATA_OP_LEN {
                ops.push(whole);
                continue;
            }
            // Too large for one op: one op per field (a field that still does not fit fails
            // the whole import, nothing written).
            let DataOp::ItemSet { fields, .. } = whole else {
                unreachable!()
            };
            for f in fields {
                ops.push(DataOp::ItemSet {
                    item,
                    hlc: side.session.tick()?,
                    fields: vec![f],
                });
            }
        }
        for (folder, name) in &folders {
            ops.push(DataOp::FolderSet {
                folder: *folder,
                hlc: side.session.tick()?,
                name: name.clone(),
            });
        }
        if let Some(sv) = &review.rejoin_source {
            ops.push(DataOp::DeviceRejoined {
                hlc: side.session.tick()?,
                rejoin: RejoinRecord::sign(&old_sk, &n.vault_id, n.me, sv),
            });
        }
        drop(old_sk);
        let last = ops
            .iter()
            .filter_map(|o| match o.time() {
                Some(OpTime::Logical(t)) => Some(t.lamport),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        let (vk, sk) = (&side.session.vk, &side.session.sk);
        let written = n.replica.append_local_data_batch(
            &[(meta::CLOCK_LAMPORT, &last.to_be_bytes())],
            |first| {
                ops.iter()
                    .enumerate()
                    .map(|(i, op)| {
                        create_versioned_data_op(
                            OpVersion::V2,
                            n.vault_id,
                            vk,
                            sk,
                            first + i as u64,
                            op,
                        )
                    })
                    .collect()
            },
        );
        wipe_data_ops(&mut ops);
        written?;
        self.stop_at(Step::BeforeVerify)?;

        // Verify N from disk with a new connection.
        let ds = self.inner.secrets.load_or_create()?;
        let verified = verify_joined(
            &generation::db_path(&review.dir, review.target),
            n.vault_id,
            review.genesis,
            n.me,
            &review.kek,
            &ds,
            &expected,
            &folders,
            review.rejoin_source.is_some(),
        );
        for (_, _, v) in expected.iter_mut() {
            v.wipe();
        }
        let (replica, session, net) = verified?;
        drop(review.side.take());

        // Prepared, then the activation point (3a's steps f and g).
        let _generations = self.inner.generations.lock().expect("generations");
        let mut state = generation::load(&review.dir)?;
        match state.pending.as_mut() {
            Some(p) if p.target == review.target && p.stage == Stage::Staging => {
                p.stage = Stage::Prepared;
            }
            _ => {
                return Err(Abort::Clean(EngineError::Invalid(
                    "the staged vault is no longer pending".into(),
                )));
            }
        }
        generation::save(&review.dir, &state)?;
        // From here a restart completes the join: never rolled back.
        review.armed = false;
        if self.hook(Step::AfterPrepared) == Some(crate::recovery::Action::Crash) {
            return Err(Abort::Crash);
        }
        state.activate(now_ms()).map_err(Abort::Stuck)?;
        generation::save(&review.dir, &state).map_err(|e| {
            Abort::Stuck(EngineError::Invalid(format!(
                "the joined vault could not be activated ({e}); restart LocalPass to finish \
                 joining"
            )))
        })?;
        if self.hook(Step::AfterActivation).is_some() {
            return Err(Abort::Crash);
        }
        drop(_generations);

        let new_ctx = Arc::new(VaultCtx::new(
            n.vault_id,
            n.me,
            replica,
            Some(net),
            format::classify(
                LOGICAL_VAULT_FORMAT,
                self.inner.config.current_vault_format(),
            ),
            OpVersion::V2,
            review.target,
        ));
        let new_vault = n.vault_id;
        drop(n);
        self.switch_to(guard, &source, new_ctx, session);
        let skipped = review.candidates.len() - imported;
        let mut warnings = Vec::new();
        if conflicts > 0 {
            warnings.push(format!(
                "{conflicts} imported {} also changed in the new vault; both values are kept \
                 as a conflict, please choose one in the item.",
                if conflicts == 1 {
                    "value was"
                } else {
                    "values were"
                }
            ));
        }
        if review.rejoin_source.is_none() {
            warnings.push(
                "The new vault was not recovered from this device's vault, so other devices \
                 do not see this device as rejoined."
                    .into(),
            );
        }
        if skipped > 0 {
            warnings.push(format!(
                "{skipped} {} not imported; {} in the archive of the old vault.",
                if skipped == 1 {
                    "change was"
                } else {
                    "changes were"
                },
                if skipped == 1 {
                    "it stays"
                } else {
                    "they stay"
                },
            ));
        }
        let report = SurvivorReport {
            new_vault_fingerprint: fingerprint(new_vault.as_bytes()),
            new_generation: review.target,
            archived_generation: source.generation,
            imported,
            skipped,
            conflicts,
            quick_unlock_was_enabled: review.quick_was_enabled,
            warnings,
        };
        info!(
            generation = review.target,
            archived = source.generation,
            imported,
            "joined the new vault as a survivor"
        );
        self.emit_replaced(&source.vault_id, &new_vault);
        Ok(report)
    }
}

/// After a failed join: the review (if any) was dropped and rolled back; this also covers a
/// failure between the state-file write and the review's creation. True when nothing of ours
/// is left pending.
fn roll_back_staging_if_ours(dir: &Path, ctx: &VaultCtx) -> bool {
    match generation::load(dir) {
        Ok(state) => match state.pending {
            Some(p) if p.source == ctx.generation && p.stage == Stage::Staging => {
                roll_back_staging(dir, p.target)
            }
            Some(_) => false,
            None => true,
        },
        Err(_) => false,
    }
}

fn wipe_data_ops(ops: &mut [DataOp<OpTime>]) {
    for op in ops {
        match op {
            DataOp::ItemSet { fields, .. } => fields.iter_mut().for_each(|f| f.value.wipe()),
            DataOp::FolderSet { name: Some(n), .. } => n.zeroize(),
            _ => {}
        }
    }
}

/// The staged generation after the import: identity, format, keys, roster (this device a member
/// that wrote no roster op), and every imported value current.
#[allow(clippy::too_many_arguments)]
fn verify_joined(
    path: &Path,
    vault_id: VaultId,
    genesis: DeviceId,
    me: DeviceId,
    kek: &Key32,
    ds: &Key32,
    fields: &[(ItemId, String, FieldValue)],
    folders: &[(FolderId, Option<String>)],
    rejoin: bool,
) -> std::result::Result<Verified, Abort> {
    let failed = |what: &str| {
        Abort::Clean(EngineError::Invalid(format!(
            "survivor check failed: {what}"
        )))
    };
    let handle = Arc::new(Mutex::new(Store::open(path)?));
    let (vault_blob, net_blob, last) = {
        let store = handle.lock().expect("store");
        let get = |k: &str| store.meta_get(k);
        if get(meta::VAULT_ID)?.as_deref() != Some(vault_id.as_bytes())
            || get(meta::DEVICE_ID)?.as_deref() != Some(me.as_bytes())
            || get(meta::GENESIS)?.as_deref() != Some(genesis.as_bytes())
        {
            return Err(failed("the new vault's identity"));
        }
        if format::decode(get(format::META_VAULT_FORMAT)?.as_deref()) != LOGICAL_VAULT_FORMAT {
            return Err(failed("the new vault's format"));
        }
        if store
            .ops_by_class(OpClass::Roster)?
            .iter()
            .any(|op| op.author() == me || op.version() != OpVersion::V2)
        {
            return Err(failed("the roster"));
        }
        let last = get(meta::CLOCK_LAMPORT)?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(u64::from_be_bytes)
            .ok_or_else(|| failed("the clock"))?;
        (
            get(meta::KEYS_VAULT)?.ok_or_else(|| failed("the keys"))?,
            get(meta::KEYS_NET)?.ok_or_else(|| failed("the network keys"))?,
            last,
        )
    };
    let replica = Arc::new(Replica::open(handle, vault_id, genesis, me, OpVersion::V2)?);
    if !replica.view().is_active(&me) {
        return Err(failed("this device is not a member"));
    }
    let VaultKeys { vk, sk, nk, noise } =
        keys::open_vault_keys(kek, b"vault", &vault_id, &me, &vault_blob)
            .map_err(|_| failed("the keys do not open with the password"))?;
    let (net_nk, net_noise) =
        keys::open_net(ds, &vault_id, &me, &net_blob).map_err(|_| failed("the network keys"))?;
    if net_nk != nk || net_noise.public() != noise.public() {
        return Err(failed("the network keys"));
    }
    let session = Unlocked::load(vk, sk, &replica, OpClock::Logical(LamportClock::new(last)))?;
    if session.undecryptable != 0 {
        return Err(failed("the new vault's ops"));
    }
    for (item, key, value) in fields {
        let current = session
            .state
            .items
            .get(item)
            .and_then(|i| i.winner(key))
            .map(|e| &e.value);
        if current != Some(value) {
            return Err(failed(&format!("field {key} of item {item}")));
        }
    }
    for (folder, name) in folders {
        if session.state.folders.get(folder).map(|f| &f.name) != Some(name) {
            return Err(failed(&format!("folder {folder}")));
        }
    }
    if rejoin && !session.state.rejoins.keys().any(|r| r.author == me) {
        return Err(failed("the rejoin record"));
    }
    Ok((replica, session, (nk, noise)))
}

// ---- the review itself (pure) ----

/// Compares this device's state `b` against the new vault's state `n` (see the module notes and
/// `docs/handoff-phase9.md`, 9.2.3b). Returns the candidates (with the values to write), their
/// DTOs (no secret values) and what was skipped.
fn compute_review(
    b: &VaultState,
    undecryptable: usize,
    n: &VaultState,
    base: &Baseline,
) -> (Vec<Candidate>, Vec<SurvivorChange>, SurvivorSkipped) {
    let mut out = Vec::new();
    let mut dto = Vec::new();
    let mut skipped = SurvivorSkipped {
        undecryptable,
        ..Default::default()
    };
    let credential_ids = ReplayTarget::of(n).credential_ids;
    let changed_since = |item: &ItemState| {
        item.fields
            .values()
            .flatten()
            .any(|e: &FieldEntry| base.after(&e.stamp))
    };

    for (id, bi) in &b.items {
        if n.purged.contains_key(id) {
            if changed_since(bi) {
                skipped.purged_in_new_vault += 1;
            }
            continue;
        }
        let title = bi.text(fkeys::TITLE).map(shown);
        match n.items.get(id) {
            None => {
                if !changed_since(bi) {
                    continue;
                }
                if bi.text(fkeys::KIND) == Some(kinds::PASSKEY)
                    && bi
                        .text(fkeys::PASSKEY_CREDENTIAL_ID)
                        .is_some_and(|c| credential_ids.contains(c))
                {
                    skipped.passkey_already_there += 1;
                    continue;
                }
                let fields: Vec<FieldSet> = bi
                    .fields
                    .iter()
                    .filter_map(|(key, entries)| {
                        let w = entries.last()?;
                        importable(&w.value).then(|| FieldSet {
                            key: key.clone(),
                            value: w.value.clone(),
                            base: None,
                        })
                    })
                    .collect();
                let cid = format!("item:{id}");
                dto.push(SurvivorChange {
                    id: cid.clone(),
                    kind: "newItem".into(),
                    conflict: false,
                    item_id: Some(id.to_string()),
                    item_title: title,
                    field: None,
                    field_label: None,
                    secret: false,
                    this_value: None,
                    new_vault_value: None,
                    note: Some(if bi.is_trashed() {
                        "Not in the new vault; added with its current values, in the trash as \
                         here."
                            .into()
                    } else {
                        "Not in the new vault; added with its current values.".into()
                    }),
                });
                out.push(Candidate {
                    id: cid,
                    conflict: false,
                    write: Write::Fields { item: *id, fields },
                });
            }
            Some(ni) => {
                for (key, entries) in &bi.fields {
                    let Some(w) = entries.last() else { continue };
                    if !base.after(&w.stamp) || matches!(w.value, FieldValue::Unknown) {
                        continue;
                    }
                    let nw = ni.winner(key);
                    let theirs = nw.map_or(&FieldValue::Null, |e| &e.value);
                    if &w.value == theirs {
                        skipped.identical += 1;
                        continue;
                    }
                    let conflict = nw.is_some_and(|e| !base.replayed(&e.stamp));
                    // Plain: an ordinary later edit of the new vault's value. Both changed: the
                    // same base as the new vault's current value, so both are a conflict.
                    let set_base = match nw {
                        None => None,
                        Some(e) if conflict => e.base,
                        Some(e) => Some(e.stamp.op_ref()),
                    };
                    let secret = is_secret(key, &w.value) || is_secret(key, theirs);
                    let cid = format!("field:{id}:{key}");
                    dto.push(SurvivorChange {
                        id: cid.clone(),
                        kind: "changedField".into(),
                        conflict,
                        item_id: Some(id.to_string()),
                        item_title: title.clone(),
                        field: Some(key.clone()),
                        field_label: Some(field_label(key, &w.value)),
                        secret,
                        this_value: (!secret).then(|| show_value(key, &w.value, b)),
                        new_vault_value: (!secret).then(|| show_value(key, theirs, n)),
                        note: conflict.then(|| {
                            "Also changed in the new vault: importing keeps both values as a \
                             conflict to resolve."
                                .into()
                        }),
                    });
                    out.push(Candidate {
                        id: cid,
                        conflict,
                        write: Write::Fields {
                            item: *id,
                            fields: vec![FieldSet {
                                key: key.clone(),
                                value: w.value.clone(),
                                base: set_base,
                            }],
                        },
                    });
                }
            }
        }
    }

    for (id, stamp) in &b.purged {
        if !base.after(stamp) {
            continue;
        }
        let Some(ni) = n.items.get(id) else {
            // Not in the new vault (or deleted for good there too): nothing to do.
            if n.purged.contains_key(id) {
                skipped.identical += 1;
            }
            continue;
        };
        if ni.is_trashed() {
            skipped.identical += 1;
            continue;
        }
        let cid = format!("purge:{id}");
        dto.push(SurvivorChange {
            id: cid.clone(),
            kind: "deletedForGood".into(),
            conflict: false,
            item_id: Some(id.to_string()),
            item_title: ni.text(fkeys::TITLE).map(shown),
            field: None,
            field_label: None,
            secret: false,
            this_value: None,
            new_vault_value: None,
            note: Some(
                "Deleted for good on this device: it is moved to the new vault's trash, never \
                 deleted for good automatically."
                    .into(),
            ),
        });
        out.push(Candidate {
            id: cid,
            conflict: false,
            write: Write::Fields {
                item: *id,
                fields: vec![FieldSet {
                    key: fkeys::TRASHED.into(),
                    value: FieldValue::Bool(true),
                    base: ni.winner(fkeys::TRASHED).map(|e| e.stamp.op_ref()),
                }],
            },
        });
    }

    for (id, f) in &b.folders {
        if !base.after(&f.stamp) {
            continue;
        }
        let theirs = n.folders.get(id);
        let their_name = theirs.and_then(|t| t.name.as_ref());
        if f.name.as_ref() == their_name {
            skipped.identical += 1;
            continue;
        }
        let conflict = theirs.is_some_and(|t| !base.replayed(&t.stamp));
        let name_of =
            |nm: Option<&String>| nm.map_or_else(|| "(deleted)".to_string(), |s| shown(s));
        let cid = format!("folder:{id}");
        dto.push(SurvivorChange {
            id: cid.clone(),
            kind: "folder".into(),
            conflict,
            item_id: None,
            item_title: None,
            field: None,
            field_label: Some("Folder".into()),
            secret: false,
            this_value: Some(name_of(f.name.as_ref())),
            new_vault_value: theirs.map(|_| name_of(their_name)),
            note: Some(if conflict {
                "Also changed in the new vault: importing replaces the new vault's folder name."
                    .into()
            } else if f.name.is_none() {
                "Deleted on this device.".into()
            } else {
                "Created or renamed on this device.".into()
            }),
        });
        out.push(Candidate {
            id: cid,
            conflict,
            write: Write::Folder {
                folder: *id,
                name: f.name.clone(),
            },
        });
    }
    (out, dto, skipped)
}

/// A value a new item is created with: not cleared, and readable by this build (a value of a
/// newer build decodes as `Unknown`, its content is not known here).
fn importable(v: &FieldValue) -> bool {
    !v.is_null() && !matches!(v, FieldValue::Unknown)
}

/// Whether a value of `key` is a secret whose value is never shown in a review: what the engine
/// treats as secret ([`fkeys::is_secret`]), hidden custom fields, and notes (they often hold
/// secrets; the review only says that they differ).
fn is_secret(key: &str, value: &FieldValue) -> bool {
    fkeys::is_secret(key)
        || key == fkeys::NOTES
        || matches!(value, FieldValue::Custom(c) if c.hidden)
}

fn field_label(key: &str, value: &FieldValue) -> String {
    let label = match key {
        fkeys::KIND => "Type",
        fkeys::TITLE => "Title",
        fkeys::USERNAME => "User name",
        fkeys::PASSWORD => "Password",
        fkeys::URLS => "Websites",
        fkeys::NOTES => "Notes",
        fkeys::TOTP => "2FA secret",
        fkeys::FOLDER => "Folder",
        fkeys::FAVORITE => "Favourite",
        fkeys::TRASHED => match value.as_bool() {
            Some(true) => "Moved to trash",
            _ => "Restored from trash",
        },
        fkeys::CARD_HOLDER => "Cardholder",
        fkeys::CARD_BRAND => "Card brand",
        fkeys::CARD_NUMBER => "Card number",
        fkeys::CARD_EXP_MONTH => "Expiry month",
        fkeys::CARD_EXP_YEAR => "Expiry year",
        fkeys::CARD_CVV => "Security code",
        k if k.starts_with(fkeys::CUSTOM_PREFIX) => {
            return match value {
                FieldValue::Custom(c) => shown(&c.label),
                _ => "Custom field".into(),
            };
        }
        k if k.starts_with("passkey.") => return format!("Passkey {}", shown(&k[8..])),
        other => return shown(other),
    };
    label.into()
}

fn show_value(key: &str, value: &FieldValue, state: &VaultState) -> String {
    match value {
        FieldValue::Text(t) if key == fkeys::FOLDER => FolderId::parse(t)
            .ok()
            .and_then(|f| state.folder_name(&f))
            .map_or_else(|| "(no folder)".into(), shown),
        FieldValue::Text(t) => shown(t),
        FieldValue::Bool(v) => match (key, v) {
            (fkeys::TRASHED, true) => "In the trash".into(),
            (fkeys::TRASHED, false) => "Not in the trash".into(),
            (fkeys::FAVORITE, true) => "Favourite".into(),
            (fkeys::FAVORITE, false) => "Not a favourite".into(),
            (_, true) => "Yes".into(),
            (_, false) => "No".into(),
        },
        FieldValue::List(l) => shown(&l.join(", ")),
        FieldValue::Custom(c) => shown(&c.value),
        FieldValue::Null => "(empty)".into(),
        FieldValue::Unknown => "(not readable by this version)".into(),
    }
}

/// Display text: control, bidi and other invisible formatting characters dropped, cut to
/// [`MAX_SHOWN_CHARS`].
fn shown(s: &str) -> String {
    let invisible = |c: char| {
        c.is_control()
            || matches!(c,
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
    };
    let clean: String = s.chars().filter(|c| !invisible(*c)).collect();
    if clean.chars().count() <= MAX_SHOWN_CHARS {
        clean
    } else {
        let mut cut: String = clean.chars().take(MAX_SHOWN_CHARS).collect();
        cut.push('…');
        cut
    }
}

/// The source devices that rejoined this vault: `DeviceRejoined` records written by a current
/// member about itself (`new_device` = the op's author), for `record`'s source vault, with a
/// valid signature of the old device for this vault. Others are ignored (counted in the log).
pub(crate) fn rejoined_devices(
    session: &Unlocked,
    ctx: &VaultCtx,
    record: &RecoveryRecord,
) -> BTreeSet<Vec<u8>> {
    let view = ctx.replica.view();
    let mut out = BTreeSet::new();
    let mut ignored = 0usize;
    for (op, entry) in &session.state.rejoins {
        let r = &entry.record;
        if op.author == r.new_device
            && r.source_vault == record.source_vault
            && view.is_active(&r.new_device)
            && r.signed_by_old_device(&ctx.vault_id)
        {
            out.insert(r.old_device.as_bytes().to_vec());
        } else {
            ignored += 1;
        }
    }
    if ignored > 0 {
        warn!(ignored, "rejoin records that do not check out were ignored");
    }
    out
}
