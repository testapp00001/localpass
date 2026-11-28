//! Vault recovery (Phase 9.2, task 3a): replacing the vault on the device that starts it.
//!
//! A recovery builds a new vault next to the current one: a fresh vault id, signing key, Noise
//! key, vault key, network key and password salt, a version 2 genesis with only this device in
//! it, and the source's whole content replayed losslessly (the same replay as a version 2
//! restore, `snapshot.rs`). The new vault is verified from disk, activated with one atomic
//! write of the `generations` state file (`generation.rs`) and the source is kept, inert, as a
//! recovery archive. It is also the way a legacy (format 1) vault becomes a format 2 vault and
//! the only way to remove a device from a format 2 vault: every other device must join the new
//! vault again by pairing.
//!
//! Two steps: [`Engine::recovery_preview`] re-checks the master password, captures a snapshot
//! and returns what would happen (no secrets); [`Engine::recovery_commit`] consumes that
//! preview (single use, tied to the source generation and revision) and does the work.
//!
//! Steps of a commit, and what a crash at each leaves (the next `Engine::open` resolves it):
//!
//! 1. Freeze the source (writes, sync, pairing refused with
//!    [`EngineError::RecoveryInProgress`]), cancel the invite and pending approvals, stop sync
//!    and wait (at most [`SYNC_DRAIN`]) until every sync session that was already running has
//!    ended. One still running then: unfrozen, sync restarted if it was on,
//!    [`EngineError::SyncStillRunning`], nothing written.
//! 2. Under the session lock, re-check that the vault's revision is still the preview's.
//! 3. State file: pending `Staging(N)`. Crash from here to 6: rolled back (N deleted).
//! 4. Build generation N: transaction 1 = genesis and keys (no vault id yet); transaction 2 =
//!    this device's record, the replay, the [`DataOp::VaultRecovered`] record, the clock, the
//!    provenance archive and the vault id.
//! 5. Verify N from disk with a new connection (roster, authors, keys, content).
//! 6. State file: pending `Prepared(N)`. Crash from here on: completed (N becomes active).
//! 7. State file: active = N, archives += source, nothing pending (**the activation point**).
//! 8. In process: new ctx, replica, store handle and session (the verified one, no extra
//!    Argon2), the old session wiped, the archive stripped of `keys.quick` and `keys.net`, the
//!    events [`EngineEvent::VaultReplaced`], `Status(Unlocked)`, `VaultChanged`, sync restarted
//!    if it was on.
//!
//! Lock order during the switch: session, then the `generations` mutex, then the vault and
//! store-handle locks (write). Everything else takes the session lock before a store lock, and
//! nothing takes the session lock while holding the vault or store-handle lock.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use data_encoding::{BASE32_NOPAD, HEXLOWER};
use lp_core::cbor;
use lp_core::clock::{LamportClock, LogicalTime, MAX_LAMPORT, OpClock};
use lp_core::crypto::{Key32, NoiseKeypair, SigningKey, derive_kek, random_bytes, sha256};
use lp_core::hlc::now_ms;
use lp_core::ids::{DeviceId, VaultId};
use lp_core::materialize::VaultState;
use lp_core::model::{
    DataOp, DeviceKeys, MAX_DATA_OP_LEN, MAX_RECOVERY_DEVICES, MAX_RECOVERY_NAME_BYTES,
    RecoveredDevice, RecoveryRecord, RosterOp, clip_name, keys as fkeys, kinds,
};
use lp_core::op::{OpClass, OpVersion, create_data_op_v2, create_versioned_roster_op};
use lp_core::snapshot::{
    ArchivedDevice, ReplayReport, ReplayTarget, SnapEntry, SnapField, SnapshotSource,
    VaultSnapshot, plan_replay, wipe_ops,
};
use lp_store::Store;
use lp_sync::Replica;
use serde::Serialize;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::format::{self, LOGICAL_VAULT_FORMAT};
use crate::generation::{self, Pending, Stage};
use crate::keys::{self, VaultKeys, meta};
use crate::session::Unlocked;
use crate::snapshot::{PROVENANCE_ARCHIVE, capture, sealed_archive, sign_replay};
use crate::{
    Engine, EngineError, EngineEvent, PHASE_FROZEN, PHASE_LIVE, PHASE_RETIRED, Result, VaultCtx,
    VaultStatus, unlock_meta,
};

/// How long a preview can be committed.
pub const PREVIEW_TTL: Duration = Duration::from_secs(10 * 60);

/// How long a commit waits, after stopping sync, for sync sessions that were already running
/// to end. Still running then: the commit stops with [`EngineError::SyncStillRunning`].
pub const SYNC_DRAIN: Duration = Duration::from_secs(5);

// ---- DTOs (no secrets, values, titles or user names) ----

/// What a recovery would do. `token` commits it ([`Engine::recovery_commit`]).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryPreview {
    pub token: String,
    pub source: RecoverySource,
    pub this_device: ThisDeviceInfo,
    pub counts: RecoveryCounts,
    pub review: RecoveryReview,
    pub devices: Vec<RecoveryDevice>,
    pub effects: RecoveryEffects,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverySource {
    pub vault_fingerprint: String,
    pub format: u32,
    pub generation: u64,
    /// The snapshot revision (hex): a commit checks the vault still has it.
    pub revision: String,
    pub taken_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThisDeviceInfo {
    pub fingerprint: String,
    pub name: String,
    pub platform: String,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCounts {
    pub live_items: usize,
    pub trashed_items: usize,
    /// Folders that are not deleted.
    pub folders: usize,
    /// Passkeys outside the trash.
    pub passkeys: usize,
    /// Earlier values and alternatives (every value but each field's current one).
    pub history_values: usize,
    /// Fields that have conflicting alternatives.
    pub conflicted_fields: usize,
    /// Item ids deleted for good.
    pub purged: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryReview {
    pub future_dated: usize,
    pub out_of_range: usize,
    pub flagged: usize,
    pub undecryptable: u64,
}

/// A device of the source vault.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryDevice {
    pub name: String,
    pub platform: String,
    /// Preview: `active`, `revoked` or `pending` in the source roster. Report: `mustRejoin`.
    /// Status: `outstanding`.
    pub status: String,
    pub fingerprint: String,
    pub is_this_device: bool,
    /// The highest change of that device this device had (and carries over).
    pub applied_seq: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryEffects {
    pub devices_that_must_rejoin: usize,
    pub quick_unlock_will_be_disabled: bool,
    pub browser_and_provider_sessions_close: bool,
    pub source_kept_as_archive: bool,
    pub legacy_migration: bool,
}

/// What a commit did.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryReport {
    pub new_vault_fingerprint: String,
    pub new_generation: u64,
    pub archived_generation: u64,
    pub replay: ReplayReport,
    pub devices_to_rejoin: Vec<RecoveryDevice>,
    pub quick_unlock_was_enabled: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryStatus {
    pub in_progress: bool,
    pub archives: Vec<RecoveryArchive>,
    /// Unlocked only: the vault this one was recovered from.
    pub recovered_from: Option<RecoveredFrom>,
    /// Unlocked only: the source's other devices, `outstanding` or `rejoined` (a valid
    /// `DeviceRejoined` record of that old device names a current member).
    pub outstanding_devices: Vec<RecoveryDevice>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryArchive {
    pub generation: u64,
    pub vault_fingerprint: String,
    pub format: u32,
    pub archived_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveredFrom {
    pub vault_fingerprint: String,
    pub format: u32,
    pub taken_ms: u64,
}

/// The grouped fingerprint shown for a device or vault id (the same scheme as
/// `DeviceId::fingerprint`).
pub fn fingerprint(bytes: &[u8]) -> String {
    let encoded = BASE32_NOPAD.encode(&sha256(bytes));
    encoded.as_bytes()[..16]
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("base32 is ascii"))
        .collect::<Vec<_>>()
        .join("-")
}

// ---- the pending preview ----

/// A preview's secrets: the snapshot, the new password salt and key-encryption key. Wiped on
/// drop (the snapshot wipes its values, `Key32` and the salt zeroize).
pub(crate) struct Preview {
    token: [u8; 16],
    snapshot: VaultSnapshot,
    salt: Zeroizing<[u8; 16]>,
    kek: Key32,
    generation: u64,
    revision: Vec<u8>,
    created: Instant,
    ttl: Duration,
    /// The runtime the preview was made on: sync resumes on it when the preview ends, also
    /// from a thread outside it ([`Engine::lock`], [`Engine::recovery_cancel`]).
    rt: tokio::runtime::Handle,
}

// ---- test hooks ----

/// Where a test may stop a commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Step {
    BeforeStaging,
    DuringReplay,
    BeforeVerify,
    AfterPrepared,
    AfterActivation,
}

/// `Fail`: a clean failure (everything undone). `Crash`: return at once, leaving files and the
/// state file as they are, like a process killed at that point. `Tamper` (before verification):
/// add one op to the new generation, so the content check must fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Action {
    Fail,
    Crash,
    Tamper,
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct Hooks {
    pub ttl: Option<Duration>,
    pub at: Option<(Step, Action)>,
    /// Replaces [`SYNC_DRAIN`].
    pub drain: Option<Duration>,
}

/// How a commit stopped.
pub(crate) enum Abort {
    /// Nothing changed (the staged generation, if any, was removed); the source is unfrozen.
    Clean(EngineError),
    /// Tests: stopped as if the process died; the source stays frozen.
    Crash,
    /// The activation write may or may not have reached the disk: the source stays frozen and
    /// the next start finishes the recovery or keeps the source.
    Stuck(EngineError),
}

impl<E: Into<EngineError>> From<E> for Abort {
    fn from(e: E) -> Self {
        Abort::Clean(e.into())
    }
}

/// A verified new generation, ready to activate.
struct Staged {
    vault_id: VaultId,
    me: DeviceId,
    replica: Arc<Replica>,
    session: Unlocked,
    net: (Key32, NoiseKeypair),
    replay: ReplayReport,
}

impl Engine {
    #[cfg(test)]
    pub(crate) fn set_recovery_hooks(&self, hooks: Hooks) {
        *self.inner.hooks.lock().expect("hooks") = hooks;
    }

    pub(crate) fn hook(&self, step: Step) -> Option<Action> {
        #[cfg(test)]
        {
            let h = self.inner.hooks.lock().expect("hooks");
            h.at.filter(|(s, _)| *s == step).map(|(_, a)| a)
        }
        #[cfg(not(test))]
        {
            let _ = step;
            None
        }
    }

    /// A `Fail` or `Crash` hook at `step` as an abort.
    pub(crate) fn stop_at(&self, step: Step) -> std::result::Result<(), Abort> {
        match self.hook(step) {
            Some(Action::Fail) => Err(Abort::Clean(EngineError::Invalid(format!(
                "injected failure at {step:?}"
            )))),
            Some(Action::Crash) => Err(Abort::Crash),
            _ => Ok(()),
        }
    }

    pub(crate) fn sync_drain(&self) -> Duration {
        #[cfg(test)]
        if let Some(t) = self.inner.hooks.lock().expect("hooks").drain {
            return t;
        }
        SYNC_DRAIN
    }

    pub(crate) fn preview_ttl(&self) -> Duration {
        #[cfg(test)]
        if let Some(t) = self.inner.hooks.lock().expect("hooks").ttl {
            return t;
        }
        PREVIEW_TTL
    }

    /// Drops the pending preview ([`Engine::lock`], [`Engine::leave_vault`], a survivor join).
    /// `resume`: start sync again if it is wanted (a survivor join, which stops sync itself
    /// right after, passes false).
    pub(crate) fn discard_preview(&self, resume: bool) {
        let pending = self.inner.preview.lock().expect("preview").take();
        if let Some(p) = pending {
            let rt = p.rt.clone();
            drop(p);
            self.end_sync_pause(&rt, resume);
        }
    }

    /// Ends a preview whose time is up and resumes sync. Checked lazily (sync starts, the
    /// status, a cancel or commit) and by a timer each preview starts.
    pub(crate) fn expire_preview(&self) {
        let expired = {
            let mut slot = self.inner.preview.lock().expect("preview");
            match slot.as_ref() {
                Some(p) if p.created.elapsed() > p.ttl => slot.take(),
                _ => None,
            }
        };
        if let Some(p) = expired {
            let rt = p.rt.clone();
            drop(p);
            info!("a recovery preview expired");
            self.end_sync_pause(&rt, true);
        }
    }

    /// Sync is paused for a recovery preview being made or pending (an expired one is ended
    /// first).
    pub(crate) fn sync_paused(&self) -> bool {
        self.expire_preview();
        self.inner.sync_paused.load(Ordering::SeqCst)
    }

    /// Lifts the sync pause unless another preview is pending, and with `resume` starts sync
    /// again (on `rt`, so this works from any thread) if it is wanted and the vault is live.
    fn end_sync_pause(&self, rt: &tokio::runtime::Handle, resume: bool) {
        {
            let slot = self.inner.preview.lock().expect("preview");
            if slot.is_some() {
                return;
            }
            self.inner.sync_paused.store(false, Ordering::SeqCst);
        }
        let live = self.ctx().is_ok_and(|c| c.check_live().is_ok());
        if resume && live && self.inner.sync_wanted.load(Ordering::SeqCst) {
            let engine = self.clone();
            rt.spawn(async move {
                if let Err(e) = engine.start_service().await {
                    warn!(error = %e, "sync did not start again after a recovery preview");
                }
            });
        }
    }

    /// Recovery always makes a format 2 vault, so this build must treat format 2 as current.
    pub(crate) fn ensure_recovery_target(&self) -> Result<()> {
        if self.inner.config.current_vault_format() != LOGICAL_VAULT_FORMAT {
            return Err(EngineError::Unsupported(
                "recovery makes a format 2 vault, which this build does not use".into(),
            ));
        }
        Ok(())
    }

    /// Checks the master password again, captures the vault and says what a recovery would do.
    /// The preview is kept (one at a time, a new one replaces it) until it is committed,
    /// cancelled ([`Engine::recovery_cancel`]), [`Engine::lock`] or [`Engine::leave_vault`]
    /// runs, or [`PREVIEW_TTL`] passes. Needs an unlocked vault that is current or
    /// migration-required. Runs Argon2id twice (the check and the new key) off the async
    /// thread. Writes nothing.
    ///
    /// Sync is paused while the preview is pending (stopped and drained, at most
    /// [`SYNC_DRAIN`]; a session still running then answers [`EngineError::SyncStillRunning`]
    /// and keeps nothing), so no incoming change makes the commit stale; it resumes, if it was
    /// on, when the preview ends without a commit. Local edits still make the commit stale.
    pub async fn recovery_preview(&self, password: &str) -> Result<RecoveryPreview> {
        self.ensure_recovery_target()?;
        let ctx = self.ctx()?;
        ctx.format.check_readable()?;
        ctx.check_live()?;
        if self.status() != VaultStatus::Unlocked {
            return Err(EngineError::Locked);
        }
        let dir = &self.inner.config.data_dir;
        if generation::load(dir)?.pending.is_some() {
            return Err(EngineError::RecoveryInProgress);
        }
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

        // Pause sync before the snapshot, so the preview stays current.
        let rt = tokio::runtime::Handle::current();
        self.inner.sync_paused.store(true, Ordering::SeqCst);
        if !self.shut_down_service_and_wait(self.sync_drain()).await {
            self.end_sync_pause(&rt, true);
            return Err(EngineError::SyncStillRunning);
        }
        let (this, source, on) = (self.clone(), ctx.clone(), rt.clone());
        let made =
            tokio::task::spawn_blocking(move || this.make_preview(&source, new_salt, kek, on))
                .await
                .map_err(|e| EngineError::Invalid(e.to_string()))
                .and_then(|r| r);
        match made {
            Ok(preview) => {
                let (weak, ttl) = (Arc::downgrade(&self.inner), self.preview_ttl());
                rt.spawn(async move {
                    tokio::time::sleep(ttl + Duration::from_millis(10)).await;
                    if let Some(inner) = weak.upgrade() {
                        Engine { inner }.expire_preview();
                    }
                });
                Ok(preview)
            }
            Err(e) => {
                self.end_sync_pause(&rt, true);
                Err(e)
            }
        }
    }

    /// The snapshot and DTO of a preview; keeps the preview (replacing a pending one).
    fn make_preview(
        &self,
        ctx: &Arc<VaultCtx>,
        new_salt: Zeroizing<[u8; 16]>,
        kek: Key32,
        rt: tokio::runtime::Handle,
    ) -> Result<RecoveryPreview> {
        let (quick, name) = {
            let store = ctx.replica.store();
            (
                store.meta_get(meta::KEYS_QUICK)?.is_some(),
                store
                    .meta_get(meta::DEVICE_NAME)?
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default(),
            )
        };
        let (snapshot, counts) = self.with_ctx_session(ctx, |s, ctx| {
            Ok((capture(s, &ctx.replica)?, counts_of(&s.state)))
        })?;
        // Refused here already when the record could not be written.
        recovery_record(&snapshot, &ctx.me, u64::MAX)?;
        let devices = source_devices(&snapshot, &ctx.me);
        let token: [u8; 16] = random_bytes()?;
        let preview = RecoveryPreview {
            token: HEXLOWER.encode(&token),
            source: RecoverySource {
                vault_fingerprint: fingerprint(ctx.vault_id.as_bytes()),
                format: snapshot.source.format,
                generation: ctx.generation,
                revision: HEXLOWER.encode(&snapshot.source.revision),
                taken_ms: snapshot.source.taken_ms,
            },
            this_device: ThisDeviceInfo {
                fingerprint: ctx.me.fingerprint(),
                name,
                platform: self.inner.config.platform.clone(),
            },
            counts,
            review: RecoveryReview {
                future_dated: snapshot.review.future_dated.len(),
                out_of_range: snapshot.review.out_of_range.len(),
                flagged: snapshot.review.flagged.len(),
                undecryptable: snapshot.review.undecryptable,
            },
            effects: RecoveryEffects {
                devices_that_must_rejoin: must_rejoin(&devices).count(),
                quick_unlock_will_be_disabled: quick,
                browser_and_provider_sessions_close: true,
                source_kept_as_archive: true,
                legacy_migration: snapshot.source.format == format::LEGACY_VAULT_FORMAT,
            },
            devices,
        };
        *self.inner.preview.lock().expect("preview") = Some(Preview {
            token,
            revision: snapshot.source.revision.clone(),
            snapshot,
            salt: new_salt,
            kek,
            generation: ctx.generation,
            created: Instant::now(),
            ttl: self.preview_ttl(),
            rt,
        });
        Ok(preview)
    }

    /// Ends the pending preview `token` without a recovery; sync resumes if it was on. A token
    /// that names nothing answers [`EngineError::StalePreview`] and keeps the pending preview.
    pub fn recovery_cancel(&self, token: &str) -> Result<()> {
        let preview = self.take_preview(token)?;
        let rt = preview.rt.clone();
        drop(preview);
        self.end_sync_pause(&rt, true);
        Ok(())
    }

    /// Replaces the vault as the preview `token` described (see the module notes). The preview
    /// is used up whatever happens. [`EngineError::StalePreview`] when the token is unknown,
    /// expired or used, or the vault changed since the preview; then nothing was changed.
    pub async fn recovery_commit(&self, token: &str) -> Result<RecoveryReport> {
        let preview = self.take_preview(token)?;
        let rt = preview.rt.clone();
        let ctx = match self.freeze_for_commit(&preview) {
            Ok(ctx) => ctx,
            Err(e) => {
                drop(preview);
                self.end_sync_pause(&rt, true);
                return Err(e);
            }
        };
        // Frozen: every write, sync start and pairing step is refused from here on, so the
        // preview's pause is lifted (the failure paths below restart sync themselves).
        self.end_sync_pause(&rt, false);
        let sync_wanted = self.inner.sync_wanted.load(Ordering::SeqCst);
        self.invite_cancel();
        // Sessions that were already running are separate tasks: staging starts only once
        // every one has ended, so none can store ops into the source or hold its file open.
        if !self.shut_down_service_and_wait(self.sync_drain()).await {
            ctx.phase.store(PHASE_LIVE, Ordering::SeqCst);
            if sync_wanted && let Err(e) = self.start_service().await {
                warn!(error = %e, "sync did not start again after a stopped recovery");
            }
            return Err(EngineError::SyncStillRunning);
        }
        let (this, source) = (self.clone(), ctx.clone());
        let outcome = tokio::task::spawn_blocking(move || this.commit_blocking(&source, preview))
            .await
            .map_err(|e| {
                // Unknown how far it got: the source stays frozen, the next start resolves it.
                EngineError::Invalid(format!(
                    "the recovery stopped unexpectedly ({e}); restart LocalPass to finish it"
                ))
            })?;
        match outcome {
            Ok(mut report) => {
                if sync_wanted && let Err(e) = self.start_service().await {
                    warn!(error = %e, "sync did not start on the recovered vault");
                    report
                        .warnings
                        .push(format!("Sync did not start on the new vault: {e}"));
                }
                Ok(report)
            }
            Err(Abort::Clean(e)) => {
                ctx.phase.store(PHASE_LIVE, Ordering::SeqCst);
                if sync_wanted && let Err(e) = self.start_service().await {
                    warn!(error = %e, "sync did not start again after a failed recovery");
                }
                Err(e)
            }
            Err(Abort::Stuck(e)) => Err(e),
            Err(Abort::Crash) => Err(EngineError::Invalid("recovery stopped (test crash)".into())),
        }
    }

    /// Step b's checks and the freeze.
    fn freeze_for_commit(&self, preview: &Preview) -> Result<Arc<VaultCtx>> {
        self.ensure_recovery_target()?;
        let ctx = self.ctx()?;
        if ctx.generation != preview.generation || ctx.vault_id != preview.snapshot.source.vault_id
        {
            return Err(EngineError::StalePreview);
        }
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
        Ok(ctx)
    }

    /// Takes the pending preview if `token` names it: used up from here on. A token that names
    /// no preview leaves the pending one alone; an expired preview is dropped (sync resumes).
    fn take_preview(&self, token: &str) -> Result<Preview> {
        let preview = {
            let mut slot = self.inner.preview.lock().expect("preview");
            let given = HEXLOWER.decode(token.trim().to_ascii_lowercase().as_bytes());
            if slot
                .as_ref()
                .is_none_or(|p| given.as_deref() != Ok(&p.token[..]))
            {
                return Err(EngineError::StalePreview);
            }
            slot.take().ok_or(EngineError::StalePreview)?
        };
        if preview.created.elapsed() > preview.ttl {
            let rt = preview.rt.clone();
            drop(preview);
            self.end_sync_pause(&rt, true);
            return Err(EngineError::StalePreview);
        }
        Ok(preview)
    }

    fn commit_blocking(
        &self,
        ctx: &Arc<VaultCtx>,
        preview: Preview,
    ) -> std::result::Result<RecoveryReport, Abort> {
        let dir = self.inner.config.data_dir.clone();
        let mut guard = self.session();
        if !self.is_active(ctx) {
            return Err(Abort::Clean(EngineError::StalePreview));
        }
        let s = guard.as_mut().ok_or(EngineError::Locked)?;
        if s.seen_version != ctx.replica.version() {
            s.catch_up(&ctx.replica)?;
        }
        let source = &preview.snapshot.source;
        let revision = SnapshotSource::new(ctx.vault_id, source.format, &s.applied, 0)?.revision;
        if revision != preview.revision {
            return Err(Abort::Clean(EngineError::StalePreview));
        }
        let applied = s.applied.clone();
        let (quick_was_enabled, device_name) = {
            let store = ctx.replica.store();
            (
                store.meta_get(meta::KEYS_QUICK)?.is_some(),
                store
                    .meta_get(meta::DEVICE_NAME)?
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default(),
            )
        };
        self.stop_at(Step::BeforeStaging)?;

        let _generations = self.inner.generations.lock().expect("generations");
        let mut state = generation::load(&dir)?;
        if state.pending.is_some() || state.active != ctx.generation {
            return Err(Abort::Clean(EngineError::RecoveryInProgress));
        }
        let target = state.next_generation()?;
        state.last = target;
        state.pending = Some(Pending {
            target,
            source: ctx.generation,
            stage: Stage::Staging,
            source_vault: ctx.vault_id.to_hex(),
            source_format: source.format,
            revision: HEXLOWER.encode(&revision),
            started_ms: now_ms(),
        });
        generation::save(&dir, &state)?;

        // Undoes a staged generation: first the state file (so no restart can select it), then
        // its files (left-over files are removed at the next start). If the state file cannot
        // be written, it is unknown which state is on disk: the source stays frozen.
        let roll_back = |state: &mut generation::GenerationState, e: EngineError| {
            state.pending = None;
            if let Err(save) = generation::save(&dir, state) {
                warn!(error = %save, "could not clear a failed recovery");
                return Abort::Stuck(EngineError::Invalid(format!(
                    "the recovery failed ({e}) and could not be undone ({save}); restart \
                     LocalPass to finish undoing it"
                )));
            }
            if let Err(del) = generation::delete_files(&dir, target) {
                warn!(error = %del, target, "could not remove a failed recovery's files yet");
            }
            Abort::Clean(e)
        };
        let staged = match self.build_generation(ctx, &preview, target, &device_name) {
            Ok(staged) => staged,
            Err(Abort::Clean(e)) => return Err(roll_back(&mut state, e)),
            Err(other) => return Err(other),
        };
        // Sync is off, but a session that was already running could have stored ops since.
        let prepared = (|| -> std::result::Result<(), Abort> {
            if ctx.replica.version_vector()? != applied {
                return Err(Abort::Clean(EngineError::StalePreview));
            }
            if let Some(p) = state.pending.as_mut() {
                p.stage = Stage::Prepared;
            }
            generation::save(&dir, &state)?;
            self.stop_at(Step::AfterPrepared)
        })();
        match prepared {
            Ok(()) => {}
            Err(Abort::Clean(e)) => {
                drop(staged);
                return Err(roll_back(&mut state, e));
            }
            Err(other) => return Err(other),
        }

        // The activation point. Prepared is on disk: from here a failure never unfreezes.
        state.activate(now_ms()).map_err(Abort::Stuck)?;
        generation::save(&dir, &state).map_err(|e| {
            Abort::Stuck(EngineError::Invalid(format!(
                "the recovered vault could not be activated ({e}); restart LocalPass to finish \
                 the recovery"
            )))
        })?;
        if self.hook(Step::AfterActivation).is_some() {
            return Err(Abort::Crash);
        }

        // In-process switch: from now on every caller gets the new vault.
        let Staged {
            vault_id,
            me,
            replica,
            session,
            net,
            replay,
        } = staged;
        let new_ctx = Arc::new(VaultCtx::new(
            vault_id,
            me,
            replica.clone(),
            Some(net),
            format::classify(
                LOGICAL_VAULT_FORMAT,
                self.inner.config.current_vault_format(),
            ),
            OpVersion::V2,
            target,
        ));
        self.switch_to(guard, ctx, new_ctx, session);
        let report = RecoveryReport {
            new_vault_fingerprint: fingerprint(vault_id.as_bytes()),
            new_generation: target,
            archived_generation: ctx.generation,
            warnings: warnings(&preview.snapshot, &replay),
            replay,
            devices_to_rejoin: must_rejoin(&source_devices(&preview.snapshot, &ctx.me))
                .map(|d| RecoveryDevice {
                    status: "mustRejoin".into(),
                    ..d.clone()
                })
                .collect(),
            quick_unlock_was_enabled: quick_was_enabled,
        };
        drop(preview);
        info!(
            generation = target,
            archived = ctx.generation,
            "vault replaced by recovery"
        );
        self.emit_replaced(ctx);
        Ok(report)
    }

    /// The in-process switch to a generation that was just activated: the store handle and ctx
    /// become the new ones, `session` (unlocked with the new keys) becomes the session, the old
    /// session is dropped (wiped), the old ctx is retired ([`EngineError::VaultReplaced`] for
    /// anything still holding it) and the old generation, now an archive, loses `keys.quick`
    /// and `keys.net`. `guard` is the session lock, held by the caller since its checks.
    pub(crate) fn switch_to(
        &self,
        mut guard: std::sync::MutexGuard<'_, Option<Unlocked>>,
        old: &Arc<VaultCtx>,
        new_ctx: Arc<VaultCtx>,
        session: Unlocked,
    ) {
        *self.inner.store.write().expect("store") = new_ctx.replica.store_handle();
        *self.inner.vault.write().expect("vault") = Some(new_ctx);
        let old_session = guard.replace(session);
        self.session_changed();
        old.phase.store(PHASE_RETIRED, Ordering::SeqCst);
        drop(guard);
        drop(old_session);
        // The archive is inert: no quick unlock, no network keys.
        if let Err(e) = generation::strip_store(&old.replica.store()) {
            warn!(error = %e, "could not tidy the recovery archive now; the next start does");
        }
    }

    /// The events after a switch to the now active vault: `VaultReplaced`, `Status(Unlocked)`,
    /// `VaultChanged`. `old` is the replaced vault's ctx.
    pub(crate) fn emit_replaced(&self, old: &VaultCtx) {
        let new = self.ctx().ok();
        self.emit(EngineEvent::VaultReplaced {
            old_vault: old.vault_id.to_hex(),
            new_vault: new
                .as_ref()
                .map(|c| c.vault_id.to_hex())
                .unwrap_or_default(),
            old_device: old.me.to_hex(),
            new_device: new.as_ref().map(|c| c.me.to_hex()).unwrap_or_default(),
        });
        self.emit(EngineEvent::Status(VaultStatus::Unlocked));
        self.emit(EngineEvent::VaultChanged);
    }

    /// Builds generation `target` on disk and verifies it (steps 4 and 5).
    fn build_generation(
        &self,
        ctx: &VaultCtx,
        preview: &Preview,
        target: u64,
        device_name: &str,
    ) -> std::result::Result<Staged, Abort> {
        let path = generation::db_path(&self.inner.config.data_dir, target);
        let now = now_ms();
        let vault_id = VaultId::random()?;
        let sk = SigningKey::generate()?;
        let noise = NoiseKeypair::generate()?;
        let (vk, nk) = (Key32::random()?, Key32::random()?);
        let me = sk.device_id();
        let genesis = create_versioned_roster_op(
            OpVersion::V2,
            vault_id,
            &sk,
            1,
            &RosterOp::Genesis {
                vault_id,
                keys: DeviceKeys::new(&sk, &vault_id, noise.public()),
                created_ms: now,
            },
        )?;
        let vault_blob = keys::seal_vault_keys(
            &preview.kek,
            b"vault",
            &vault_id,
            &VaultKeys {
                vk: vk.clone(),
                sk: SigningKey::from_bytes(&sk.to_bytes()),
                nk: nk.clone(),
                noise: noise.clone(),
            },
        )?;
        let ds = self.inner.secrets.load_or_create()?;
        let net_blob = keys::seal_net(&ds, &vault_id, &me, &nk, &noise)?;
        let params = cbor::to_vec(&self.inner.config.kdf)?;
        let marker = format::encode(LOGICAL_VAULT_FORMAT);
        let replay;
        {
            let mut store = Store::open(&path)?;
            // Transaction 1: genesis and keys. Without the vault id it is not a vault yet.
            store.append_batch_with_meta(
                std::slice::from_ref(&genesis),
                now,
                &[
                    (meta::GENESIS, me.as_bytes()),
                    (meta::DEVICE_ID, me.as_bytes()),
                    (meta::DEVICE_NAME, device_name.as_bytes()),
                    (meta::KDF_PARAMS, &params),
                    (meta::KDF_SALT, &preview.salt[..]),
                    (meta::KEYS_VAULT, &vault_blob),
                    (meta::KEYS_NET, &net_blob),
                    (format::META_VAULT_FORMAT, &marker),
                ],
            )?;
            let fail_at = match self.hook(Step::DuringReplay) {
                Some(Action::Crash) => return Err(Abort::Crash),
                Some(Action::Fail) => Some(1),
                _ => None,
            };
            // Transaction 2: this device's record (seq 2, Lamport 1), the replay (seq 3..,
            // Lamport 2..), the recovery record, the clock, the provenance and the vault id.
            let plan = plan_replay(&preview.snapshot, &ReplayTarget::default())?;
            let n = plan.len() as u64;
            let replay_through = 2 + n;
            let last_lamport = n + 2;
            if last_lamport > MAX_LAMPORT {
                return Err(EngineError::ClockExhausted.into());
            }
            let mut ops = vec![create_data_op_v2(
                vault_id,
                &vk,
                &sk,
                2,
                &DataOp::DeviceMetaSet {
                    device: me,
                    hlc: LogicalTime {
                        lamport: 1,
                        wall_ms: now,
                    },
                    name: device_name.to_string(),
                    platform: self.inner.config.platform.clone(),
                },
            )?];
            let mut built = Vec::new();
            let signed = sign_replay(&plan, vault_id, &vk, &sk, 3, 2, fail_at, &mut built);
            wipe_ops(&mut built);
            ops.extend(signed?);
            ops.push(create_data_op_v2(
                vault_id,
                &vk,
                &sk,
                replay_through + 1,
                &DataOp::VaultRecovered {
                    hlc: LogicalTime {
                        lamport: last_lamport,
                        wall_ms: now,
                    },
                    recovery: recovery_record(&preview.snapshot, &ctx.me, replay_through)?,
                },
            )?);
            let archive = sealed_archive(&vk, &vault_id, &me, None, &preview.snapshot)?;
            store.append_batch_with_meta(
                &ops,
                now,
                &[
                    (meta::CLOCK_LAMPORT, &last_lamport.to_be_bytes()),
                    (PROVENANCE_ARCHIVE, &archive),
                    // Last: its presence marks a complete vault.
                    (meta::VAULT_ID, vault_id.as_bytes()),
                ],
            )?;
            replay = plan.report.clone();
            match self.hook(Step::BeforeVerify) {
                Some(Action::Crash) => return Err(Abort::Crash),
                Some(Action::Fail) => {
                    return Err(
                        EngineError::Invalid("injected failure at BeforeVerify".into()).into(),
                    );
                }
                Some(Action::Tamper) => {
                    let extra = DataOp::FolderSet {
                        folder: lp_core::ids::FolderId::random()?,
                        hlc: LogicalTime {
                            lamport: last_lamport + 1,
                            wall_ms: now,
                        },
                        name: Some("tampered".into()),
                    };
                    store.append_batch(
                        &[create_data_op_v2(
                            vault_id,
                            &vk,
                            &sk,
                            replay_through + 2,
                            &extra,
                        )?],
                        now,
                    )?;
                }
                None => {}
            }
        }
        let (replica, session, net) =
            verify_generation(&path, vault_id, me, preview, &ds, replay.unresolved_bases)?;
        Ok(Staged {
            vault_id,
            me,
            replica,
            session,
            net,
            replay,
        })
    }

    /// Whether a recovery is in progress, the recovery archives on this device and, when
    /// unlocked, what this vault was recovered from and the source's other devices.
    pub fn recovery_status(&self) -> Result<RecoveryStatus> {
        self.expire_survivor_review();
        self.expire_preview();
        let state = generation::load(&self.inner.config.data_dir)?;
        let ctx = self.ctx().ok();
        let frozen = ctx
            .as_ref()
            .is_some_and(|c| c.phase.load(Ordering::SeqCst) == PHASE_FROZEN);
        let archives = state
            .archives
            .iter()
            .map(|a| RecoveryArchive {
                generation: a.generation,
                vault_fingerprint: hex_fingerprint(&a.vault_id),
                format: a.format,
                archived_ms: a.archived_ms,
            })
            .collect();
        let latest = match ctx {
            Some(_) => match self.with_session(|s, ctx| {
                Ok(vault_recovery_record(s, ctx).map(|r| {
                    let rejoined = crate::survivor::rejoined_devices(s, ctx, &r);
                    (r, rejoined)
                }))
            }) {
                Ok(r) => r,
                Err(EngineError::Locked) => None,
                Err(e) => return Err(e),
            },
            None => None,
        };
        let (recovered_from, outstanding_devices) = match latest {
            None => (None, Vec::new()),
            Some((r, rejoined)) => {
                let applied: BTreeMap<&[u8], u64> = r
                    .baseline
                    .iter()
                    .map(|v| (v.device.as_bytes(), v.seq))
                    .collect();
                let outstanding = r
                    .source_devices
                    .iter()
                    .filter(|d| d.device != r.source_device)
                    .map(|d| RecoveryDevice {
                        name: d.name.clone(),
                        platform: d.platform.clone(),
                        status: if rejoined.contains(d.device.as_bytes()) {
                            "rejoined"
                        } else {
                            "outstanding"
                        }
                        .into(),
                        fingerprint: fingerprint(d.device.as_bytes()),
                        is_this_device: false,
                        applied_seq: applied.get(d.device.as_bytes()).copied().unwrap_or(0),
                    })
                    .collect();
                (
                    Some(RecoveredFrom {
                        vault_fingerprint: fingerprint(&r.source_vault),
                        format: r.source_format,
                        taken_ms: r.taken_ms,
                    }),
                    outstanding,
                )
            }
        };
        Ok(RecoveryStatus {
            in_progress: frozen || state.pending.is_some(),
            archives,
            recovered_from,
            outstanding_devices,
        })
    }

    /// Deletes a recovery archive for good. `confirm_vault_fingerprint` must be the archive's
    /// vault fingerprint (as [`Engine::recovery_status`] lists it). Never the active vault.
    pub fn delete_recovery_archive(
        &self,
        generation: u64,
        confirm_vault_fingerprint: &str,
    ) -> Result<()> {
        let dir = &self.inner.config.data_dir;
        let _generations = self.inner.generations.lock().expect("generations");
        let mut state = generation::load(dir)?;
        if generation == state.active
            || state
                .pending
                .as_ref()
                .is_some_and(|p| p.target == generation)
        {
            return Err(EngineError::Invalid(
                "this is the vault in use, not a recovery archive".into(),
            ));
        }
        let pos = state
            .archives
            .iter()
            .position(|a| a.generation == generation)
            .ok_or_else(|| EngineError::NotFound("recovery archive".into()))?;
        let given = confirm_vault_fingerprint.trim().to_ascii_uppercase();
        if given != hex_fingerprint(&state.archives[pos].vault_id) {
            return Err(EngineError::Invalid(
                "the fingerprint does not match this archive; nothing was deleted".into(),
            ));
        }
        generation::delete_files(dir, generation)?;
        state.archives.remove(pos);
        generation::save(dir, &state)?;
        info!(generation, "recovery archive deleted");
        Ok(())
    }
}

/// A verified generation's replica, a session unlocked with its keys, and its network keys.
pub(crate) type Verified = (Arc<Replica>, Unlocked, (Key32, NoiseKeypair));

/// Step 5: opens generation `path` with a new connection and checks everything a replacement
/// must be. Returns its replica, a session unlocked with the new keys and the network keys.
fn verify_generation(
    path: &std::path::Path,
    vault_id: VaultId,
    me: DeviceId,
    preview: &Preview,
    ds: &Key32,
    unresolved: usize,
) -> std::result::Result<Verified, Abort> {
    let failed = |what: &str| {
        Abort::Clean(EngineError::Invalid(format!(
            "recovery check failed: {what}"
        )))
    };
    let handle = Arc::new(Mutex::new(Store::open(path)?));
    let (vault_blob, net_blob, last) = {
        let store = handle.lock().expect("store");
        let get = |k: &str| store.meta_get(k);
        if get(meta::VAULT_ID)?.as_deref() != Some(vault_id.as_bytes())
            || get(meta::DEVICE_ID)?.as_deref() != Some(me.as_bytes())
            || get(meta::GENESIS)?.as_deref() != Some(me.as_bytes())
        {
            return Err(failed("the new vault's identity"));
        }
        if format::decode(get(format::META_VAULT_FORMAT)?.as_deref()) != LOGICAL_VAULT_FORMAT {
            return Err(failed("the new vault's format"));
        }
        let roster = store.ops_by_class(OpClass::Roster)?;
        if roster.len() != 1
            || roster[0].author() != me
            || roster[0].seq() != 1
            || roster[0].version() != OpVersion::V2
        {
            return Err(failed("the roster is not this device's genesis alone"));
        }
        if store.version_vector()?.keys().any(|a| *a != me) {
            return Err(failed("an op is not by this device"));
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
    let replica = Arc::new(Replica::open(handle, vault_id, me, me, OpVersion::V2)?);
    if replica.view().devices().count() != 1 {
        return Err(failed("the roster is not this device's genesis alone"));
    }
    let VaultKeys { vk, sk, nk, noise } =
        keys::open_vault_keys(&preview.kek, b"vault", &vault_id, &me, &vault_blob)
            .map_err(|_| failed("the keys do not open with the password"))?;
    let (net_nk, net_noise) =
        keys::open_net(ds, &vault_id, &me, &net_blob).map_err(|_| failed("the network keys"))?;
    if net_nk != nk || net_noise.public() != noise.public() {
        return Err(failed("the network keys"));
    }
    let session = Unlocked::load(vk, sk, &replica, OpClock::Logical(LamportClock::new(last)))?;
    if session.undecryptable != 0 || session.state.recoveries.len() != 1 {
        return Err(failed("the new vault's ops"));
    }
    let again = capture(&session, &replica)?;
    if let Some(what) = content_mismatch(&preview.snapshot, &again, unresolved) {
        return Err(failed(&what));
    }
    Ok((replica, session, (nk, noise)))
}

/// Where the content of two snapshots differs, or `None`: ids, every value in order with its
/// current flag and the position its base names within the field, folders (deleted ones too)
/// and purges. Stamps, authors and op references are not compared (a replay renews them); a
/// base that pointed outside the snapshot is replayed as none, so `b` has `unresolved` fewer.
/// The description names ids and field keys only, never values.
pub(crate) fn content_mismatch(
    a: &VaultSnapshot,
    b: &VaultSnapshot,
    unresolved: usize,
) -> Option<String> {
    fn pos(f: &SnapField, e: &SnapEntry) -> Option<usize> {
        let b = e.base.as_ref()?;
        f.entries
            .iter()
            .position(|x| x.stamp.author == b.author && x.stamp.seq == b.seq)
    }
    if a.items.len() != b.items.len() {
        return Some("the number of items".into());
    }
    let (mut bases_a, mut bases_b) = (0usize, 0usize);
    for (x, y) in a.items.iter().zip(&b.items) {
        if x.id != y.id {
            return Some(format!("item ids ({} and {})", x.id, y.id));
        }
        if x.fields.len() != y.fields.len() {
            return Some(format!("the fields of item {}", x.id));
        }
        for (f, g) in x.fields.iter().zip(&y.fields) {
            if f.key != g.key || f.entries.len() != g.entries.len() {
                return Some(format!("field {} of item {}", f.key, x.id));
            }
            for (e, h) in f.entries.iter().zip(&g.entries) {
                bases_a += usize::from(e.base.is_some());
                bases_b += usize::from(h.base.is_some());
                if e.value != h.value || e.current != h.current || pos(f, e) != pos(g, h) {
                    return Some(format!("a value of field {} of item {}", f.key, x.id));
                }
            }
        }
    }
    if bases_a != bases_b + unresolved {
        return Some("value bases".into());
    }
    if a.folders.len() != b.folders.len()
        || a.folders
            .iter()
            .zip(&b.folders)
            .any(|(x, y)| x.id != y.id || x.name != y.name)
    {
        return Some("folders".into());
    }
    if a.purged.len() != b.purged.len() || a.purged.iter().zip(&b.purged).any(|(x, y)| x.id != y.id)
    {
        return Some("items deleted for good".into());
    }
    None
}

/// The vault's own recovery record, if it was created by a recovery: the one written by the
/// vault's genesis device (in a recovered vault, the device that recovered it) with the lowest
/// seq among that device's records, at the place a recovery writes it (right after the
/// replay), and only if [`RecoveryRecord::check`] passes. Any other `VaultRecovered` op, from
/// another member or a later one, is ignored: it is never shown and never used as a baseline.
/// A vault created normally therefore has none, whatever a member writes.
pub(crate) fn vault_recovery_record(session: &Unlocked, ctx: &VaultCtx) -> Option<RecoveryRecord> {
    let genesis = ctx.replica.genesis();
    let ignored = session
        .state
        .recoveries
        .keys()
        .filter(|r| r.author != genesis)
        .count();
    if ignored > 0 {
        warn!(ignored, "recovery records from other devices were ignored");
    }
    // `recoveries` is ordered by (author, seq): the first of the genesis device is its lowest.
    let (op, entry) = session
        .state
        .recoveries
        .iter()
        .find(|(r, _)| r.author == genesis)?;
    let record = &entry.record;
    let in_place = record
        .replay_through
        .checked_add(1)
        .is_some_and(|s| s == op.seq);
    (in_place && record.check().is_ok()).then(|| record.clone())
}

/// The record a recovery writes. Refused (before anything is written) for a source with more
/// than [`MAX_RECOVERY_DEVICES`] devices or one whose record would not fit one op.
fn recovery_record(
    snapshot: &VaultSnapshot,
    me: &DeviceId,
    replay_through: u64,
) -> Result<RecoveryRecord> {
    let source = &snapshot.source;
    if source.version_vector.len() > MAX_RECOVERY_DEVICES
        || snapshot.provenance.devices.len() > MAX_RECOVERY_DEVICES
    {
        return Err(EngineError::Unsupported(format!(
            "this vault has had more than {MAX_RECOVERY_DEVICES} devices; it cannot be recovered"
        )));
    }
    let record = RecoveryRecord {
        source_vault: source.vault_id.as_bytes().to_vec(),
        source_format: source.format,
        source_device: ArchivedDevice::of(me),
        baseline: source.version_vector.clone(),
        revision: source.revision.clone(),
        taken_ms: source.taken_ms,
        source_devices: snapshot
            .provenance
            .devices
            .iter()
            .map(|d| RecoveredDevice {
                device: d.device.clone(),
                name: clip_name(&d.name, MAX_RECOVERY_NAME_BYTES),
                platform: clip_name(&d.platform, MAX_RECOVERY_NAME_BYTES),
            })
            .collect(),
        replay_through,
    };
    record.check()?;
    let largest = DataOp::VaultRecovered {
        hlc: LogicalTime {
            lamport: u64::MAX,
            wall_ms: u64::MAX,
        },
        recovery: RecoveryRecord {
            replay_through: u64::MAX,
            ..record.clone()
        },
    };
    if cbor::to_vec(&largest)?.len() > MAX_DATA_OP_LEN {
        return Err(EngineError::Unsupported(
            "this vault's device list is too large to record; it cannot be recovered".into(),
        ));
    }
    Ok(record)
}

fn counts_of(state: &VaultState) -> RecoveryCounts {
    let mut c = RecoveryCounts {
        folders: state.folders.values().filter(|f| f.name.is_some()).count(),
        purged: state.purged.len(),
        ..Default::default()
    };
    for item in state.items.values() {
        if item.is_trashed() {
            c.trashed_items += 1;
        } else {
            c.live_items += 1;
            if item.text(fkeys::KIND) == Some(kinds::PASSKEY) {
                c.passkeys += 1;
            }
        }
        c.history_values += item
            .fields
            .values()
            .map(|e| e.len().saturating_sub(1))
            .sum::<usize>();
        c.conflicted_fields += item.conflicted_fields().len();
    }
    c
}

/// The source's members as the preview lists them.
fn source_devices(snapshot: &VaultSnapshot, me: &DeviceId) -> Vec<RecoveryDevice> {
    let names: BTreeMap<&[u8], (&str, &str)> = snapshot
        .provenance
        .devices
        .iter()
        .map(|d| (d.device.as_bytes(), (d.name.as_str(), d.platform.as_str())))
        .collect();
    let applied: BTreeMap<&[u8], u64> = snapshot
        .source
        .version_vector
        .iter()
        .map(|v| (v.device.as_bytes(), v.seq))
        .collect();
    snapshot
        .provenance
        .members
        .iter()
        .map(|m| {
            let fp = fingerprint(m.device.as_bytes());
            let (name, platform) = names
                .get(m.device.as_bytes())
                .map(|(n, p)| (n.to_string(), p.to_string()))
                .unwrap_or_else(|| (format!("Device {}", &fp[..4]), String::new()));
            RecoveryDevice {
                name,
                platform,
                status: m.status.clone(),
                fingerprint: fp,
                is_this_device: m.device.as_bytes() == me.as_bytes(),
                applied_seq: applied.get(m.device.as_bytes()).copied().unwrap_or(0),
            }
        })
        .collect()
}

/// Every other device that is still a member of the source: it must pair with the new vault.
fn must_rejoin(devices: &[RecoveryDevice]) -> impl Iterator<Item = &RecoveryDevice> {
    devices
        .iter()
        .filter(|d| !d.is_this_device && d.status != "revoked")
}

fn hex_fingerprint(vault_hex: &str) -> String {
    match HEXLOWER.decode(vault_hex.as_bytes()) {
        Ok(bytes) => fingerprint(&bytes),
        Err(_) => "unknown".into(),
    }
}

/// One sentence per thing in the source that a person should look at.
fn warnings(snapshot: &VaultSnapshot, replay: &ReplayReport) -> Vec<String> {
    let n = |count: usize, one: &str, many: &str| {
        format!("{count} {}", if count == 1 { one } else { many })
    };
    let review = &snapshot.review;
    let mut out = Vec::new();
    if !review.future_dated.is_empty() {
        out.push(format!(
            "{} dated far in the future by a device clock; carried over unchanged, please \
             check them.",
            n(review.future_dated.len(), "value is", "values are"),
        ));
    }
    if !review.out_of_range.is_empty() {
        out.push(format!(
            "{} with an impossible change counter never applied in the old vault; they are \
             not in the new one and stay in the archive.",
            n(review.out_of_range.len(), "change was", "changes were"),
        ));
    }
    if !review.flagged.is_empty() {
        out.push(format!(
            "{} from removed devices after their removal were carried over; please check them.",
            n(review.flagged.len(), "change", "changes"),
        ));
    }
    if review.undecryptable > 0 {
        out.push(format!(
            "{} could not be decrypted on this device; they are not in the new vault and stay \
             in the archive.",
            n(review.undecryptable as usize, "change", "changes"),
        ));
    }
    if replay.unresolved_bases > 0 {
        out.push(format!(
            "{} refer to changes that were not carried over; they are kept as history.",
            n(replay.unresolved_bases, "earlier value", "earlier values"),
        ));
    }
    out
}
