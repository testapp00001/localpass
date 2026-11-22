//! Lossless snapshots of the unlocked vault and their replay (Phase 9.2, task 2).
//!
//! [`Engine::snapshot`] captures the session's whole decrypted state as an
//! [`lp_core::snapshot::VaultSnapshot`] (also for a migration-required legacy vault: that is
//! where a migration starts). [`Engine::restore_snapshot`] replays one into this format 2 vault
//! as new data ops signed by this device, all in one store transaction. Version 2 backups use
//! both (`import_export.rs`); vault recovery (`recovery.rs`) captures with [`capture`] and builds
//! its new generation with [`sign_replay`] and [`sealed_archive`], the same steps a restore takes.
//!
//! The source's devices and roster are provenance only: they are kept, sealed under the vault
//! key, in this device's local `meta` ([`PROVENANCE_ARCHIVE`]), never as roster or device ops,
//! so they authorize nothing and do not sync.

use lp_core::cbor;
use lp_core::clock::{LogicalTime, MAX_LAMPORT, OpTime};
use lp_core::crypto::SigningKey;
use lp_core::crypto::{self, Key32};
use lp_core::hlc::now_ms;
use lp_core::ids::{DeviceId, VaultId};
use lp_core::model::DataOp;
use lp_core::op::{OpClass, OpVersion, SignedOp, create_data_op_v2};
use lp_core::roster::RosterRecord;
use lp_core::snapshot::{
    Provenance, ReplayPlan, ReplayReport, ReplayTarget, SnapshotReview, SnapshotSource,
    VaultSnapshot, plan_replay, wipe_ops,
};
use lp_sync::Replica;
use serde::{Deserialize, Serialize};

use crate::format::{LEGACY_VAULT_FORMAT, LOGICAL_VAULT_FORMAT};
use crate::keys::meta;
use crate::session::Unlocked;
use crate::{Engine, EngineError, Result};

/// `meta` key of this device's archive of restored sources' provenance (sealed with the vault
/// key; local only, never synced).
pub const PROVENANCE_ARCHIVE: &str = "provenance.archive";

/// The newest archive records kept; older ones are dropped when a restore adds one.
pub const MAX_PROVENANCE_RECORDS: usize = 32;

const PROVENANCE_DOMAIN: &[u8] = b"lp/provenance/v1\0";

/// What a restore kept about its source: who had the vault, and what needed review.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceRecord {
    pub restored_ms: u64,
    pub source: SnapshotSource,
    pub provenance: Provenance,
    pub review: SnapshotReview,
}

fn provenance_aad(vault: &VaultId, me: &DeviceId) -> Vec<u8> {
    let mut aad = PROVENANCE_DOMAIN.to_vec();
    aad.extend_from_slice(vault.as_bytes());
    aad.extend_from_slice(me.as_bytes());
    aad
}

fn open_archive(
    vk: &Key32,
    vault: &VaultId,
    me: &DeviceId,
    blob: Option<&[u8]>,
) -> Result<Vec<ProvenanceRecord>> {
    let Some(blob) = blob else {
        return Ok(Vec::new());
    };
    let plain = crypto::open(vk, &provenance_aad(vault, me), blob).map_err(|_| {
        EngineError::Invalid("this device's archive of restored backups is damaged".into())
    })?;
    Ok(cbor::from_slice(&plain)?)
}

/// The provenance archive (`blob`, if any) with a record of `snapshot` added, sealed again for
/// `vault` and `me` under `vk`. The newest [`MAX_PROVENANCE_RECORDS`] are kept.
pub(crate) fn sealed_archive(
    vk: &Key32,
    vault: &VaultId,
    me: &DeviceId,
    blob: Option<&[u8]>,
    snapshot: &VaultSnapshot,
) -> Result<Vec<u8>> {
    let mut archive = open_archive(vk, vault, me, blob)?;
    archive.push(ProvenanceRecord {
        restored_ms: now_ms(),
        source: snapshot.source.clone(),
        provenance: snapshot.provenance.clone(),
        review: snapshot.review.clone(),
    });
    let excess = archive.len().saturating_sub(MAX_PROVENANCE_RECORDS);
    archive.drain(..excess);
    Ok(crypto::seal(
        vk,
        &provenance_aad(vault, me),
        &cbor::to_vec(&archive)?,
    )?)
}

/// Builds `plan`'s ops for the signer of `sk` as sequence numbers `first_seq..` with Lamport
/// values `first_lamport..` into `built` (so the caller can apply and then wipe them), and signs
/// them. `fail_at`: tests make signing the op at that index fail.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_replay(
    plan: &ReplayPlan,
    vault_id: VaultId,
    vk: &Key32,
    sk: &SigningKey,
    first_seq: u64,
    first_lamport: u64,
    fail_at: Option<usize>,
    built: &mut Vec<DataOp<LogicalTime>>,
) -> lp_core::Result<Vec<SignedOp>> {
    *built = plan.build(sk.device_id(), first_seq, first_lamport)?;
    built
        .iter()
        .enumerate()
        .map(|(i, op)| {
            if fail_at == Some(i) {
                return Err(lp_core::CoreError::Invalid("injected failure".into()));
            }
            create_data_op_v2(vault_id, vk, sk, first_seq + i as u64, op)
        })
        .collect()
}

/// `s`'s whole state as a snapshot of the vault behind `replica` (whose log `s` was built
/// from). Writes nothing.
pub(crate) fn capture(s: &Unlocked, replica: &Replica) -> Result<VaultSnapshot> {
    let version = replica.op_version();
    let format = match version {
        OpVersion::V1 => LEGACY_VAULT_FORMAT,
        OpVersion::V2 => LOGICAL_VAULT_FORMAT,
    };
    let roster: Vec<RosterRecord> = replica
        .store()
        .ops_by_class(OpClass::Roster)?
        .into_iter()
        .filter(|op| op.version() == version)
        .map(|op| RosterRecord {
            author: op.author(),
            seq: op.seq(),
            op: op
                .decode_roster()
                .unwrap_or(lp_core::model::RosterOp::Unknown),
        })
        .collect();
    let provenance = Provenance::capture(&s.state.devices, &roster, &replica.view());
    // `applied` is exactly what the state was built from.
    let source = SnapshotSource::new(replica.vault_id(), format, &s.applied, now_ms())?;
    Ok(VaultSnapshot::capture(
        &s.state,
        source,
        provenance,
        &s.flagged,
        s.undecryptable as u64,
    ))
}

impl Engine {
    /// The unlocked vault's whole state as a lossless snapshot. Works for a current vault and
    /// for a migration-required (legacy) one; an unsupported vault is never unlocked.
    pub fn snapshot(&self) -> Result<VaultSnapshot> {
        let ctx = self.ctx()?;
        ctx.format.check_readable()?;
        self.with_ctx_session(&ctx, |s, ctx| capture(s, &ctx.replica))
    }

    /// Replays `snapshot` into this vault: item and folder ids, every field's values in their
    /// original order (so the same value is current and the rest is history), conflict
    /// alternatives, trash, folder and purge tombstones and passkeys exactly. Ids this vault
    /// already has are skipped and reported, never overwritten. The source's devices are kept
    /// only as provenance. Needs an unlocked, current format 2 vault. Everything is written in
    /// one transaction: on any error nothing is.
    pub fn restore_snapshot(&self, snapshot: &VaultSnapshot) -> Result<ReplayReport> {
        self.restore_snapshot_inner(snapshot, None, None)
    }

    /// `fail_at`: tests make signing the op at that index fail, after earlier ones were signed.
    pub(crate) fn restore_snapshot_inner(
        &self,
        snapshot: &VaultSnapshot,
        fail_at: Option<usize>,
        generation: Option<u64>,
    ) -> Result<ReplayReport> {
        self.ensure_writable()?;
        if self.ctx()?.op_version != OpVersion::V2 {
            return Err(EngineError::Unsupported(
                "a backup restores only into a vault in the current format".into(),
            ));
        }
        snapshot.validate()?;
        let report = self.with_session(|s, ctx| {
            self.check_import_session(generation)?;
            let plan = plan_replay(snapshot, &ReplayTarget::of(&s.state))?;
            let report = plan.report.clone();
            if plan.is_empty() {
                return Ok(report);
            }
            let first = match s.tick()? {
                OpTime::Logical(t) => t.lamport,
                OpTime::Legacy(_) => {
                    return Err(EngineError::Invalid(
                        "the clock does not match the vault format".into(),
                    ));
                }
            };
            let last = first
                .checked_add(plan.len() as u64 - 1)
                .filter(|l| *l <= MAX_LAMPORT)
                .ok_or(EngineError::ClockExhausted)?;

            let blob = sealed_archive(
                &s.vk,
                &ctx.vault_id,
                &ctx.me,
                ctx.replica.store().meta_get(PROVENANCE_ARCHIVE)?.as_deref(),
                snapshot,
            )?;

            let mut built: Vec<DataOp<LogicalTime>> = Vec::new();
            let (vk, sk) = (&s.vk, &s.sk);
            let written = ctx.replica.append_local_data_batch(
                &[
                    (meta::CLOCK_LAMPORT, &last.to_be_bytes()),
                    (PROVENANCE_ARCHIVE, &blob),
                ],
                |first_seq| {
                    sign_replay(
                        &plan,
                        ctx.vault_id,
                        vk,
                        sk,
                        first_seq,
                        first,
                        fail_at,
                        &mut built,
                    )
                },
            );
            let written = match written {
                Ok(w) => w,
                Err(e) => {
                    wipe_ops(&mut built);
                    return Err(e.into());
                }
            };
            for (signed, op) in written.iter().zip(&built) {
                s.state.apply(ctx.me, signed.seq(), op);
                s.applied.insert(ctx.me, signed.seq());
            }
            let now = now_ms();
            s.clock.observe(
                OpTime::Logical(LogicalTime {
                    lamport: last,
                    wall_ms: now,
                }),
                now,
            );
            wipe_ops(&mut built);
            Ok(report)
        })?;
        if report.ops > 0 {
            self.after_local_write();
        }
        Ok(report)
    }

    /// The provenance this device kept from restored snapshots, oldest first. Unlocked only.
    pub fn provenance_archive(&self) -> Result<Vec<ProvenanceRecord>> {
        self.with_session(|s, ctx| {
            open_archive(
                &s.vk,
                &ctx.vault_id,
                &ctx.me,
                ctx.replica.store().meta_get(PROVENANCE_ARCHIVE)?.as_deref(),
            )
        })
    }
}
