//! State held only while the vault is unlocked.

use std::collections::BTreeSet;

use lp_core::CoreError;
use lp_core::clock::{OpClock, OpTime};
use lp_core::crypto::{Key32, SigningKey};
use lp_core::hlc::now_ms;
use lp_core::ids::OpRef;
use lp_core::materialize::VaultState;
use lp_core::op::{OpClass, SignedOp};
use lp_core::roster::{DataPolicy, RosterView};
use lp_store::VersionVector;
use lp_sync::Replica;
use tracing::warn;

use crate::{EngineError, Result};

pub(crate) struct Unlocked {
    pub vk: Key32,
    pub sk: SigningKey,
    /// Legacy HLC or format 2 Lamport clock, matching the vault's op version. Seeded from the
    /// persisted value and every applied op before any local write.
    pub clock: OpClock,
    pub state: VaultState,
    /// Highest seq per author already folded into `state`.
    pub applied: VersionVector,
    roster_len: usize,
    /// Replica version already folded in (see `Replica::version`).
    pub seen_version: u64,
    /// Ops applied from revoked devices after their cutoff (legacy format only).
    pub flagged: BTreeSet<OpRef>,
    pub undecryptable: usize,
}

impl Unlocked {
    /// Decrypts and folds the whole log. `clock` must match the replica's op version.
    pub fn load(vk: Key32, sk: SigningKey, replica: &Replica, clock: OpClock) -> Result<Self> {
        if clock.version() != replica.op_version() {
            return Err(EngineError::Invalid(
                "the clock does not match the vault format".into(),
            ));
        }
        let mut s = Self {
            vk,
            sk,
            clock,
            state: VaultState::default(),
            applied: VersionVector::new(),
            roster_len: 0,
            seen_version: 0,
            flagged: BTreeSet::new(),
            undecryptable: 0,
        };
        s.rebuild(replica)?;
        Ok(s)
    }

    /// The time for a new local op: after everything this session has applied. In format 2 an
    /// exhausted clock is [`EngineError::ClockExhausted`] and nothing is written.
    pub fn tick(&mut self) -> Result<OpTime> {
        self.clock.tick(now_ms()).map_err(|e| match e {
            CoreError::ClockExhausted => EngineError::ClockExhausted,
            other => other.into(),
        })
    }

    fn rebuild(&mut self, replica: &Replica) -> Result<()> {
        self.state.wipe();
        self.state = VaultState::default();
        self.applied.clear();
        self.flagged.clear();
        self.undecryptable = 0;
        let snapshot = replica.snapshot_since(&VersionVector::new())?;
        self.seen_version = snapshot.version;
        self.roster_len = snapshot.roster_len;
        for op in &snapshot.ops {
            self.apply(replica, &snapshot.view, op);
        }
        let now = now_ms();
        self.clock
            .observe(OpTime::Legacy(self.state.max_hlc()), now);
        self.clock.observe(
            OpTime::Logical(lp_core::clock::LogicalTime {
                lamport: self.state.max_lamport(),
                wall_ms: now,
            }),
            now,
        );
        Ok(())
    }

    /// Folds in ops that arrived since the last call. Returns whether anything changed.
    pub fn catch_up(&mut self, replica: &Replica) -> Result<bool> {
        let snapshot = replica.snapshot_since(&self.applied)?;
        if snapshot.roster_len != self.roster_len {
            // Membership changed: which authors count may differ, so start over.
            self.rebuild(replica)?;
            return Ok(true);
        }
        for op in &snapshot.ops {
            self.apply(replica, &snapshot.view, op);
        }
        self.seen_version = snapshot.version;
        Ok(!snapshot.ops.is_empty())
    }

    fn apply(&mut self, replica: &Replica, view: &RosterView, op: &SignedOp) {
        let entry = self.applied.entry(op.author()).or_insert(0);
        *entry = (*entry).max(op.seq());
        if op.class() != OpClass::Data {
            return;
        }
        // The replica never stores another format's op; never read one if it is there anyway.
        if op.version() != replica.op_version() {
            self.undecryptable += 1;
            warn!(op = ?op.op_ref(), "op of another format ignored");
            return;
        }
        let policy = view.data_policy(&op.author(), op.seq());
        if policy == DataPolicy::Skip {
            return;
        }
        match op.decode_data(&self.vk) {
            Ok(data) => {
                if let Some(time) = data.time() {
                    self.clock.observe(time, now_ms());
                }
                self.state.apply(op.author(), op.seq(), &data);
                if policy == DataPolicy::ApplyFlagged {
                    self.flagged.insert(op.op_ref());
                }
            }
            Err(e) => {
                self.undecryptable += 1;
                warn!(op = ?op.op_ref(), error = %e, "could not decrypt op");
            }
        }
    }
}

impl Drop for Unlocked {
    fn drop(&mut self) {
        self.state.wipe();
    }
}
