//! The local replica: ingest rules, roster cache and membership proofs.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use lp_core::cbor;
use lp_core::hlc::now_ms;
use lp_core::ids::{DeviceId, NoisePublicKey, OpRef, VaultId};
use lp_core::model::RosterOp;
use lp_core::op::{OpClass, OpVersion, SignedOp};
use lp_core::roster::{DeviceStatus, RosterRecord, RosterView};
use lp_store::{Store, VersionVector};

use crate::protocol::MAX_PROOF_OPS;

/// Ops that cannot be placed yet (unknown author, or a gap before them) are kept for a while in case
/// the missing ones follow. They are not verified until they can be placed, so a peer could otherwise
/// make the receiver hold them without limit: past this many bytes the session ends.
pub const MAX_STAGED_BYTES: usize = 16 * 1024 * 1024;
use crate::{Result, SyncError};

/// Meta key holding the proof handed to a newly joined device, used until its
/// own `DeviceAdded` op arrives through sync.
pub const META_JOIN_PROOF: &str = "sync.join_proof";

#[derive(Clone)]
struct RosterCache {
    records: Vec<RosterRecord>,
    ops: BTreeMap<OpRef, SignedOp>,
    view: RosterView,
}

impl RosterCache {
    fn push(
        &mut self,
        op: &SignedOp,
        version: OpVersion,
        vault_id: VaultId,
        genesis: DeviceId,
    ) -> Result<()> {
        let decoded = op.decode_roster().unwrap_or(RosterOp::Unknown);
        self.records.push(RosterRecord {
            author: op.author(),
            seq: op.seq(),
            op: decoded,
        });
        self.ops.insert(op.op_ref(), op.clone());
        self.view = RosterView::compute_for(version, vault_id, genesis, &self.records)
            .ok_or_else(|| SyncError::Protocol("roster lost its genesis".into()))?;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct IngestReport {
    /// Ops newly written to the log, in (author, seq) order.
    pub accepted: Vec<SignedOp>,
    /// Ops whose author signed two different ops with the same seq.
    pub forks: Vec<OpRef>,
    pub rejected: usize,
    pub roster_changed: bool,
}

/// A store/roster snapshot taken under the store-first lock order used by writers.
pub struct ReplicaSnapshot {
    pub version: u64,
    pub roster_len: usize,
    pub view: RosterView,
    pub ops: Vec<SignedOp>,
}

pub struct Replica {
    vault_id: VaultId,
    genesis: DeviceId,
    me: DeviceId,
    /// The vault's op version. Ops of any other version are never stored, relayed, accepted in
    /// a proof or counted in the roster.
    op_version: OpVersion,
    store: Arc<Mutex<Store>>,
    roster: RwLock<RosterCache>,
    /// Bumped whenever ops are written, so readers know to catch up.
    version: AtomicU64,
}

impl Replica {
    /// Opens the replica over a store that already contains the genesis op. `version` is the
    /// vault's op version; a store whose genesis op has another version does not open.
    pub fn open(
        store: Arc<Mutex<Store>>,
        vault_id: VaultId,
        genesis: DeviceId,
        me: DeviceId,
        version: OpVersion,
    ) -> Result<Self> {
        let roster_ops = store
            .lock()
            .expect("store lock")
            .ops_by_class(OpClass::Roster)?;
        let mut records = Vec::with_capacity(roster_ops.len());
        let mut ops = BTreeMap::new();
        // Nothing ever stores another version's op (ingest and local appends refuse it); if one
        // is there anyway it is not part of this vault's roster.
        for op in roster_ops.into_iter().filter(|o| o.version() == version) {
            let decoded = op.decode_roster().unwrap_or(RosterOp::Unknown);
            records.push(RosterRecord {
                author: op.author(),
                seq: op.seq(),
                op: decoded,
            });
            ops.insert(op.op_ref(), op);
        }
        let view = RosterView::compute_for(version, vault_id, genesis, &records)
            .ok_or_else(|| SyncError::Protocol("store has no valid genesis op".into()))?;
        Ok(Self {
            vault_id,
            genesis,
            me,
            op_version: version,
            store,
            roster: RwLock::new(RosterCache { records, ops, view }),
            version: AtomicU64::new(0),
        })
    }

    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    pub fn me(&self) -> DeviceId {
        self.me
    }

    pub fn genesis(&self) -> DeviceId {
        self.genesis
    }

    /// The vault's op version.
    pub fn op_version(&self) -> OpVersion {
        self.op_version
    }

    pub fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().expect("store lock")
    }

    pub fn store_handle(&self) -> Arc<Mutex<Store>> {
        self.store.clone()
    }

    pub fn view(&self) -> RosterView {
        self.roster.read().expect("roster lock").view.clone()
    }

    /// Changes whenever ops are written (by sync or locally).
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::SeqCst)
    }

    /// Number of roster ops seen; changes whenever membership may have changed.
    pub fn roster_len(&self) -> usize {
        self.roster.read().expect("roster lock").records.len()
    }

    pub fn version_vector(&self) -> Result<VersionVector> {
        Ok(self.store().version_vector()?)
    }

    pub fn snapshot_since(&self, applied: &VersionVector) -> Result<ReplicaSnapshot> {
        let store = self.store();
        let cache = self.roster.read().expect("roster lock");
        let mut ops = Vec::new();
        for (author, max) in store.version_vector()? {
            let have = applied.get(&author).copied().unwrap_or(0);
            if max > have {
                ops.extend(store.ops_after(&author, have, (max - have) as usize)?);
            }
        }
        Ok(ReplicaSnapshot {
            version: self.version(),
            roster_len: cache.records.len(),
            view: cache.view.clone(),
            ops,
        })
    }

    /// Roster ops proving this device's membership.
    pub fn membership_proof(&self) -> Result<Vec<SignedOp>> {
        {
            let cache = self.roster.read().expect("roster lock");
            if let Some(path) = cache.view.proof_path(&self.me) {
                return Ok(path
                    .iter()
                    .filter_map(|r| cache.ops.get(r).cloned())
                    .collect());
            }
        }
        match self.store().meta_get(META_JOIN_PROOF)? {
            Some(bytes) => Ok(cbor::from_slice(&bytes)?),
            None => Ok(Vec::new()),
        }
    }

    /// Identifies the peer behind a Noise static key. Unknown keys must come
    /// with a proof chain that makes them an active member.
    pub fn verify_peer(&self, remote: &NoisePublicKey, proof: &[SignedOp]) -> Result<DeviceId> {
        if proof.len() > MAX_PROOF_OPS {
            return Err(SyncError::Protocol("membership proof too long".into()));
        }
        // Ingest and local append acquire store before roster. Keep both guards
        // until admission has used one consistent log/roster snapshot.
        let store = self.store();
        let cache = self.roster.read().expect("roster lock");
        let vv = store.version_vector()?;
        let mut records = cache.records.clone();
        let mut seen = BTreeMap::new();
        for op in proof {
            if op.header().vault_id != self.vault_id
                || op.version() != self.op_version
                || op.class() != OpClass::Roster
            {
                return Err(SyncError::NotMember);
            }
            op.verify_signature().map_err(|_| SyncError::NotMember)?;
            if let Some(header) = seen.insert(op.op_ref(), op.header_bytes()) {
                if header != op.header_bytes() {
                    return Err(SyncError::NotMember);
                }
                continue;
            }
            // Every operation class occupies the same author/sequence log.
            // A proof must never supply an alternative to a data record, or
            // fill a hole inside a prefix the local store claims is complete.
            if let Some(existing) = store.get_op(&op.author(), op.seq())? {
                if existing.header_bytes() != op.header_bytes() {
                    return Err(SyncError::NotMember);
                }
            } else if op.seq() <= vv.get(&op.author()).copied().unwrap_or(0) {
                return Err(SyncError::NotMember);
            }
            if !cache.ops.contains_key(&op.op_ref()) {
                let decoded = op.decode_roster().map_err(|_| SyncError::NotMember)?;
                records.push(RosterRecord {
                    author: op.author(),
                    seq: op.seq(),
                    op: decoded,
                });
            }
        }
        let view = RosterView::compute_for(self.op_version, self.vault_id, self.genesis, &records)
            .ok_or(SyncError::NotMember)?;
        match view.by_noise_key(remote) {
            Some((id, rec)) if rec.status == DeviceStatus::Active => Ok(id),
            Some((_, rec)) if matches!(rec.status, DeviceStatus::Revoked { .. }) => {
                Err(SyncError::Revoked)
            }
            _ => Err(SyncError::NotMember),
        }
    }

    /// Everything we hold that a peer with version vector `peer` lacks.
    pub fn ops_missing_for(&self, peer: &VersionVector) -> Result<Vec<SignedOp>> {
        let store = self.store();
        let mine = store.version_vector()?;
        let mut out = Vec::new();
        for (author, max) in mine {
            let have = peer.get(&author).copied().unwrap_or(0);
            if max > have {
                out.extend(store.ops_after(&author, have, (max - have) as usize)?);
            }
        }
        Ok(out)
    }

    /// Validates and stores incoming ops. Ops that can't be placed yet (unknown
    /// author, gap) stay in `staged` and are retried as more ops arrive.
    pub fn ingest(
        &self,
        incoming: Vec<SignedOp>,
        staged: &mut Vec<SignedOp>,
    ) -> Result<IngestReport> {
        staged.extend(incoming);
        let mut report = IngestReport::default();
        let mut store = self.store();
        let mut vv = store.version_vector()?;
        let mut cache = self.roster.write().expect("roster lock");
        let mut next = cache.clone();
        let mut accepted: Vec<SignedOp> = Vec::new();

        loop {
            staged.sort_by_key(|o| (o.author(), o.seq()));
            staged
                .dedup_by(|a, b| a.op_ref() == b.op_ref() && a.header_bytes() == b.header_bytes());
            let mut progress = false;
            let mut keep = Vec::new();
            for op in std::mem::take(staged) {
                let author = op.author();
                // Another vault's op, or another format's: never stored, relayed or read.
                if op.header().vault_id != self.vault_id || op.version() != self.op_version {
                    report.rejected += 1;
                    continue;
                }
                let have = vv.get(&author).copied().unwrap_or(0);
                if op.seq() <= have {
                    let existing = match accepted.iter().find(|a| a.op_ref() == op.op_ref()) {
                        Some(a) => Some(a.clone()),
                        None => store.get_op(&author, op.seq())?,
                    };
                    if let Some(e) = existing
                        && e.header_bytes() != op.header_bytes()
                        && op.verify_signature().is_ok()
                    {
                        report.forks.push(op.op_ref());
                    }
                    continue;
                }
                if !next.view.is_known(&author) || op.seq() > have + 1 {
                    keep.push(op);
                    continue;
                }
                if op.verify_signature().is_err() {
                    report.rejected += 1;
                    continue;
                }
                if op.class() == OpClass::Roster {
                    next.push(&op, self.op_version, self.vault_id, self.genesis)?;
                    report.roster_changed = true;
                }
                vv.insert(author, op.seq());
                accepted.push(op);
                progress = true;
            }
            *staged = keep;
            if !progress {
                break;
            }
        }

        if !accepted.is_empty() {
            store.append_batch(&accepted, now_ms())?;
            *cache = next;
            self.version.fetch_add(1, Ordering::SeqCst);
        }
        report.accepted = accepted;
        if staged.iter().map(SignedOp::encoded_len).sum::<usize>() > MAX_STAGED_BYTES {
            staged.clear();
            return Err(SyncError::Protocol(
                "the other device sent too many ops that cannot be placed".into(),
            ));
        }
        Ok(report)
    }

    /// Appends an op authored by this device. `build` receives the seq to use.
    pub fn append_local(
        &self,
        build: impl FnOnce(u64) -> lp_core::Result<SignedOp>,
    ) -> Result<SignedOp> {
        let mut store = self.store();
        let seq = store.max_seq(&self.me)? + 1;
        let op = build(seq)?;
        if op.author() != self.me || op.seq() != seq {
            return Err(SyncError::Protocol(
                "local op has wrong author or seq".into(),
            ));
        }
        if op.version() != self.op_version || op.header().vault_id != self.vault_id {
            return Err(SyncError::Protocol(
                "local op has the wrong vault or format".into(),
            ));
        }
        let mut cache = self.roster.write().expect("roster lock");
        let mut next = cache.clone();
        if op.class() == OpClass::Roster {
            next.push(&op, self.op_version, self.vault_id, self.genesis)?;
        }
        store.append_batch(std::slice::from_ref(&op), now_ms())?;
        *cache = next;
        self.version.fetch_add(1, Ordering::SeqCst);
        Ok(op)
    }

    /// Appends several local **data** ops and metadata keys in one store transaction: all of
    /// them or nothing. `build` gets the first free sequence number and must return ops by this
    /// device for this vault and op version, numbered consecutively from it. Used for restores,
    /// which must never leave half their ops behind. Roster ops are refused (they go through
    /// [`Replica::append_local`], which keeps the roster cache in step).
    pub fn append_local_data_batch(
        &self,
        meta: &[(&str, &[u8])],
        build: impl FnOnce(u64) -> lp_core::Result<Vec<SignedOp>>,
    ) -> Result<Vec<SignedOp>> {
        let mut store = self.store();
        let first = store.max_seq(&self.me)? + 1;
        let ops = build(first)?;
        for (i, op) in ops.iter().enumerate() {
            if op.author() != self.me || op.seq() != first + i as u64 {
                return Err(SyncError::Protocol(
                    "local op has wrong author or seq".into(),
                ));
            }
            if op.version() != self.op_version || op.header().vault_id != self.vault_id {
                return Err(SyncError::Protocol(
                    "local op has the wrong vault or format".into(),
                ));
            }
            if op.class() != OpClass::Data {
                return Err(SyncError::Protocol(
                    "only data ops can be appended in a batch".into(),
                ));
            }
        }
        store.append_batch_with_meta(&ops, now_ms(), meta)?;
        if !ops.is_empty() {
            self.version.fetch_add(1, Ordering::SeqCst);
        }
        Ok(ops)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lp_core::crypto::{Key32, NoiseKeypair, SigningKey};
    use lp_core::hlc::Hlc;
    use lp_core::ids::ItemId;
    use lp_core::model::{DataOp, DeviceKeys};
    use lp_core::op::{create_data_op, create_roster_op, create_versioned_roster_op};

    pub(crate) struct TestDevice {
        pub sk: SigningKey,
        pub noise: NoiseKeypair,
    }

    impl TestDevice {
        pub fn new() -> Self {
            Self {
                sk: SigningKey::generate().unwrap(),
                noise: NoiseKeypair::generate().unwrap(),
            }
        }
        pub fn id(&self) -> DeviceId {
            self.sk.device_id()
        }
        pub fn keys(&self, v: &VaultId) -> DeviceKeys {
            DeviceKeys::new(&self.sk, v, self.noise.public())
        }
    }

    fn new_vault() -> (VaultId, TestDevice, SignedOp) {
        let v = VaultId::random().unwrap();
        let g = TestDevice::new();
        let genesis = create_roster_op(
            v,
            &g.sk,
            1,
            &RosterOp::Genesis {
                vault_id: v,
                keys: g.keys(&v),
                created_ms: 0,
            },
        )
        .unwrap();
        (v, g, genesis)
    }

    fn replica_with(v: VaultId, genesis: &SignedOp, me: DeviceId) -> Replica {
        let mut store = Store::open_in_memory().unwrap();
        store
            .append_batch(std::slice::from_ref(genesis), 0)
            .unwrap();
        Replica::open(
            Arc::new(Mutex::new(store)),
            v,
            genesis.author(),
            me,
            genesis.version(),
        )
        .unwrap()
    }

    #[test]
    fn ingest_orders_ops_and_learns_new_authors_in_one_batch() {
        let (v, p, genesis) = new_vault();
        let w = TestDevice::new();
        let vk = Key32::random().unwrap();
        let add_w = create_roster_op(
            v,
            &p.sk,
            2,
            &RosterOp::DeviceAdded {
                keys: w.keys(&v),
                added_ms: 0,
            },
        )
        .unwrap();
        let w1 = create_data_op(
            v,
            &vk,
            &w.sk,
            1,
            &DataOp::ItemPurge {
                item: ItemId::random().unwrap(),
                hlc: Hlc::default(),
            },
        )
        .unwrap();

        let h = replica_with(v, &genesis, TestDevice::new().id());
        let mut staged = Vec::new();
        // W's op arrives before the roster op that introduces W.
        let rep = h
            .ingest(vec![w1.clone(), add_w.clone()], &mut staged)
            .unwrap();
        assert_eq!(rep.accepted.len(), 2);
        assert!(rep.roster_changed);
        assert!(staged.is_empty());
        assert!(h.view().is_active(&w.id()));

        // Re-ingesting is a no-op; a conflicting op at the same position is a fork.
        let rep = h.ingest(vec![w1], &mut staged).unwrap();
        assert!(rep.accepted.is_empty() && rep.forks.is_empty());
        let fork = create_data_op(
            v,
            &vk,
            &w.sk,
            1,
            &DataOp::ItemPurge {
                item: ItemId::random().unwrap(),
                hlc: Hlc::default(),
            },
        )
        .unwrap();
        let rep = h.ingest(vec![fork], &mut staged).unwrap();
        assert_eq!(rep.forks.len(), 1);
    }

    #[test]
    fn gaps_and_strangers_stay_staged_and_forgeries_are_rejected() {
        let (v, p, genesis) = new_vault();
        let vk = Key32::random().unwrap();
        let stranger = TestDevice::new();
        let s1 = create_data_op(v, &vk, &stranger.sk, 1, &DataOp::Unknown).unwrap();
        let p3 = create_data_op(v, &vk, &p.sk, 3, &DataOp::Unknown).unwrap();
        let h = replica_with(v, &genesis, TestDevice::new().id());
        let mut staged = Vec::new();
        let rep = h.ingest(vec![s1, p3], &mut staged).unwrap();
        assert!(rep.accepted.is_empty());
        assert_eq!(staged.len(), 2);

        // Forged signature on a well-formed op from a known author.
        let p2 = create_data_op(v, &vk, &p.sk, 2, &DataOp::Unknown).unwrap();
        let forged =
            SignedOp::from_parts(p2.header_bytes(), &[0u8; 64], p2.body().to_vec()).unwrap();
        let mut staged = Vec::new();
        let rep = h.ingest(vec![forged], &mut staged).unwrap();
        assert_eq!(rep.rejected, 1);
        assert!(rep.accepted.is_empty());
    }

    #[test]
    fn verify_peer_uses_roster_or_proof() {
        let (v, p, genesis) = new_vault();
        let (h, w) = (TestDevice::new(), TestDevice::new());
        let add_h = create_roster_op(
            v,
            &p.sk,
            2,
            &RosterOp::DeviceAdded {
                keys: h.keys(&v),
                added_ms: 0,
            },
        )
        .unwrap();
        let add_w = create_roster_op(
            v,
            &p.sk,
            3,
            &RosterOp::DeviceAdded {
                keys: w.keys(&v),
                added_ms: 0,
            },
        )
        .unwrap();

        // H's replica knows genesis + "P adds H" only.
        let hr = replica_with(v, &genesis, h.id());
        hr.ingest(vec![add_h], &mut Vec::new()).unwrap();
        assert_eq!(hr.verify_peer(&p.noise.public(), &[]).unwrap(), p.id());
        assert!(matches!(
            hr.verify_peer(&w.noise.public(), &[]),
            Err(SyncError::NotMember)
        ));
        // W presents genesis → "P adds W".
        assert_eq!(
            hr.verify_peer(&w.noise.public(), &[genesis.clone(), add_w.clone()])
                .unwrap(),
            w.id()
        );
        // A stranger can't borrow W's proof.
        let stranger = TestDevice::new();
        assert!(
            hr.verify_peer(&stranger.noise.public(), &[genesis, add_w])
                .is_err()
        );
    }

    #[test]
    fn append_local_assigns_next_seq() {
        let (v, p, genesis) = new_vault();
        let vk = Key32::random().unwrap();
        let r = replica_with(v, &genesis, p.id());
        let op = r
            .append_local(|seq| create_data_op(v, &vk, &p.sk, seq, &DataOp::Unknown))
            .unwrap();
        assert_eq!(op.seq(), 2);
        assert_eq!(r.membership_proof().unwrap(), vec![genesis]);
    }

    #[test]
    fn a_local_data_batch_is_written_whole_or_not_at_all() {
        let (v, p, genesis) = new_vault();
        let vk = Key32::random().unwrap();
        let r = replica_with(v, &genesis, p.id());
        let data = |seq| create_data_op(v, &vk, &p.sk, seq, &DataOp::Unknown);
        let ops = r
            .append_local_data_batch(&[("k", b"one")], |first| {
                assert_eq!(first, 2);
                Ok(vec![data(first)?, data(first + 1)?, data(first + 2)?])
            })
            .unwrap();
        assert_eq!(ops.len(), 3);
        assert_eq!(r.store().max_seq(&p.id()).unwrap(), 4);
        assert_eq!(
            r.store().meta_get("k").unwrap().as_deref(),
            Some(&b"one"[..])
        );
        let version = r.version();

        // A gap, a roster op or a build error: nothing of the batch, nor its meta, is kept.
        let gap = r.append_local_data_batch(&[("k", b"two")], |first| {
            Ok(vec![data(first)?, data(first + 2)?])
        });
        assert!(gap.is_err());
        let roster = r.append_local_data_batch(&[("k", b"two")], |first| {
            Ok(vec![
                data(first)?,
                create_roster_op(v, &p.sk, first + 1, &RosterOp::Unknown)?,
            ])
        });
        assert!(roster.is_err());
        let failed =
            r.append_local_data_batch(&[("k", b"two")], |first| Ok(vec![data(first)?, data(0)?]));
        assert!(failed.is_err());
        assert_eq!(r.store().max_seq(&p.id()).unwrap(), 4);
        assert_eq!(
            r.store().meta_get("k").unwrap().as_deref(),
            Some(&b"one"[..])
        );
        assert_eq!(r.version(), version);
    }

    #[test]
    fn audit_membership_proof_cannot_replace_a_stored_data_op() {
        let (v, p, genesis) = new_vault();
        let (removed, rogue) = (TestDevice::new(), TestDevice::new());
        let r = replica_with(v, &genesis, p.id());
        let add = create_roster_op(
            v,
            &p.sk,
            2,
            &RosterOp::DeviceAdded {
                keys: removed.keys(&v),
                added_ms: 0,
            },
        )
        .unwrap();
        let data = create_data_op(
            v,
            &Key32::random().unwrap(),
            &removed.sk,
            1,
            &DataOp::Unknown,
        )
        .unwrap();
        let revoke = create_roster_op(
            v,
            &p.sk,
            3,
            &RosterOp::DeviceRevoked {
                device: removed.id(),
                cutoff_seq: 1,
                revoked_ms: 0,
            },
        )
        .unwrap();
        r.ingest(vec![add, data, revoke], &mut Vec::new()).unwrap();
        let conflict = create_roster_op(
            v,
            &removed.sk,
            1,
            &RosterOp::DeviceAdded {
                keys: rogue.keys(&v),
                added_ms: 0,
            },
        )
        .unwrap();
        assert!(matches!(
            r.verify_peer(&rogue.noise.public(), &[conflict]),
            Err(SyncError::NotMember)
        ));
    }

    #[test]
    fn audit_proof_rejects_contradictions_even_for_a_known_peer() {
        let (v, p, genesis) = new_vault();
        let (a, b) = (TestDevice::new(), TestDevice::new());
        let r = replica_with(v, &genesis, p.id());
        let add_a = create_roster_op(
            v,
            &p.sk,
            2,
            &RosterOp::DeviceAdded {
                keys: a.keys(&v),
                added_ms: 0,
            },
        )
        .unwrap();
        let add_b = create_roster_op(
            v,
            &p.sk,
            2,
            &RosterOp::DeviceAdded {
                keys: b.keys(&v),
                added_ms: 0,
            },
        )
        .unwrap();
        for remote in [a.noise.public(), p.noise.public()] {
            assert!(matches!(
                r.verify_peer(&remote, &[add_a.clone(), add_b.clone()]),
                Err(SyncError::NotMember)
            ));
        }
        assert_eq!(
            r.verify_peer(&a.noise.public(), &[add_a.clone(), add_a])
                .unwrap(),
            a.id()
        );
    }

    #[test]
    fn audit_proof_rejects_roster_forks_and_oversize_for_known_peers() {
        let (v, p, genesis) = new_vault();
        let (a, b) = (TestDevice::new(), TestDevice::new());
        let r = replica_with(v, &genesis, p.id());
        let add_a = create_roster_op(
            v,
            &p.sk,
            2,
            &RosterOp::DeviceAdded {
                keys: a.keys(&v),
                added_ms: 0,
            },
        )
        .unwrap();
        r.ingest(vec![add_a], &mut Vec::new()).unwrap();
        let fork = create_roster_op(
            v,
            &p.sk,
            2,
            &RosterOp::DeviceAdded {
                keys: b.keys(&v),
                added_ms: 0,
            },
        )
        .unwrap();
        assert!(matches!(
            r.verify_peer(&b.noise.public(), &[fork]),
            Err(SyncError::NotMember)
        ));
        assert!(
            r.verify_peer(&p.noise.public(), &vec![genesis; MAX_PROOF_OPS + 1])
                .is_err()
        );
    }

    #[test]
    fn audit_proof_cannot_fill_a_hole_in_an_allegedly_complete_prefix() {
        let (v, p, genesis) = new_vault();
        let rogue = TestDevice::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let mut store = Store::open(&path).unwrap();
        let vk = Key32::random().unwrap();
        let second = create_data_op(v, &vk, &p.sk, 2, &DataOp::Unknown).unwrap();
        let third = create_data_op(v, &vk, &p.sk, 3, &DataOp::Unknown).unwrap();
        store.append_batch(&[genesis, second, third], 0).unwrap();
        // Simulate damaged local storage without adding a production API that
        // can mutate the gapless log.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("DELETE FROM ops WHERE seq = 2", [])
            .unwrap();
        let r = Replica::open(
            Arc::new(Mutex::new(store)),
            v,
            p.id(),
            p.id(),
            OpVersion::V1,
        )
        .unwrap();
        let forged_prefix = create_roster_op(
            v,
            &p.sk,
            2,
            &RosterOp::DeviceAdded {
                keys: rogue.keys(&v),
                added_ms: 0,
            },
        )
        .unwrap();
        assert!(matches!(
            r.verify_peer(&rogue.noise.public(), &[forged_prefix]),
            Err(SyncError::NotMember)
        ));
    }

    fn new_vault_v(version: OpVersion) -> (VaultId, TestDevice, SignedOp) {
        let v = VaultId::random().unwrap();
        let g = TestDevice::new();
        let genesis = create_versioned_roster_op(
            version,
            v,
            &g.sk,
            1,
            &RosterOp::Genesis {
                vault_id: v,
                keys: g.keys(&v),
                created_ms: 0,
            },
        )
        .unwrap();
        (v, g, genesis)
    }

    fn roster(version: OpVersion, v: VaultId, by: &TestDevice, seq: u64, op: RosterOp) -> SignedOp {
        create_versioned_roster_op(version, v, &by.sk, seq, &op).unwrap()
    }

    fn added(v: &VaultId, who: &TestDevice) -> RosterOp {
        RosterOp::DeviceAdded {
            keys: who.keys(v),
            added_ms: 0,
        }
    }

    fn revoked(who: &TestDevice, cutoff_seq: u64) -> RosterOp {
        RosterOp::DeviceRevoked {
            device: who.id(),
            cutoff_seq,
            revoked_ms: 0,
        }
    }

    /// A replica takes only its own op version: the other version's ops are rejected on
    /// ingest, refused in a membership proof and refused as a local append, in both directions.
    #[test]
    fn a_replica_rejects_ops_of_the_other_version() {
        for (mine, other) in [
            (OpVersion::V1, OpVersion::V2),
            (OpVersion::V2, OpVersion::V1),
        ] {
            let (v, p, genesis) = new_vault_v(mine);
            let newcomer = TestDevice::new();
            let r = replica_with(v, &genesis, p.id());
            assert_eq!(r.op_version(), mine);
            // The genesis author signs a valid-looking addition, but in the other version.
            let foreign = roster(other, v, &p, 2, added(&v, &newcomer));
            foreign.verify_signature().unwrap();
            let report = r.ingest(vec![foreign.clone()], &mut Vec::new()).unwrap();
            assert_eq!((report.accepted.len(), report.rejected), (0, 1));
            assert_eq!(r.store().max_seq(&p.id()).unwrap(), 1);
            assert!(!r.view().is_known(&newcomer.id()));
            // Nor does it count inside a proof, alone or after a genuine genesis.
            let other_genesis = roster(
                other,
                v,
                &p,
                1,
                RosterOp::Genesis {
                    vault_id: v,
                    keys: p.keys(&v),
                    created_ms: 0,
                },
            );
            for proof in [
                vec![foreign.clone()],
                vec![genesis.clone(), foreign.clone()],
                vec![other_genesis, foreign.clone()],
            ] {
                assert!(matches!(
                    r.verify_peer(&newcomer.noise.public(), &proof),
                    Err(SyncError::NotMember)
                ));
            }
            assert!(r.append_local(|_| Ok(foreign.clone())).is_err());
            // The same addition in the replica's own version is accepted.
            let own = roster(mine, v, &p, 2, added(&v, &newcomer));
            assert_eq!(
                r.verify_peer(&newcomer.noise.public(), &[genesis.clone(), own.clone()])
                    .unwrap(),
                newcomer.id()
            );
            let report = r.ingest(vec![own], &mut Vec::new()).unwrap();
            assert_eq!(report.accepted.len(), 1);
            assert!(r.view().is_active(&newcomer.id()));
        }
    }

    /// A store whose genesis op has another version does not open as this version.
    #[test]
    fn a_store_does_not_open_as_another_version() {
        let (v, p, genesis) = new_vault_v(OpVersion::V1);
        let mut store = Store::open_in_memory().unwrap();
        store.append_batch(&[genesis], 0).unwrap();
        assert!(
            Replica::open(
                Arc::new(Mutex::new(store)),
                v,
                p.id(),
                p.id(),
                OpVersion::V2
            )
            .is_err()
        );
    }

    /// M-1, format 2: the owner adds a device and a survivor, then revokes the device; the
    /// revoked device answers by revoking the survivor (an op it authored after its cutoff).
    /// Whatever order the ops are relayed in, the survivor stays a member everywhere and can
    /// still connect; the revocations are stored and relayed but inert.
    #[test]
    fn v2_revocations_relayed_in_any_order_never_remove_a_survivor() {
        let (v, owner, genesis) = new_vault_v(OpVersion::V2);
        let (lost, survivor) = (TestDevice::new(), TestDevice::new());
        let add_lost = roster(OpVersion::V2, v, &owner, 2, added(&v, &lost));
        let add_survivor = roster(OpVersion::V2, v, &owner, 3, added(&v, &survivor));
        let owner_revokes = roster(OpVersion::V2, v, &owner, 4, revoked(&lost, 1));
        let lost_revokes = roster(OpVersion::V2, v, &lost, 1, revoked(&survivor, 0));
        let lost_revokes_owner = roster(OpVersion::V2, v, &lost, 2, revoked(&owner, 0));
        let all = [
            add_lost.clone(),
            add_survivor.clone(),
            owner_revokes,
            lost_revokes,
            lost_revokes_owner,
        ];
        for rotation in 0..all.len() {
            for reverse in [false, true] {
                let mut ops = all.to_vec();
                ops.rotate_left(rotation);
                if reverse {
                    ops.reverse();
                }
                let r = replica_with(v, &genesis, owner.id());
                // One op per round, as if relayed by different peers.
                let mut staged = Vec::new();
                for op in ops {
                    r.ingest(vec![op], &mut staged).unwrap();
                }
                assert!(staged.is_empty());
                assert_eq!(
                    r.store().op_count().unwrap(),
                    6,
                    "every op is kept and relayed"
                );
                let view = r.view();
                for d in [&owner, &lost, &survivor] {
                    assert!(view.is_active(&d.id()));
                }
                assert_eq!(
                    r.verify_peer(
                        &survivor.noise.public(),
                        &[genesis.clone(), add_survivor.clone()]
                    )
                    .unwrap(),
                    survivor.id()
                );
                assert_eq!(
                    view.data_policy(&survivor.id(), 50),
                    lp_core::roster::DataPolicy::Apply
                );
            }
        }
    }
}
