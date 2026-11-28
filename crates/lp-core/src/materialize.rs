//! Folds decrypted data ops into the vault state.
//!
//! Every field is a last-writer-wins register ordered by [`Stamp`]. All values
//! ever written are kept, sorted, so the result is the same in any apply order
//! and old values double as history (password history, conflict recovery).
//!
//! Format 1 (legacy) orders by the op's HLC, format 2 by its Lamport counter (see
//! [`crate::clock`]); author and seq break ties in both. A vault holds only one of the two.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::clock::OpTime;
use crate::hlc::{Hlc, MAX_FUTURE_DRIFT_MS};
use crate::ids::{DeviceId, FolderId, ItemId, OpRef};
use crate::model::{DataOp, FieldValue, RecoveryRecord, RejoinRecord, keys};

/// Total order for LWW: the op time's order key (HLC in format 1, Lamport counter in format 2;
/// never format 2's wall time), then author and seq as tie-breakers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Stamp {
    pub time: OpTime,
    pub author: DeviceId,
    pub seq: u64,
}

impl Stamp {
    pub fn op_ref(&self) -> OpRef {
        OpRef {
            author: self.author,
            seq: self.seq,
        }
    }

    /// The author's wall time (for display).
    pub fn wall_ms(&self) -> u64 {
        self.time.wall_ms()
    }
}

impl Ord for Stamp {
    fn cmp(&self, other: &Self) -> Ordering {
        // The trailing wall time only keeps `Ord` consistent with `Eq`: two stamps that agree on
        // everything before it name the same op (author and seq are unique per op).
        (
            self.time.order_key(),
            self.author,
            self.seq,
            self.time.wall_ms(),
        )
            .cmp(&(
                other.time.order_key(),
                other.author,
                other.seq,
                other.time.wall_ms(),
            ))
    }
}

impl PartialOrd for Stamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FieldEntry {
    pub stamp: Stamp,
    pub value: FieldValue,
    pub base: Option<OpRef>,
}

#[derive(Clone, Debug)]
pub struct ItemState {
    pub id: ItemId,
    /// Every value written per field, ascending by stamp; the last one wins.
    pub fields: BTreeMap<String, Vec<FieldEntry>>,
    pub created: Stamp,
    pub updated: Stamp,
}

impl ItemState {
    fn new(id: ItemId, stamp: Stamp) -> Self {
        Self {
            id,
            fields: BTreeMap::new(),
            created: stamp,
            updated: stamp,
        }
    }

    pub fn winner(&self, key: &str) -> Option<&FieldEntry> {
        self.fields.get(key).and_then(|v| v.last())
    }

    /// Current value of a field; `None` if never set or cleared.
    pub fn get(&self, key: &str) -> Option<&FieldValue> {
        self.winner(key).map(|e| &e.value).filter(|v| !v.is_null())
    }

    pub fn text(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(FieldValue::as_text)
    }

    pub fn flag(&self, key: &str) -> bool {
        self.get(key).and_then(FieldValue::as_bool).unwrap_or(false)
    }

    pub fn is_trashed(&self) -> bool {
        self.flag(keys::TRASHED)
    }

    /// Older values of a field, newest first (excluding the current one).
    pub fn history(&self, key: &str) -> impl Iterator<Item = &FieldEntry> {
        self.fields
            .get(key)
            .map(|v| &v[..v.len().saturating_sub(1)])
            .unwrap_or(&[])
            .iter()
            .rev()
    }

    /// Values written concurrently with the current one (same base, different
    /// value). Non-empty means two devices changed this field at the same time.
    pub fn conflicts(&self, key: &str) -> Vec<&FieldEntry> {
        let Some(entries) = self.fields.get(key) else {
            return Vec::new();
        };
        let Some(winner) = entries.last() else {
            return Vec::new();
        };
        entries[..entries.len() - 1]
            .iter()
            .filter(|e| e.base == winner.base && e.value != winner.value)
            .collect()
    }

    pub fn conflicted_fields(&self) -> Vec<&str> {
        self.fields
            .keys()
            .filter(|k| !self.conflicts(k).is_empty())
            .map(String::as_str)
            .collect()
    }

    fn wipe(&mut self) {
        for entries in self.fields.values_mut() {
            for e in entries.iter_mut() {
                e.value.wipe();
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct FolderEntry {
    pub stamp: Stamp,
    /// `None` = deleted (tombstone kept so older renames can't resurrect it).
    pub name: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DeviceMetaEntry {
    pub stamp: Stamp,
    pub name: String,
    pub platform: String,
}

/// A [`DataOp::VaultRecovered`] record and the op that carried it.
#[derive(Clone, Debug)]
pub struct RecoveryEntry {
    pub stamp: Stamp,
    pub record: RecoveryRecord,
}

/// A [`DataOp::DeviceRejoined`] record and the op that carried it.
#[derive(Clone, Debug)]
pub struct RejoinEntry {
    pub stamp: Stamp,
    pub record: RejoinRecord,
}

#[derive(Clone, Debug, Default)]
pub struct VaultState {
    pub items: BTreeMap<ItemId, ItemState>,
    pub folders: BTreeMap<FolderId, FolderEntry>,
    pub devices: BTreeMap<DeviceId, DeviceMetaEntry>,
    pub purged: BTreeMap<ItemId, Stamp>,
    /// Format 2 ops whose Lamport value is 0 or above [`crate::clock::MAX_LAMPORT`]: never
    /// applied, on every device alike, and listed here for review.
    pub out_of_range: BTreeSet<OpRef>,
    /// Recovery records ([`DataOp::VaultRecovered`], format 2 only), by the op that carried
    /// them. Kept apart from `devices` and from the roster: a record changes no membership.
    /// Snapshots do not carry them (a snapshot is content and provenance, see
    /// `crate::snapshot`).
    pub recoveries: BTreeMap<OpRef, RecoveryEntry>,
    /// Rejoin records ([`DataOp::DeviceRejoined`], format 2 only), by the op that carried them.
    /// Unverified here (the reader checks the signature); display only, never membership.
    pub rejoins: BTreeMap<OpRef, RejoinEntry>,
}

impl VaultState {
    /// Applies one op. Idempotent and order-independent.
    pub fn apply<T: Copy + Into<OpTime>>(&mut self, author: DeviceId, seq: u64, op: &DataOp<T>) {
        let Some(time) = op.time().map(Into::into) else {
            return;
        };
        if let OpTime::Logical(l) = time
            && !l.in_range()
        {
            self.out_of_range.insert(OpRef { author, seq });
            return;
        }
        let stamp = Stamp { time, author, seq };
        match op {
            DataOp::ItemSet { item, fields, .. } => {
                if self.purged.contains_key(item) {
                    return;
                }
                let state = self
                    .items
                    .entry(*item)
                    .or_insert_with(|| ItemState::new(*item, stamp));
                state.created = state.created.min(stamp);
                state.updated = state.updated.max(stamp);
                for f in fields {
                    let entries = state.fields.entry(f.key.clone()).or_default();
                    if let Err(pos) = entries.binary_search_by(|e| e.stamp.cmp(&stamp)) {
                        entries.insert(
                            pos,
                            FieldEntry {
                                stamp,
                                value: f.value.clone(),
                                base: f.base,
                            },
                        );
                    }
                }
            }
            DataOp::ItemPurge { item, .. } => {
                let entry = self.purged.entry(*item).or_insert(stamp);
                *entry = (*entry).min(stamp);
                if let Some(mut removed) = self.items.remove(item) {
                    removed.wipe();
                }
            }
            DataOp::FolderSet { folder, name, .. } => {
                let newer = self.folders.get(folder).is_none_or(|cur| stamp > cur.stamp);
                if newer {
                    self.folders.insert(
                        *folder,
                        FolderEntry {
                            stamp,
                            name: name.clone(),
                        },
                    );
                }
            }
            DataOp::DeviceMetaSet {
                device,
                name,
                platform,
                ..
            } => {
                let newer = self.devices.get(device).is_none_or(|cur| stamp > cur.stamp);
                if newer {
                    self.devices.insert(
                        *device,
                        DeviceMetaEntry {
                            stamp,
                            name: name.clone(),
                            platform: platform.clone(),
                        },
                    );
                }
            }
            DataOp::VaultRecovered { recovery, .. } => {
                // Format 2 only; a legacy op never carries one (the writer refuses it).
                if matches!(stamp.time, OpTime::Logical(_)) {
                    self.recoveries.insert(
                        stamp.op_ref(),
                        RecoveryEntry {
                            stamp,
                            record: recovery.clone(),
                        },
                    );
                }
            }
            DataOp::DeviceRejoined { rejoin, .. } => {
                if matches!(stamp.time, OpTime::Logical(_)) {
                    self.rejoins.insert(
                        stamp.op_ref(),
                        RejoinEntry {
                            stamp,
                            record: rejoin.clone(),
                        },
                    );
                }
            }
            DataOp::Unknown => {}
        }
    }

    fn stamps(&self) -> impl Iterator<Item = &Stamp> {
        let items = self.items.values().map(|i| &i.updated);
        let folders = self.folders.values().map(|f| &f.stamp);
        let devices = self.devices.values().map(|d| &d.stamp);
        let recoveries = self.recoveries.values().map(|r| &r.stamp);
        let rejoins = self.rejoins.values().map(|r| &r.stamp);
        items
            .chain(folders)
            .chain(devices)
            .chain(recoveries)
            .chain(rejoins)
            .chain(self.purged.values())
    }

    /// Highest legacy HLC seen, to seed the local clock after loading (format 1).
    pub fn max_hlc(&self) -> Hlc {
        self.stamps()
            .filter_map(|s| match s.time {
                OpTime::Legacy(h) => Some(h),
                OpTime::Logical(_) => None,
            })
            .max()
            .unwrap_or_default()
    }

    /// Highest Lamport value applied, to seed the local clock after loading (format 2).
    pub fn max_lamport(&self) -> u64 {
        self.stamps()
            .filter_map(|s| match s.time {
                OpTime::Logical(l) => Some(l.lamport),
                OpTime::Legacy(_) => None,
            })
            .max()
            .unwrap_or(0)
    }

    pub fn folder_name(&self, id: &FolderId) -> Option<&str> {
        self.folders.get(id).and_then(|f| f.name.as_deref())
    }

    /// Best-effort wipe of decrypted secrets (call before dropping on lock).
    pub fn wipe(&mut self) {
        for item in self.items.values_mut() {
            item.wipe();
        }
        self.items.clear();
        self.folders.clear();
        self.devices.clear();
        self.out_of_range.clear();
        self.recoveries.clear();
        self.rejoins.clear();
    }
}

/// A legacy field value whose HLC wall time is far ahead of the reader's clock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FutureDated {
    pub item: ItemId,
    pub field: String,
    pub op: OpRef,
    pub wall_ms: u64,
    /// Whether this value is the field's current (winning) one under legacy ordering.
    pub current: bool,
}

/// For the legacy (format 1) migration reader: every item field value whose HLC wall time is
/// more than [`MAX_FUTURE_DRIFT_MS`] (24 h) ahead of `now_ms`. Legacy ordering let such a value
/// win over every later edit (audit B-1); the recovery preview lists them for the user to
/// review instead of guessing which value was meant. Nothing is changed or dropped. Format 2
/// stamps are never listed (their wall time does not order anything). Sorted by item, field,
/// then op.
pub fn future_dated_entries(state: &VaultState, now_ms: u64) -> Vec<FutureDated> {
    let limit = now_ms.saturating_add(MAX_FUTURE_DRIFT_MS);
    let mut out = Vec::new();
    for (id, item) in &state.items {
        for (key, entries) in &item.fields {
            let last = entries.len().saturating_sub(1);
            for (i, e) in entries.iter().enumerate() {
                if let OpTime::Legacy(h) = e.stamp.time
                    && h.wall_ms > limit
                {
                    out.push(FutureDated {
                        item: *id,
                        field: key.clone(),
                        op: e.stamp.op_ref(),
                        wall_ms: h.wall_ms,
                        current: i == last,
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| (a.item, &a.field, a.op).cmp(&(b.item, &b.field, b.op)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FieldSet;
    use proptest::prelude::*;

    fn dev(n: u8) -> DeviceId {
        DeviceId([n; 32])
    }

    fn set(item: ItemId, wall: u64, key: &str, v: &str, base: Option<OpRef>) -> DataOp {
        DataOp::ItemSet {
            item,
            hlc: Hlc {
                wall_ms: wall,
                counter: 0,
            },
            fields: vec![FieldSet {
                key: key.into(),
                value: FieldValue::Text(v.into()),
                base,
            }],
        }
    }

    #[test]
    fn last_writer_wins_and_history_is_kept() {
        let item = ItemId::random().unwrap();
        let mut s = VaultState::default();
        s.apply(dev(1), 1, &set(item, 10, keys::PASSWORD, "one", None));
        let base = Some(OpRef {
            author: dev(1),
            seq: 1,
        });
        s.apply(dev(2), 1, &set(item, 20, keys::PASSWORD, "two", base));
        let it = &s.items[&item];
        assert_eq!(it.text(keys::PASSWORD), Some("two"));
        let hist: Vec<_> = it
            .history(keys::PASSWORD)
            .map(|e| e.value.clone())
            .collect();
        assert_eq!(hist, vec![FieldValue::Text("one".into())]);
        assert!(it.conflicts(keys::PASSWORD).is_empty());
    }

    #[test]
    fn concurrent_edits_are_flagged_as_conflicts() {
        let item = ItemId::random().unwrap();
        let mut s = VaultState::default();
        s.apply(dev(1), 1, &set(item, 10, keys::PASSWORD, "orig", None));
        let base = Some(OpRef {
            author: dev(1),
            seq: 1,
        });
        s.apply(dev(2), 1, &set(item, 20, keys::PASSWORD, "home", base));
        s.apply(dev(3), 1, &set(item, 21, keys::PASSWORD, "work", base));
        let it = &s.items[&item];
        assert_eq!(it.text(keys::PASSWORD), Some("work"));
        let c = it.conflicts(keys::PASSWORD);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].value, FieldValue::Text("home".into()));
        assert_eq!(it.conflicted_fields(), vec![keys::PASSWORD]);
    }

    #[test]
    fn purge_wins_over_edits_in_any_order() {
        let item = ItemId::random().unwrap();
        let edit = set(item, 50, keys::TITLE, "late edit", None);
        let purge = DataOp::ItemPurge {
            item,
            hlc: Hlc {
                wall_ms: 10,
                counter: 0,
            },
        };
        let mut a = VaultState::default();
        a.apply(dev(1), 1, &edit);
        a.apply(dev(2), 1, &purge);
        let mut b = VaultState::default();
        b.apply(dev(2), 1, &purge);
        b.apply(dev(1), 1, &edit);
        assert!(a.items.is_empty() && b.items.is_empty());
    }

    #[test]
    fn folder_tombstone_beats_older_rename() {
        let f = FolderId::random().unwrap();
        let mut s = VaultState::default();
        let del = DataOp::FolderSet {
            folder: f,
            hlc: Hlc {
                wall_ms: 20,
                counter: 0,
            },
            name: None,
        };
        let ren = DataOp::FolderSet {
            folder: f,
            hlc: Hlc {
                wall_ms: 10,
                counter: 0,
            },
            name: Some("Work".into()),
        };
        s.apply(dev(1), 2, &del);
        s.apply(dev(1), 1, &ren);
        assert_eq!(s.folder_name(&f), None);
    }

    fn arb_op(items: Vec<ItemId>) -> impl Strategy<Value = (u8, DataOp)> {
        (
            0u8..3,
            0usize..items.len(),
            0u64..20,
            0usize..3,
            "[a-c]{1,2}",
            any::<bool>(),
        )
            .prop_map(move |(author, idx, wall, key_idx, value, purge)| {
                let item = items[idx];
                let key = [keys::TITLE, keys::PASSWORD, keys::USERNAME][key_idx];
                let op = if purge && wall % 7 == 0 {
                    DataOp::ItemPurge {
                        item,
                        hlc: Hlc {
                            wall_ms: wall,
                            counter: 0,
                        },
                    }
                } else {
                    set(item, wall, key, &value, None)
                };
                (author, op)
            })
    }

    type FieldHistory = Vec<(Stamp, FieldValue)>;
    type Snapshot = Vec<(ItemId, Vec<(String, FieldHistory)>)>;

    fn snapshot(s: &VaultState) -> Snapshot {
        s.items
            .iter()
            .map(|(id, it)| {
                let fields = it
                    .fields
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            v.iter().map(|e| (e.stamp, e.value.clone())).collect(),
                        )
                    })
                    .collect();
                (*id, fields)
            })
            .collect()
    }

    proptest! {
        #[test]
        fn apply_order_does_not_matter(
            ops in proptest::collection::vec(
                arb_op((0..3).map(|i| ItemId(uuid::Uuid::from_u128(i))).collect()), 1..40),
            seed in any::<u64>(),
        ) {
            // Assign seqs per author in generation order.
            let mut next = [0u64; 3];
            let numbered: Vec<_> = ops.into_iter().map(|(a, op)| {
                next[a as usize] += 1;
                (dev(a), next[a as usize], op)
            }).collect();

            let mut forward = VaultState::default();
            for (a, s, op) in &numbered { forward.apply(*a, *s, op); }

            let mut shuffled = numbered.clone();
            let mut x = seed | 1;
            for i in (1..shuffled.len()).rev() {
                x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                shuffled.swap(i, (x % (i as u64 + 1)) as usize);
            }
            let mut other = VaultState::default();
            for (a, s, op) in &shuffled { other.apply(*a, *s, op); }
            // Applying everything twice changes nothing.
            for (a, s, op) in &shuffled { other.apply(*a, *s, op); }

            prop_assert_eq!(snapshot(&forward), snapshot(&other));
        }
    }
}
