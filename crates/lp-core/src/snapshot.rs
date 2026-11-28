//! Lossless vault snapshot (Phase 9.2, task 2).
//!
//! A [`VaultSnapshot`] is everything a vault's decrypted state holds, in a versioned, pure,
//! deterministic form: every item with every value each field ever had (in order, with its
//! original stamp and base, the current one marked), folders including tombstones, purge
//! tombstones, and what the source knew about its devices. It is what an encrypted backup
//! (version 2) carries and what vault recovery replays into a new vault.
//!
//! **Provenance is not authority.** Device ids, names and roster records of the source appear
//! only as [`ArchivedDevice`] bytes inside provenance and stamp records. Nothing here converts
//! them back into a `DeviceId`, `DeviceKeys` or roster op, no Noise key or binding signature is
//! kept, and replaying a snapshot ([`plan_replay`]) writes data ops only, signed by the restoring
//! device: the restored vault's roster is that device's own.
//!
//! Encoding: CBOR through [`crate::cbor`], with an explicit version (`v`, [`SNAPSHOT_VERSION`]).
//! The order of every list is fixed (ids, keys and stamps ascending), so one state always
//! encodes to the same bytes. [`VaultSnapshot::decode`] refuses another version and checks the
//! bounds below before anything uses the content.
//!
//! The sealed form ([`seal`], [`open`]) is `"LPSNAPSH" | version (1) | XChaCha20-Poly1305(key,
//! aad = "lp/snapshot/v1\0" | the 9 bytes before it)` under a caller-supplied 32-byte key; the
//! staged generation of vault recovery uses it. Nothing is written to disk here.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::clock::{LogicalTime, MAX_LAMPORT, OpTime};
use crate::crypto::{self, Key32};
use crate::ids::{DeviceId, FolderId, ItemId, OpRef, VaultId};
use crate::materialize::{Stamp, VaultState, future_dated_entries};
use crate::model::{DataOp, FieldSet, FieldValue, MAX_DATA_OP_LEN, RosterOp, keys, kinds};
use crate::roster::{DeviceStatus, RosterRecord, RosterView};
use crate::{CoreError, Result, cbor};

/// The snapshot encoding this build writes and reads.
pub const SNAPSHOT_VERSION: u32 = 1;

/// Largest encoded snapshot (the plaintext of a backup or sealed snapshot): 64 MiB.
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
/// Items per snapshot.
pub const MAX_ITEMS: usize = 100_000;
/// Fields per item (custom fields are fields).
pub const MAX_FIELDS_PER_ITEM: usize = 1_024;
/// Values (current plus history and alternatives) per field.
pub const MAX_ENTRIES_PER_FIELD: usize = 10_000;
/// Values in the whole snapshot.
pub const MAX_ENTRIES: usize = 2_000_000;
/// Text bytes in one value: no single op could carry more ([`MAX_DATA_OP_LEN`]).
pub const MAX_VALUE_BYTES: usize = MAX_DATA_OP_LEN;
/// Bytes in a field key.
pub const MAX_KEY_BYTES: usize = 256;
/// Folders, deleted ones included.
pub const MAX_FOLDERS: usize = 10_000;
/// Purge tombstones.
pub const MAX_PURGED: usize = 1_000_000;
/// Devices in the version vector, device provenance and member provenance.
pub const MAX_DEVICES: usize = 4_096;
/// Roster records in provenance.
pub const MAX_ROSTER_RECORDS: usize = 16_384;
/// Bytes in a folder, device or platform name.
pub const MAX_NAME_BYTES: usize = 4_096;

const SEAL_MAGIC: &[u8; 8] = b"LPSNAPSH";
const SEAL_VERSION: u8 = 1;
const SEAL_DOMAIN: &[u8] = b"lp/snapshot/v1\0";
const VV_DOMAIN: &[u8] = b"lp/snapshot/vv/v1\0";

/// A device public key from the source vault, kept as opaque bytes for provenance and for the
/// authors of stamps. It is deliberately not a [`DeviceId`]: it cannot be handed to a roster,
/// a membership check or a key constructor.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ArchivedDevice(#[serde(with = "serde_bytes")] Vec<u8>);

impl ArchivedDevice {
    /// Archives a device id (one way: nothing turns it back into a [`DeviceId`]).
    pub fn of(id: &DeviceId) -> Self {
        Self(id.as_bytes().to_vec())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Hex, for display.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.0.len() == DeviceId::LEN {
            Ok(())
        } else {
            Err(bad("a device id has the wrong length"))
        }
    }
}

impl fmt::Debug for ArchivedDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = self.to_hex();
        write!(f, "ArchivedDevice({}…)", &hex[..hex.len().min(8)])
    }
}

/// The original time of a value, in the source's format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "f")]
pub enum SnapTime {
    /// Format 1: hybrid logical clock (ordered by wall time, then counter).
    #[serde(rename = "1")]
    Legacy {
        #[serde(rename = "w")]
        wall_ms: u64,
        #[serde(rename = "c")]
        counter: u32,
    },
    /// Format 2: Lamport counter (orders) and the author's wall time (display only).
    #[serde(rename = "2")]
    Logical {
        #[serde(rename = "l")]
        lamport: u64,
        #[serde(rename = "w")]
        wall_ms: u64,
    },
}

impl SnapTime {
    pub fn wall_ms(&self) -> u64 {
        match self {
            SnapTime::Legacy { wall_ms, .. } | SnapTime::Logical { wall_ms, .. } => *wall_ms,
        }
    }

    /// The vault format whose ops carry this kind of time.
    pub fn format(&self) -> u32 {
        match self {
            SnapTime::Legacy { .. } => 1,
            SnapTime::Logical { .. } => 2,
        }
    }
}

impl From<OpTime> for SnapTime {
    fn from(t: OpTime) -> Self {
        match t {
            OpTime::Legacy(h) => SnapTime::Legacy {
                wall_ms: h.wall_ms,
                counter: h.counter,
            },
            OpTime::Logical(l) => SnapTime::Logical {
                lamport: l.lamport,
                wall_ms: l.wall_ms,
            },
        }
    }
}

/// An original op reference (author and sequence number in the source vault).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SnapOpRef {
    #[serde(rename = "a")]
    pub author: ArchivedDevice,
    #[serde(rename = "s")]
    pub seq: u64,
}

impl SnapOpRef {
    fn of(r: &OpRef) -> Self {
        Self {
            author: ArchivedDevice::of(&r.author),
            seq: r.seq,
        }
    }
}

/// The original stamp of a value: its time, author and sequence number in the source vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapStamp {
    #[serde(rename = "t")]
    pub time: SnapTime,
    #[serde(rename = "a")]
    pub author: ArchivedDevice,
    #[serde(rename = "s")]
    pub seq: u64,
}

impl SnapStamp {
    fn of(s: &Stamp) -> Self {
        Self {
            time: s.time.into(),
            author: ArchivedDevice::of(&s.author),
            seq: s.seq,
        }
    }

    pub fn op_ref(&self) -> SnapOpRef {
        SnapOpRef {
            author: self.author.clone(),
            seq: self.seq,
        }
    }

    /// The source's last-writer-wins order (the same as [`Stamp`]'s).
    fn order_key(&self) -> (u8, u64, u64, &[u8], u64, u64) {
        match self.time {
            SnapTime::Legacy { wall_ms, counter } => (
                0,
                wall_ms,
                counter as u64,
                self.author.as_bytes(),
                self.seq,
                wall_ms,
            ),
            SnapTime::Logical { lamport, wall_ms } => {
                (1, lamport, 0, self.author.as_bytes(), self.seq, wall_ms)
            }
        }
    }
}

/// One value a field had.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SnapEntry {
    #[serde(rename = "s")]
    pub stamp: SnapStamp,
    #[serde(rename = "v")]
    pub value: FieldValue,
    /// The op whose value of this field the editor saw (same base = concurrent edits).
    #[serde(rename = "b", default)]
    pub base: Option<SnapOpRef>,
    /// The field's selected value: exactly the last entry.
    #[serde(rename = "c")]
    pub current: bool,
}

/// Every value a field had, oldest first; the last is the current one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SnapField {
    #[serde(rename = "k")]
    pub key: String,
    #[serde(rename = "e")]
    pub entries: Vec<SnapEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SnapItem {
    pub id: ItemId,
    /// Ascending by key. Trash, favourite, folder, kind, custom and passkey fields are fields.
    pub fields: Vec<SnapField>,
}

impl SnapItem {
    fn current_text(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.key == key)
            .and_then(|f| f.entries.last())
            .and_then(|e| e.value.as_text())
    }

    fn trashed(&self) -> bool {
        self.fields
            .iter()
            .find(|f| f.key == keys::TRASHED)
            .and_then(|f| f.entries.last())
            .and_then(|e| e.value.as_bool())
            .unwrap_or(false)
    }
}

/// A folder's last state; `name: None` is a deleted folder (tombstone).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SnapFolder {
    pub id: FolderId,
    pub stamp: SnapStamp,
    pub name: Option<String>,
}

/// An item deleted for good: later edits of this id are ignored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SnapPurge {
    pub id: ItemId,
    pub stamp: SnapStamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapVersion {
    pub device: ArchivedDevice,
    pub seq: u64,
}

/// Where and when a snapshot was taken.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSource {
    pub vault_id: VaultId,
    /// The source vault's format (1 legacy, 2 logical).
    pub format: u32,
    /// The ops folded into the snapshot: highest sequence number per author, ascending by device.
    pub version_vector: Vec<SnapVersion>,
    /// SHA-256 over the domain-separated CBOR of `version_vector`: a short marker of the source
    /// revision (a later preview/commit can compare it).
    #[serde(with = "serde_bytes")]
    pub revision: Vec<u8>,
    pub taken_ms: u64,
}

impl SnapshotSource {
    pub fn new(
        vault_id: VaultId,
        format: u32,
        version_vector: &BTreeMap<DeviceId, u64>,
        taken_ms: u64,
    ) -> Result<Self> {
        let version_vector: Vec<SnapVersion> = version_vector
            .iter()
            .map(|(d, s)| SnapVersion {
                device: ArchivedDevice::of(d),
                seq: *s,
            })
            .collect();
        let revision = revision_of(&version_vector)?;
        Ok(Self {
            vault_id,
            format,
            version_vector,
            revision,
            taken_ms,
        })
    }
}

fn revision_of(vv: &[SnapVersion]) -> Result<Vec<u8>> {
    let mut bytes = VV_DOMAIN.to_vec();
    bytes.extend_from_slice(&cbor::to_vec(vv)?);
    Ok(crypto::sha256(&bytes).to_vec())
}

/// What the source knew about a device: display metadata (from its encrypted device record).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProvenance {
    pub device: ArchivedDevice,
    pub name: String,
    pub platform: String,
    pub stamp: SnapStamp,
}

/// A device's membership in the source roster when the snapshot was taken.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberProvenance {
    pub device: ArchivedDevice,
    /// `active`, `revoked` or `pending`.
    pub status: String,
    pub genesis: bool,
    pub added_ms: u64,
}

/// A roster record of the source as plain data. Never a roster op again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "e")]
pub enum RosterEvent {
    #[serde(rename = "genesis")]
    Genesis {
        device: ArchivedDevice,
        created_ms: u64,
    },
    #[serde(rename = "added")]
    Added {
        device: ArchivedDevice,
        added_ms: u64,
    },
    #[serde(rename = "revoked")]
    Revoked {
        device: ArchivedDevice,
        cutoff_seq: u64,
        revoked_ms: u64,
    },
    #[serde(rename = "unknown")]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterProvenance {
    pub author: ArchivedDevice,
    pub seq: u64,
    pub event: RosterEvent,
}

/// The source's devices and roster history. Data only: see the module notes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub devices: Vec<DeviceProvenance>,
    pub members: Vec<MemberProvenance>,
    pub roster: Vec<RosterProvenance>,
}

impl Provenance {
    /// From the source's device records, roster records and roster view.
    pub fn capture(
        devices: &BTreeMap<DeviceId, crate::materialize::DeviceMetaEntry>,
        roster: &[RosterRecord],
        view: &RosterView,
    ) -> Self {
        let devices = devices
            .iter()
            .map(|(id, d)| DeviceProvenance {
                device: ArchivedDevice::of(id),
                name: d.name.clone(),
                platform: d.platform.clone(),
                stamp: SnapStamp::of(&d.stamp),
            })
            .collect();
        let members = view
            .devices()
            .map(|(id, r)| MemberProvenance {
                device: ArchivedDevice::of(id),
                status: match r.status {
                    DeviceStatus::Active => "active",
                    DeviceStatus::Revoked { .. } => "revoked",
                    DeviceStatus::Pending => "pending",
                }
                .to_string(),
                genesis: r.is_genesis,
                added_ms: r.added_ms,
            })
            .collect();
        let mut roster: Vec<RosterProvenance> = roster
            .iter()
            .map(|r| RosterProvenance {
                author: ArchivedDevice::of(&r.author),
                seq: r.seq,
                event: match &r.op {
                    RosterOp::Genesis {
                        keys, created_ms, ..
                    } => RosterEvent::Genesis {
                        device: ArchivedDevice::of(&keys.sign_pk),
                        created_ms: *created_ms,
                    },
                    RosterOp::DeviceAdded { keys, added_ms } => RosterEvent::Added {
                        device: ArchivedDevice::of(&keys.sign_pk),
                        added_ms: *added_ms,
                    },
                    RosterOp::DeviceRevoked {
                        device,
                        cutoff_seq,
                        revoked_ms,
                    } => RosterEvent::Revoked {
                        device: ArchivedDevice::of(device),
                        cutoff_seq: *cutoff_seq,
                        revoked_ms: *revoked_ms,
                    },
                    RosterOp::Unknown => RosterEvent::Unknown,
                },
            })
            .collect();
        roster.sort_by(|a, b| (&a.author, a.seq).cmp(&(&b.author, b.seq)));
        Self {
            devices,
            members,
            roster,
        }
    }

    fn check(&self) -> Result<()> {
        if self.devices.len() > MAX_DEVICES
            || self.members.len() > MAX_DEVICES
            || self.roster.len() > MAX_ROSTER_RECORDS
        {
            return Err(bad("too many device records"));
        }
        for d in &self.devices {
            d.device.check()?;
            d.stamp.author.check()?;
            name_ok(&d.name)?;
            name_ok(&d.platform)?;
        }
        for m in &self.members {
            m.device.check()?;
            name_ok(&m.status)?;
        }
        for r in &self.roster {
            r.author.check()?;
            match &r.event {
                RosterEvent::Genesis { device, .. }
                | RosterEvent::Added { device, .. }
                | RosterEvent::Revoked { device, .. } => device.check()?,
                RosterEvent::Unknown => {}
            }
        }
        Ok(())
    }
}

/// A legacy value dated far in the future (see [`future_dated_entries`]): kept as it was, listed
/// for the user to review.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFutureDated {
    pub item: ItemId,
    pub field: String,
    pub op: SnapOpRef,
    pub wall_ms: u64,
    /// Whether it is the field's selected value.
    pub current: bool,
}

/// Things the source holds that a person should look at; none of them changes the content.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotReview {
    pub future_dated: Vec<ReviewFutureDated>,
    /// Format 2 ops with a Lamport value out of range (never applied, so not in the snapshot).
    pub out_of_range: Vec<SnapOpRef>,
    /// Legacy ops applied from revoked devices after their cutoff (their values are included).
    pub flagged: Vec<SnapOpRef>,
    /// Data ops the source could not decrypt (not in the snapshot).
    pub undecryptable: u64,
}

impl SnapshotReview {
    fn check(&self) -> Result<()> {
        if self.future_dated.len() > MAX_ENTRIES
            || self.out_of_range.len() > MAX_ENTRIES
            || self.flagged.len() > MAX_ENTRIES
        {
            return Err(bad("too many review records"));
        }
        for f in &self.future_dated {
            f.op.author.check()?;
            if f.field.len() > MAX_KEY_BYTES {
                return Err(bad("a field key is too long"));
            }
        }
        for r in self.out_of_range.iter().chain(&self.flagged) {
            r.author.check()?;
        }
        Ok(())
    }
}

/// A vault's whole decrypted state, losslessly. Its values are secrets: they are wiped when the
/// snapshot is dropped.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultSnapshot {
    #[serde(rename = "v")]
    pub snapshot_version: u32,
    pub source: SnapshotSource,
    /// Ascending by id.
    pub items: Vec<SnapItem>,
    /// Ascending by id; deleted folders included.
    pub folders: Vec<SnapFolder>,
    /// Ascending by id.
    pub purged: Vec<SnapPurge>,
    pub provenance: Provenance,
    pub review: SnapshotReview,
}

impl Drop for VaultSnapshot {
    fn drop(&mut self) {
        for item in &mut self.items {
            for f in &mut item.fields {
                for e in &mut f.entries {
                    e.value.wipe();
                }
            }
        }
    }
}

/// Only the version, read before the rest so another version is refused by name.
#[derive(Deserialize)]
struct Probe {
    v: u32,
}

impl VaultSnapshot {
    /// Builds a snapshot from a materialized state, taking every value as it is (nothing is
    /// re-derived). `flagged` and `undecryptable` come from the session that built `state`.
    pub fn capture(
        state: &VaultState,
        source: SnapshotSource,
        provenance: Provenance,
        flagged: &BTreeSet<OpRef>,
        undecryptable: u64,
    ) -> Self {
        let items = state
            .items
            .values()
            .map(|item| SnapItem {
                id: item.id,
                fields: item
                    .fields
                    .iter()
                    .map(|(key, entries)| {
                        let last = entries.len().saturating_sub(1);
                        SnapField {
                            key: key.clone(),
                            entries: entries
                                .iter()
                                .enumerate()
                                .map(|(i, e)| SnapEntry {
                                    stamp: SnapStamp::of(&e.stamp),
                                    value: e.value.clone(),
                                    base: e.base.as_ref().map(SnapOpRef::of),
                                    current: i == last,
                                })
                                .collect(),
                        }
                    })
                    .collect(),
            })
            .collect();
        let folders = state
            .folders
            .iter()
            .map(|(id, f)| SnapFolder {
                id: *id,
                stamp: SnapStamp::of(&f.stamp),
                name: f.name.clone(),
            })
            .collect();
        let purged = state
            .purged
            .iter()
            .map(|(id, s)| SnapPurge {
                id: *id,
                stamp: SnapStamp::of(s),
            })
            .collect();
        let review = SnapshotReview {
            future_dated: future_dated_entries(state, source.taken_ms)
                .into_iter()
                .map(|f| ReviewFutureDated {
                    item: f.item,
                    field: f.field,
                    op: SnapOpRef::of(&f.op),
                    wall_ms: f.wall_ms,
                    current: f.current,
                })
                .collect(),
            out_of_range: state.out_of_range.iter().map(SnapOpRef::of).collect(),
            flagged: flagged.iter().map(SnapOpRef::of).collect(),
            undecryptable,
        };
        Self {
            snapshot_version: SNAPSHOT_VERSION,
            source,
            items,
            folders,
            purged,
            provenance,
            review,
        }
    }

    /// Checks the bounds and invariants, then encodes. The result is a secret.
    pub fn encode(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.validate()?;
        let bytes = zeroize::Zeroizing::new(cbor::to_vec(self)?);
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(bad("the vault is too large for a snapshot"));
        }
        Ok(bytes)
    }

    /// Decodes and checks a snapshot. Another snapshot version is refused by name.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(bad("the snapshot is too large"));
        }
        let probe: Probe = cbor::from_slice(bytes)?;
        if probe.v != SNAPSHOT_VERSION {
            return Err(CoreError::Invalid(format!(
                "this snapshot has version {} and was made by a newer LocalPass (this one reads \
                 version {SNAPSHOT_VERSION})",
                probe.v
            )));
        }
        let snapshot: Self = cbor::from_slice(bytes)?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// Every bound and invariant a snapshot must meet (see the constants).
    pub fn validate(&self) -> Result<()> {
        if self.snapshot_version != SNAPSHOT_VERSION {
            return Err(bad("unsupported snapshot version"));
        }
        let format = self.source.format;
        if !matches!(format, 1 | 2) {
            return Err(bad("unknown source format"));
        }
        let vv = &self.source.version_vector;
        if vv.len() > MAX_DEVICES {
            return Err(bad("too many devices"));
        }
        for (i, v) in vv.iter().enumerate() {
            v.device.check()?;
            if i > 0 && vv[i - 1].device >= v.device {
                return Err(bad("the version vector is not sorted"));
            }
        }
        if revision_of(vv)? != self.source.revision {
            return Err(bad("the source revision does not match its version vector"));
        }
        let stamp_ok = |s: &SnapStamp| -> Result<()> {
            s.author.check()?;
            if s.time.format() != format {
                return Err(bad("a value has a time of another format"));
            }
            if let SnapTime::Logical { lamport, .. } = s.time
                && !(1..=MAX_LAMPORT).contains(&lamport)
            {
                return Err(bad("a value's logical time is out of range"));
            }
            Ok(())
        };
        if self.items.len() > MAX_ITEMS {
            return Err(bad("too many items"));
        }
        let mut total = 0usize;
        for (i, item) in self.items.iter().enumerate() {
            if i > 0 && self.items[i - 1].id >= item.id {
                return Err(bad("items are not sorted or repeat"));
            }
            if item.fields.len() > MAX_FIELDS_PER_ITEM {
                return Err(bad("an item has too many fields"));
            }
            for (j, field) in item.fields.iter().enumerate() {
                if j > 0 && item.fields[j - 1].key >= field.key {
                    return Err(bad("fields are not sorted or repeat"));
                }
                if field.key.is_empty() || field.key.len() > MAX_KEY_BYTES {
                    return Err(bad("a field key is empty or too long"));
                }
                let n = field.entries.len();
                if n == 0 || n > MAX_ENTRIES_PER_FIELD {
                    return Err(bad("a field has no values or too many"));
                }
                total += n;
                if total > MAX_ENTRIES {
                    return Err(bad("too many values"));
                }
                for (k, e) in field.entries.iter().enumerate() {
                    stamp_ok(&e.stamp)?;
                    if k > 0 && field.entries[k - 1].stamp.order_key() >= e.stamp.order_key() {
                        return Err(bad("a field's values are not in order"));
                    }
                    if e.current != (k == n - 1) {
                        return Err(bad("a field's current value is not its last one"));
                    }
                    if let Some(b) = &e.base {
                        b.author.check()?;
                    }
                    if value_bytes(&e.value) > MAX_VALUE_BYTES {
                        return Err(bad("a value is too large"));
                    }
                }
            }
        }
        if self.folders.len() > MAX_FOLDERS {
            return Err(bad("too many folders"));
        }
        for (i, f) in self.folders.iter().enumerate() {
            if i > 0 && self.folders[i - 1].id >= f.id {
                return Err(bad("folders are not sorted or repeat"));
            }
            stamp_ok(&f.stamp)?;
            if let Some(name) = &f.name {
                name_ok(name)?;
            }
        }
        if self.purged.len() > MAX_PURGED {
            return Err(bad("too many deleted items"));
        }
        for (i, p) in self.purged.iter().enumerate() {
            if i > 0 && self.purged[i - 1].id >= p.id {
                return Err(bad("deleted items are not sorted or repeat"));
            }
            stamp_ok(&p.stamp)?;
            if self.items.binary_search_by(|it| it.id.cmp(&p.id)).is_ok() {
                return Err(bad("an item is both present and deleted"));
            }
        }
        self.provenance.check()?;
        self.review.check()
    }

    /// Number of values (current plus older ones) in all items.
    pub fn entry_count(&self) -> usize {
        self.items
            .iter()
            .flat_map(|i| &i.fields)
            .map(|f| f.entries.len())
            .sum()
    }
}

fn bad(what: &str) -> CoreError {
    CoreError::Malformed(format!("snapshot: {what}"))
}

fn name_ok(name: &str) -> Result<()> {
    if name.len() > MAX_NAME_BYTES {
        Err(bad("a name is too long"))
    } else {
        Ok(())
    }
}

/// Text bytes a value carries.
fn value_bytes(v: &FieldValue) -> usize {
    match v {
        FieldValue::Text(s) => s.len(),
        FieldValue::List(l) => l.iter().map(String::len).sum::<usize>() + l.len(),
        FieldValue::Custom(c) => c.label.len() + c.value.len(),
        FieldValue::Bool(_) | FieldValue::Null | FieldValue::Unknown => 0,
    }
}

// ---- sealed native snapshot ----

fn seal_prefix() -> Vec<u8> {
    let mut prefix = SEAL_MAGIC.to_vec();
    prefix.push(SEAL_VERSION);
    prefix
}

fn seal_aad(prefix: &[u8]) -> Vec<u8> {
    let mut aad = SEAL_DOMAIN.to_vec();
    aad.extend_from_slice(prefix);
    aad
}

/// Encrypts a snapshot under `key` (for vault recovery's staged generation).
pub fn seal(snapshot: &VaultSnapshot, key: &Key32) -> Result<Vec<u8>> {
    let plain = snapshot.encode()?;
    let mut out = seal_prefix();
    let sealed = crypto::seal(key, &seal_aad(&out), &plain)?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Inverse of [`seal`]: size, magic and version are checked before decrypting, the content
/// after.
pub fn open(bytes: &[u8], key: &Key32) -> Result<VaultSnapshot> {
    let prefix = seal_prefix();
    if !bytes.starts_with(SEAL_MAGIC) || bytes.len() < prefix.len() {
        return Err(bad("not a sealed snapshot"));
    }
    if bytes[SEAL_MAGIC.len()] != SEAL_VERSION {
        return Err(CoreError::Invalid(
            "this sealed snapshot was made by a newer LocalPass".into(),
        ));
    }
    if bytes.len() > prefix.len() + crypto::NONCE_LEN + crypto::TAG_LEN + MAX_SNAPSHOT_BYTES {
        return Err(bad("the sealed snapshot is too large"));
    }
    let plain = crypto::open(key, &seal_aad(&prefix), &bytes[prefix.len()..])?;
    VaultSnapshot::decode(&plain)
}

// ---- replay ----

/// What the vault a snapshot is replayed into already has.
#[derive(Clone, Debug, Default)]
pub struct ReplayTarget {
    pub items: BTreeSet<ItemId>,
    pub folders: BTreeSet<FolderId>,
    pub purged: BTreeSet<ItemId>,
    /// Credential ids of the target's live (not trashed) passkeys.
    pub credential_ids: BTreeSet<String>,
}

impl ReplayTarget {
    /// From the target's materialized state.
    pub fn of(state: &VaultState) -> Self {
        Self {
            items: state.items.keys().copied().collect(),
            folders: state.folders.keys().copied().collect(),
            purged: state.purged.keys().copied().collect(),
            credential_ids: state
                .items
                .values()
                .filter(|i| !i.is_trashed() && i.text(keys::KIND) == Some(kinds::PASSKEY))
                .filter_map(|i| i.text(keys::PASSKEY_CREDENTIAL_ID).map(str::to_string))
                .collect(),
        }
    }
}

/// What a replay restores and what it leaves out.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayReport {
    pub items: usize,
    pub folders: usize,
    pub purges: usize,
    /// Values written (current plus history and alternatives).
    pub entries: usize,
    /// New ops the replay writes.
    pub ops: usize,
    /// Item ids already in the target: left as they are.
    pub skipped_items: Vec<ItemId>,
    /// Item ids the target already deleted for good: not brought back.
    pub skipped_purged_items: Vec<ItemId>,
    /// Passkeys whose credential id is already a live passkey in the target (other item id).
    pub skipped_passkeys: Vec<ItemId>,
    /// Folder ids already in the target: left as they are.
    pub skipped_folders: Vec<FolderId>,
    /// Purge tombstones for ids the target has as live items: not applied (it would delete them).
    pub skipped_purges: Vec<ItemId>,
    /// Bases that point outside the snapshot: replayed as no base.
    pub unresolved_bases: usize,
}

#[derive(Debug)]
enum PlannedKind {
    Item {
        item: ItemId,
        fields: Vec<PlannedField>,
    },
    Purge {
        item: ItemId,
    },
    Folder {
        folder: FolderId,
        name: Option<String>,
    },
}

#[derive(Debug)]
struct PlannedField {
    key: String,
    value: FieldValue,
    /// The original base, until it is resolved into `base`.
    orig_base: Option<SnapOpRef>,
    base: Option<usize>,
}

#[derive(Debug)]
struct PlannedOp {
    wall_ms: u64,
    kind: PlannedKind,
}

/// A replay worked out ahead of signing: the new ops in order, each value's base already
/// pointing at the new op that carries it (as an index), so nothing about the target's log is
/// needed until [`ReplayPlan::build`].
#[derive(Debug)]
pub struct ReplayPlan {
    ops: Vec<PlannedOp>,
    pub report: ReplayReport,
}

impl Drop for ReplayPlan {
    fn drop(&mut self) {
        for op in &mut self.ops {
            if let PlannedKind::Item { fields, .. } = &mut op.kind {
                for f in fields {
                    f.value.wipe();
                }
            }
        }
    }
}

/// Room for everything in an item op except its fields.
const OP_OVERHEAD: usize = 256;

/// The largest base a replayed value can get, for size estimates.
const WORST_BASE: OpRef = OpRef {
    author: DeviceId([0xff; 32]),
    seq: u64::MAX,
};

/// A planned op with the original stamp it comes from and a tie-break (kind, id, part).
type Staged<'a> = (&'a SnapStamp, (u8, [u8; 16], usize), PlannedOp);
/// One original op's values within an item.
type Group<'a> = (&'a SnapStamp, Vec<(&'a SnapField, &'a SnapEntry)>);

/// Plans the replay of `snapshot` into a format 2 vault that already holds `target`.
///
/// Every original op becomes one new op per item (or several, when the values no longer fit one
/// op), in the source's last-writer-wins order, so each field gets its values back in their
/// original order: the same value is current and every older value is history. A base that
/// pointed at an original op points at the new op carrying that op's value of the same field,
/// so the same values are reported as conflicting. Ids the target already has are skipped.
pub fn plan_replay(snapshot: &VaultSnapshot, target: &ReplayTarget) -> Result<ReplayPlan> {
    snapshot.validate()?;
    let mut report = ReplayReport::default();
    // (original stamp, tie-break, op)
    let mut staged: Vec<Staged> = Vec::new();

    for item in &snapshot.items {
        if target.items.contains(&item.id) {
            report.skipped_items.push(item.id);
            continue;
        }
        if target.purged.contains(&item.id) {
            report.skipped_purged_items.push(item.id);
            continue;
        }
        if item.current_text(keys::KIND) == Some(kinds::PASSKEY)
            && !item.trashed()
            && item
                .current_text(keys::PASSKEY_CREDENTIAL_ID)
                .is_some_and(|c| target.credential_ids.contains(c))
        {
            report.skipped_passkeys.push(item.id);
            continue;
        }
        report.items += 1;
        // Group this item's values by the original op that wrote them.
        let mut groups: BTreeMap<SnapOpRef, Group> = BTreeMap::new();
        for field in &item.fields {
            for e in &field.entries {
                groups
                    .entry(e.stamp.op_ref())
                    .or_insert_with(|| (&e.stamp, Vec::new()))
                    .1
                    .push((field, e));
            }
        }
        for (stamp, values) in groups.into_values() {
            let mut chunk: Vec<PlannedField> = Vec::new();
            let mut size = OP_OVERHEAD;
            let mut part = 0usize;
            for (field, e) in values {
                let set = FieldSet {
                    key: field.key.clone(),
                    value: e.value.clone(),
                    base: e.base.as_ref().map(|_| WORST_BASE),
                };
                let mut encoded = cbor::to_vec(&set)?;
                let len = encoded.len();
                encoded.zeroize();
                if OP_OVERHEAD + len > MAX_DATA_OP_LEN {
                    let mut value = set.value;
                    value.wipe();
                    return Err(CoreError::Invalid(format!(
                        "an item value is too large to restore ({len} bytes)"
                    )));
                }
                if size + len > MAX_DATA_OP_LEN && !chunk.is_empty() {
                    staged.push((
                        stamp,
                        (0, *item.id.0.as_bytes(), part),
                        PlannedOp {
                            wall_ms: stamp.time.wall_ms(),
                            kind: PlannedKind::Item {
                                item: item.id,
                                fields: std::mem::take(&mut chunk),
                            },
                        },
                    ));
                    part += 1;
                    size = OP_OVERHEAD;
                }
                size += len;
                report.entries += 1;
                // The base is resolved once every op has its place.
                chunk.push(PlannedField {
                    key: set.key,
                    value: set.value,
                    orig_base: e.base.clone(),
                    base: None,
                });
            }
            staged.push((
                stamp,
                (0, *item.id.0.as_bytes(), part),
                PlannedOp {
                    wall_ms: stamp.time.wall_ms(),
                    kind: PlannedKind::Item {
                        item: item.id,
                        fields: chunk,
                    },
                },
            ));
        }
    }
    for f in &snapshot.folders {
        if target.folders.contains(&f.id) {
            report.skipped_folders.push(f.id);
            continue;
        }
        report.folders += 1;
        staged.push((
            &f.stamp,
            (1, *f.id.0.as_bytes(), 0),
            PlannedOp {
                wall_ms: f.stamp.time.wall_ms(),
                kind: PlannedKind::Folder {
                    folder: f.id,
                    name: f.name.clone(),
                },
            },
        ));
    }
    for p in &snapshot.purged {
        if target.items.contains(&p.id) {
            report.skipped_purges.push(p.id);
            continue;
        }
        // Already deleted here: nothing to add.
        if target.purged.contains(&p.id) {
            continue;
        }
        report.purges += 1;
        staged.push((
            &p.stamp,
            (2, *p.id.0.as_bytes(), 0),
            PlannedOp {
                wall_ms: p.stamp.time.wall_ms(),
                kind: PlannedKind::Purge { item: p.id },
            },
        ));
    }
    staged.sort_by(|a, b| (a.0.order_key(), a.1).cmp(&(b.0.order_key(), b.1)));

    // Where each original value went: (original op, field key) -> new op index.
    let mut by_field: BTreeMap<(SnapOpRef, String), usize> = BTreeMap::new();
    let mut by_op: BTreeMap<SnapOpRef, usize> = BTreeMap::new();
    for (idx, (stamp, _, op)) in staged.iter().enumerate() {
        if let PlannedKind::Item { fields, .. } = &op.kind {
            for f in fields {
                by_field.insert((stamp.op_ref(), f.key.clone()), idx);
            }
            by_op.entry(stamp.op_ref()).or_insert(idx);
        }
    }
    let mut ops = Vec::with_capacity(staged.len());
    for (_, _, mut op) in staged {
        if let PlannedKind::Item { fields, .. } = &mut op.kind {
            for f in fields.iter_mut() {
                if let Some(b) = f.orig_base.take() {
                    f.base = by_field
                        .get(&(b.clone(), f.key.clone()))
                        .or_else(|| by_op.get(&b))
                        .copied();
                    if f.base.is_none() {
                        report.unresolved_bases += 1;
                    }
                }
            }
        }
        ops.push(op);
    }
    report.ops = ops.len();
    Ok(ReplayPlan { ops, report })
}

impl ReplayPlan {
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// The new ops, for `me` writing them as sequence numbers `first_seq..` with Lamport values
    /// `first_lamport..` (one per op, strictly increasing in the source's order). Wall times
    /// are the original ones (display only in format 2). The ops carry secrets: wipe them after
    /// use.
    pub fn build(
        &self,
        me: DeviceId,
        first_seq: u64,
        first_lamport: u64,
    ) -> Result<Vec<DataOp<LogicalTime>>> {
        let n = self.ops.len() as u64;
        if first_seq == 0 || first_seq.checked_add(n).is_none() {
            return Err(CoreError::Invalid("bad first sequence number".into()));
        }
        if first_lamport == 0
            || first_lamport
                .checked_add(n.saturating_sub(1))
                .is_none_or(|last| last > MAX_LAMPORT)
        {
            return Err(CoreError::ClockExhausted);
        }
        let new_ref = |i: usize| OpRef {
            author: me,
            seq: first_seq + i as u64,
        };
        Ok(self
            .ops
            .iter()
            .enumerate()
            .map(|(i, op)| {
                let hlc = LogicalTime {
                    lamport: first_lamport + i as u64,
                    wall_ms: op.wall_ms,
                };
                match &op.kind {
                    PlannedKind::Item { item, fields } => DataOp::ItemSet {
                        item: *item,
                        hlc,
                        fields: fields
                            .iter()
                            .map(|f| FieldSet {
                                key: f.key.clone(),
                                value: f.value.clone(),
                                base: f.base.map(new_ref),
                            })
                            .collect(),
                    },
                    PlannedKind::Purge { item } => DataOp::ItemPurge { item: *item, hlc },
                    PlannedKind::Folder { folder, name } => DataOp::FolderSet {
                        folder: *folder,
                        hlc,
                        name: name.clone(),
                    },
                }
            })
            .collect())
    }
}

/// Best-effort wipe of the values in replayed ops.
pub fn wipe_ops<T>(ops: &mut [DataOp<T>]) {
    for op in ops {
        if let DataOp::ItemSet { fields, .. } = op {
            for f in fields {
                f.value.wipe();
            }
        }
    }
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
