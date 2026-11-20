//! Payloads carried inside ops.
//!
//! `DataOp`s are encrypted with the vault key; `RosterOp`s are plaintext (but
//! signed) so a locked device can still check who belongs to the vault.
//! Unknown variants decode to `Unknown` and are ignored, so newer app versions
//! can add op types without breaking older ones.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::Result;
use crate::crypto::{SigningKey, verify};
use crate::hlc::Hlc;
use crate::ids::{DeviceId, FolderId, ItemId, NoisePublicKey, OpRef, Sig64, VaultId};
use crate::snapshot::{ArchivedDevice, SnapVersion};

/// Largest allowed serialized data op (before encryption).
pub const MAX_DATA_OP_LEN: usize = 48 * 1024;

/// Well-known item field keys. Custom fields use `custom.<id>`.
pub mod keys {
    pub const KIND: &str = "kind";
    pub const TITLE: &str = "title";
    pub const USERNAME: &str = "username";
    pub const PASSWORD: &str = "password";
    pub const URLS: &str = "urls";
    pub const NOTES: &str = "notes";
    pub const TOTP: &str = "totp";
    pub const FOLDER: &str = "folder";
    pub const FAVORITE: &str = "favorite";
    pub const TRASHED: &str = "trashed";
    pub const CARD_HOLDER: &str = "card.holder";
    pub const CARD_BRAND: &str = "card.brand";
    pub const CARD_NUMBER: &str = "card.number";
    pub const CARD_EXP_MONTH: &str = "card.exp_month";
    pub const CARD_EXP_YEAR: &str = "card.exp_year";
    pub const CARD_CVV: &str = "card.cvv";
    pub const CUSTOM_PREFIX: &str = "custom.";
    /// A passkey (WebAuthn credential): the site, the account, and the private key.
    pub const PASSKEY_RP_ID: &str = "passkey.rp_id";
    pub const PASSKEY_RP_NAME: &str = "passkey.rp_name";
    /// Credential id, base64url.
    pub const PASSKEY_CREDENTIAL_ID: &str = "passkey.credential_id";
    /// User handle chosen by the site, base64url.
    pub const PASSKEY_USER_HANDLE: &str = "passkey.user_handle";
    pub const PASSKEY_USER_NAME: &str = "passkey.user_name";
    pub const PASSKEY_USER_DISPLAY_NAME: &str = "passkey.user_display_name";
    /// PKCS#8 private key, base64url.
    pub const PASSKEY_PRIVATE_KEY: &str = "passkey.private_key";
    pub const PASSKEY_CREATED_MS: &str = "passkey.created_ms";

    /// Fields whose values are secrets: never sent to the UI in list views.
    pub fn is_secret(key: &str) -> bool {
        matches!(
            key,
            PASSWORD | TOTP | CARD_NUMBER | CARD_CVV | PASSKEY_PRIVATE_KEY | "file.key"
        )
    }
}

/// Item kinds stored in the `kind` field.
pub mod kinds {
    pub const LOGIN: &str = "login";
    pub const NOTE: &str = "note";
    pub const CARD: &str = "card";
    pub const IDENTITY: &str = "identity";
    pub const PASSKEY: &str = "passkey";
}

/// A data op. `T` is the op's time: [`Hlc`] in format 1 (legacy, the default), and
/// [`crate::clock::LogicalTime`] in format 2. The CBOR key stays `hlc` in both formats; the
/// op's header version says which type the body holds, so one is never read as the other.
/// The engine builds ops with [`crate::clock::OpTime`], which serializes as either.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum DataOp<T = Hlc> {
    /// Upserts some fields of an item (field-level last-writer-wins).
    #[serde(rename = "item")]
    ItemSet {
        item: ItemId,
        hlc: T,
        fields: Vec<FieldSet>,
    },
    /// Permanently deletes an item; later edits to it are ignored.
    #[serde(rename = "purge")]
    ItemPurge { item: ItemId, hlc: T },
    /// Creates, renames (`Some`) or deletes (`None`) a folder.
    #[serde(rename = "folder")]
    FolderSet {
        folder: FolderId,
        hlc: T,
        name: Option<String>,
    },
    /// Display metadata about a device (encrypted, unlike the roster).
    #[serde(rename = "devmeta")]
    DeviceMetaSet {
        device: DeviceId,
        hlc: T,
        name: String,
        platform: String,
    },
    /// Written once, as the last op of a recovery, by the device that replaced a vault with a
    /// new one (format 2 only: never written into a version 1 op, ignored in a legacy vault).
    /// Records what the new vault was built from, so a surviving device of the old vault can
    /// later tell which of its changes are not in it. Data only: it changes no item, device or
    /// roster record and authorizes nothing.
    #[serde(rename = "recovered")]
    VaultRecovered { hlc: T, recovery: RecoveryRecord },
    /// Written by a surviving device of a recovered vault's source when it joins the new vault
    /// (format 2 only): its old device, signed with that old device's key, says which new device
    /// it is now. Display only (outstanding recovery steps): it changes no item, device or roster
    /// record and authorizes nothing.
    #[serde(rename = "rejoined")]
    DeviceRejoined { hlc: T, rejoin: RejoinRecord },
    #[serde(other)]
    Unknown,
}

/// Most devices a [`RecoveryRecord`] lists (in its baseline and in its device list), so the op
/// stays within [`MAX_DATA_OP_LEN`]. A source with more is not recovered.
pub const MAX_RECOVERY_DEVICES: usize = 256;

/// Bytes kept of a source device's name and platform in a [`RecoveryRecord`] (display only).
pub const MAX_RECOVERY_NAME_BYTES: usize = 64;

/// What a recovery replaced: the source vault, the exact state that was carried over and the
/// source's devices. Every device id is an [`ArchivedDevice`] (opaque bytes, never a member).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRecord {
    /// The source vault's id, as opaque bytes.
    #[serde(with = "serde_bytes")]
    pub source_vault: Vec<u8>,
    /// The source vault's format (1 legacy, 2 logical).
    pub source_format: u32,
    /// The recovering device's own id in the source vault.
    pub source_device: ArchivedDevice,
    /// The source's version vector that the new vault was built from (the snapshot's).
    pub baseline: Vec<SnapVersion>,
    /// The snapshot's revision (32 bytes, see `lp_core::snapshot::SnapshotSource`).
    #[serde(with = "serde_bytes")]
    pub revision: Vec<u8>,
    pub taken_ms: u64,
    /// The source's devices from its provenance (names cut to [`MAX_RECOVERY_NAME_BYTES`]).
    pub source_devices: Vec<RecoveredDevice>,
    /// The recovering device's last sequence number of the replay in the new vault: its ops up
    /// to here carry the source's content, later ones are new changes.
    pub replay_through: u64,
}

/// A device of the source vault, as recorded by a recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredDevice {
    pub device: ArchivedDevice,
    pub name: String,
    pub platform: String,
}

impl RecoveryRecord {
    /// Bounds: at most [`MAX_RECOVERY_DEVICES`] in the baseline and in the device list, device
    /// ids of the right length, a 32-byte revision and short names.
    pub fn check(&self) -> Result<()> {
        let bad = |what: &str| crate::CoreError::Invalid(format!("recovery record: {what}"));
        if self.baseline.len() > MAX_RECOVERY_DEVICES
            || self.source_devices.len() > MAX_RECOVERY_DEVICES
        {
            return Err(bad("too many devices"));
        }
        if self.revision.len() != 32 {
            return Err(bad("bad revision"));
        }
        self.source_device.check()?;
        for v in &self.baseline {
            v.device.check()?;
        }
        for d in &self.source_devices {
            d.device.check()?;
            if d.name.len() > MAX_RECOVERY_NAME_BYTES || d.platform.len() > MAX_RECOVERY_NAME_BYTES
            {
                return Err(bad("a device name is too long"));
            }
        }
        Ok(())
    }
}

/// The domain of a [`RejoinRecord`] signature.
pub const REJOIN_DOMAIN: &[u8] = b"lp/recovery/rejoined/v1\0";

/// Longest source vault id a [`RejoinRecord`] carries (vault ids are 16 bytes today).
pub const MAX_REJOIN_VAULT_BYTES: usize = 64;

/// A source device's statement that it joined the new vault as `new_device`. `sig` is made with
/// the OLD device's signing key over [`REJOIN_DOMAIN`] ‖ new vault id ‖ new device id ‖ source
/// vault id. The old device stays an [`ArchivedDevice`]: [`RejoinRecord::signed_by_old_device`]
/// checks the signature without turning it into a [`DeviceId`], so nothing here can reach a
/// roster, a membership check or pairing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejoinRecord {
    pub old_device: ArchivedDevice,
    /// The source vault's id, as opaque bytes.
    #[serde(with = "serde_bytes")]
    pub source_vault: Vec<u8>,
    /// The device's id in the new vault.
    pub new_device: DeviceId,
    pub sig: Sig64,
}

impl RejoinRecord {
    /// Signs a record with the old device's key `old`.
    pub fn sign(
        old: &SigningKey,
        new_vault: &VaultId,
        new_device: DeviceId,
        source_vault: &[u8],
    ) -> Self {
        let sig = old.sign(
            REJOIN_DOMAIN,
            &Self::message(new_vault, &new_device, source_vault),
        );
        Self {
            old_device: ArchivedDevice::of(&old.device_id()),
            source_vault: source_vault.to_vec(),
            new_device,
            sig,
        }
    }

    fn message(new_vault: &VaultId, new_device: &DeviceId, source_vault: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(16 + 32 + source_vault.len());
        msg.extend_from_slice(new_vault.as_bytes());
        msg.extend_from_slice(new_device.as_bytes());
        msg.extend_from_slice(source_vault);
        msg
    }

    /// Bounds: an old device id of the right length and a short, non-empty source vault id.
    pub fn check(&self) -> Result<()> {
        self.old_device.check()?;
        if self.source_vault.is_empty() || self.source_vault.len() > MAX_REJOIN_VAULT_BYTES {
            return Err(crate::CoreError::Invalid(
                "rejoin record: bad source vault".into(),
            ));
        }
        Ok(())
    }

    /// Whether `sig` is the old device's signature for joining `new_vault` (strict Ed25519,
    /// the old device's archived bytes used as the public key). Display only.
    pub fn signed_by_old_device(&self, new_vault: &VaultId) -> bool {
        self.check().is_ok()
            && crate::crypto::verify_archived(
                self.old_device.as_bytes(),
                REJOIN_DOMAIN,
                &Self::message(new_vault, &self.new_device, &self.source_vault),
                &self.sig,
            )
            .is_ok()
    }
}

/// `s` cut to at most `max` bytes on a character boundary.
pub fn clip_name(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

impl<T: Copy> DataOp<T> {
    /// The op's time; `None` for an unknown variant.
    pub fn time(&self) -> Option<T> {
        match self {
            DataOp::ItemSet { hlc, .. }
            | DataOp::ItemPurge { hlc, .. }
            | DataOp::FolderSet { hlc, .. }
            | DataOp::DeviceMetaSet { hlc, .. }
            | DataOp::VaultRecovered { hlc, .. }
            | DataOp::DeviceRejoined { hlc, .. } => Some(*hlc),
            DataOp::Unknown => None,
        }
    }

    /// The same op with its time converted (for example into [`crate::clock::OpTime`]).
    pub fn map_time<U>(self, f: impl FnOnce(T) -> U) -> DataOp<U> {
        match self {
            DataOp::ItemSet { item, hlc, fields } => DataOp::ItemSet {
                item,
                hlc: f(hlc),
                fields,
            },
            DataOp::ItemPurge { item, hlc } => DataOp::ItemPurge { item, hlc: f(hlc) },
            DataOp::FolderSet { folder, hlc, name } => DataOp::FolderSet {
                folder,
                hlc: f(hlc),
                name,
            },
            DataOp::DeviceMetaSet {
                device,
                hlc,
                name,
                platform,
            } => DataOp::DeviceMetaSet {
                device,
                hlc: f(hlc),
                name,
                platform,
            },
            DataOp::VaultRecovered { hlc, recovery } => DataOp::VaultRecovered {
                hlc: f(hlc),
                recovery,
            },
            DataOp::DeviceRejoined { hlc, rejoin } => DataOp::DeviceRejoined {
                hlc: f(hlc),
                rejoin,
            },
            DataOp::Unknown => DataOp::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FieldSet {
    pub key: String,
    pub value: FieldValue,
    /// The op whose value of this field the editor saw when making this edit.
    /// Two edits with the same base were made concurrently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<OpRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "k", content = "v")]
pub enum FieldValue {
    #[serde(rename = "s")]
    Text(String),
    #[serde(rename = "b")]
    Bool(bool),
    #[serde(rename = "l")]
    List(Vec<String>),
    #[serde(rename = "c")]
    Custom(CustomField),
    /// The field was cleared.
    #[serde(rename = "n")]
    Null,
    #[serde(other)]
    Unknown,
}

impl FieldValue {
    pub fn as_text(&self) -> Option<&str> {
        match self {
            FieldValue::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            FieldValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[String]> {
        match self {
            FieldValue::List(l) => Some(l),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, FieldValue::Null)
    }

    /// Best-effort wipe of secret strings before the value is dropped.
    pub fn wipe(&mut self) {
        match self {
            FieldValue::Text(s) => s.zeroize(),
            FieldValue::List(l) => l.iter_mut().for_each(|s| s.zeroize()),
            FieldValue::Custom(c) => {
                c.label.zeroize();
                c.value.zeroize();
            }
            FieldValue::Bool(_) | FieldValue::Null | FieldValue::Unknown => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomField {
    pub label: String,
    pub value: String,
    #[serde(default)]
    pub hidden: bool,
}

const BIND_DOMAIN: &[u8] = b"lp/bind/v1\0";

/// A device's public keys. `bind_sig` is made with the device's own signing key
/// over its Noise key, so nobody else can pair a device id with another key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeys {
    pub sign_pk: DeviceId,
    pub noise_pk: NoisePublicKey,
    pub bind_sig: Sig64,
}

impl DeviceKeys {
    pub fn new(sk: &SigningKey, vault_id: &VaultId, noise_pk: NoisePublicKey) -> Self {
        let sign_pk = sk.device_id();
        let bind_sig = sk.sign(BIND_DOMAIN, &Self::bind_msg(vault_id, &noise_pk));
        Self {
            sign_pk,
            noise_pk,
            bind_sig,
        }
    }

    pub fn verify_binding(&self, vault_id: &VaultId) -> Result<()> {
        verify(
            &self.sign_pk,
            BIND_DOMAIN,
            &Self::bind_msg(vault_id, &self.noise_pk),
            &self.bind_sig,
        )
    }

    fn bind_msg(vault_id: &VaultId, noise_pk: &NoisePublicKey) -> Vec<u8> {
        let mut msg = Vec::with_capacity(48);
        msg.extend_from_slice(vault_id.as_bytes());
        msg.extend_from_slice(noise_pk.as_bytes());
        msg
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum RosterOp {
    /// First op of the vault creator; the root of trust every member pins.
    #[serde(rename = "genesis")]
    Genesis {
        vault_id: VaultId,
        keys: DeviceKeys,
        created_ms: u64,
    },
    /// Authored by an existing member when it invites a new device.
    #[serde(rename = "add")]
    DeviceAdded { keys: DeviceKeys, added_ms: u64 },
    /// Revokes a device. Roster ops it authored after `cutoff_seq` are void. Format 1 only: in
    /// a format 2 vault it changes no membership (stored and relayed, inert); removal happens by
    /// replacing the vault.
    #[serde(rename = "revoke")]
    DeviceRevoked {
        device: DeviceId,
        cutoff_seq: u64,
        revoked_ms: u64,
    },
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor;
    use crate::crypto::NoiseKeypair;

    #[test]
    fn data_op_round_trips() {
        let op = DataOp::ItemSet {
            item: ItemId::random().unwrap(),
            hlc: Hlc {
                wall_ms: 5,
                counter: 1,
            },
            fields: vec![
                FieldSet {
                    key: keys::PASSWORD.into(),
                    value: FieldValue::Text("hunter2".into()),
                    base: Some(OpRef {
                        author: DeviceId([3; 32]),
                        seq: 9,
                    }),
                },
                FieldSet {
                    key: keys::FAVORITE.into(),
                    value: FieldValue::Bool(true),
                    base: None,
                },
                FieldSet {
                    key: "custom.x".into(),
                    value: FieldValue::Custom(CustomField {
                        label: "PIN".into(),
                        value: "1234".into(),
                        hidden: true,
                    }),
                    base: None,
                },
            ],
        };
        let bytes = cbor::to_vec(&op).unwrap();
        assert_eq!(cbor::from_slice::<DataOp>(&bytes).unwrap(), op);
    }

    #[test]
    fn unknown_variants_decode_as_unknown() {
        #[derive(Serialize)]
        #[serde(tag = "t")]
        enum Future {
            #[serde(rename = "attachment")]
            Attachment { size: u64 },
        }
        let bytes = cbor::to_vec(&Future::Attachment { size: 3 }).unwrap();
        assert_eq!(cbor::from_slice::<DataOp>(&bytes).unwrap(), DataOp::Unknown);
        assert_eq!(
            cbor::from_slice::<RosterOp>(&bytes).unwrap(),
            RosterOp::Unknown
        );
    }

    fn record(devices: usize) -> RecoveryRecord {
        let dev = |i: usize| ArchivedDevice::of(&DeviceId([i as u8; 32]));
        RecoveryRecord {
            source_vault: vec![7; 16],
            source_format: 1,
            source_device: dev(1),
            baseline: (0..devices)
                .map(|i| SnapVersion {
                    device: dev(i),
                    seq: i as u64 + 1,
                })
                .collect(),
            revision: vec![9; 32],
            taken_ms: 1_000,
            source_devices: (0..devices)
                .map(|i| RecoveredDevice {
                    device: dev(i),
                    name: clip_name(&"Long device name ".repeat(8), MAX_RECOVERY_NAME_BYTES),
                    platform: "windows".into(),
                })
                .collect(),
            replay_through: 42,
        }
    }

    #[test]
    fn a_recovery_record_round_trips_only_in_version_2_ops() {
        use crate::clock::LogicalTime;
        use crate::crypto::Key32;
        use crate::op::{create_data_op, create_data_op_v2};
        let (vault, vk, sk) = (
            VaultId::random().unwrap(),
            Key32::random().unwrap(),
            SigningKey::generate().unwrap(),
        );
        let op = DataOp::VaultRecovered {
            hlc: LogicalTime {
                lamport: 5,
                wall_ms: 6,
            },
            recovery: record(3),
        };
        let signed = create_data_op_v2(vault, &vk, &sk, 1, &op).unwrap();
        let back = signed.decode_data(&vk).unwrap();
        match back {
            DataOp::VaultRecovered { recovery, .. } => assert_eq!(recovery, record(3)),
            other => panic!("{other:?}"),
        }
        // Never in a legacy op.
        let legacy = DataOp::VaultRecovered {
            hlc: Hlc::default(),
            recovery: record(3),
        };
        assert!(create_data_op(vault, &vk, &sk, 1, &legacy).is_err());
        // An older build reads it as an unknown op (stored and relayed, ignored).
        #[derive(Deserialize, Debug, PartialEq)]
        #[serde(tag = "t")]
        enum Older {
            #[serde(rename = "item")]
            ItemSet {},
            #[serde(other)]
            Unknown,
        }
        assert_eq!(
            cbor::from_slice::<Older>(&cbor::to_vec(&op).unwrap()).unwrap(),
            Older::Unknown
        );
    }

    #[test]
    fn a_recovery_record_has_a_device_bound_and_fits_one_op() {
        use crate::clock::LogicalTime;
        record(MAX_RECOVERY_DEVICES).check().unwrap();
        assert!(record(MAX_RECOVERY_DEVICES + 1).check().is_err());
        let op = DataOp::VaultRecovered {
            hlc: LogicalTime {
                lamport: u64::MAX,
                wall_ms: u64::MAX,
            },
            recovery: RecoveryRecord {
                replay_through: u64::MAX,
                taken_ms: u64::MAX,
                ..record(MAX_RECOVERY_DEVICES)
            },
        };
        let len = cbor::to_vec(&op).unwrap().len();
        assert!(len <= MAX_DATA_OP_LEN, "{len}");
        let mut bad = record(2);
        bad.revision.pop();
        assert!(bad.check().is_err());
        assert_eq!(clip_name("ééé", 3), "é");
    }

    #[test]
    fn a_recovery_record_never_becomes_a_device_or_member() {
        use crate::clock::LogicalTime;
        use crate::materialize::VaultState;
        let mut state = VaultState::default();
        let me = DeviceId([1; 32]);
        state.apply(
            me,
            3,
            &DataOp::VaultRecovered {
                hlc: LogicalTime {
                    lamport: 9,
                    wall_ms: 1,
                },
                recovery: record(4),
            },
        );
        assert!(state.devices.is_empty());
        assert!(state.items.is_empty());
        assert_eq!(state.recoveries.len(), 1);
        assert_eq!(state.max_lamport(), 9);
        // A legacy op is never read as one.
        let mut legacy = VaultState::default();
        legacy.apply(
            me,
            3,
            &DataOp::VaultRecovered {
                hlc: Hlc::default(),
                recovery: record(4),
            },
        );
        assert!(legacy.recoveries.is_empty());
        state.wipe();
        assert!(state.recoveries.is_empty());
    }

    #[test]
    fn a_rejoin_record_round_trips_only_in_version_2_ops_and_checks_its_signature() {
        use crate::clock::LogicalTime;
        use crate::crypto::Key32;
        use crate::materialize::VaultState;
        use crate::op::{create_data_op, create_data_op_v2};
        let (new_vault, vk) = (VaultId::random().unwrap(), Key32::random().unwrap());
        let old = SigningKey::generate().unwrap();
        let other_old = SigningKey::generate().unwrap();
        let new_sk = SigningKey::generate().unwrap();
        let source = vec![5u8; 16];
        let rejoin = RejoinRecord::sign(&old, &new_vault, new_sk.device_id(), &source);
        assert!(rejoin.signed_by_old_device(&new_vault));
        assert_eq!(rejoin.old_device, ArchivedDevice::of(&old.device_id()));
        // Bound to the new vault, the new device, the source vault and the old device.
        assert!(!rejoin.signed_by_old_device(&VaultId::random().unwrap()));
        let mut moved = rejoin.clone();
        moved.new_device = DeviceId([4; 32]);
        assert!(!moved.signed_by_old_device(&new_vault));
        let mut relabelled = rejoin.clone();
        relabelled.source_vault = vec![6; 16];
        assert!(!relabelled.signed_by_old_device(&new_vault));
        let mut claimed = rejoin.clone();
        claimed.old_device = ArchivedDevice::of(&other_old.device_id());
        assert!(
            !claimed.signed_by_old_device(&new_vault),
            "signed by another old device"
        );
        let mut garbage = rejoin.clone();
        garbage.sig = Sig64([1; 64]);
        assert!(!garbage.signed_by_old_device(&new_vault));

        let op = DataOp::DeviceRejoined {
            hlc: LogicalTime {
                lamport: 7,
                wall_ms: 1,
            },
            rejoin: rejoin.clone(),
        };
        let signed = create_data_op_v2(new_vault, &vk, &new_sk, 1, &op).unwrap();
        match signed.decode_data(&vk).unwrap() {
            DataOp::DeviceRejoined { rejoin: back, .. } => assert_eq!(back, rejoin),
            other => panic!("{other:?}"),
        }
        let legacy = DataOp::DeviceRejoined {
            hlc: Hlc::default(),
            rejoin: rejoin.clone(),
        };
        assert!(create_data_op(new_vault, &vk, &new_sk, 1, &legacy).is_err());
        let mut empty = rejoin.clone();
        empty.source_vault.clear();
        assert!(
            create_data_op_v2(
                new_vault,
                &vk,
                &new_sk,
                1,
                &DataOp::DeviceRejoined {
                    hlc: LogicalTime {
                        lamport: 7,
                        wall_ms: 1
                    },
                    rejoin: empty,
                },
            )
            .is_err()
        );

        // Never a device, a member or an item; a legacy op is never read as one.
        let mut state = VaultState::default();
        state.apply(new_sk.device_id(), 1, &op);
        assert!(state.devices.is_empty() && state.items.is_empty());
        assert_eq!(state.rejoins.len(), 1);
        assert_eq!(state.max_lamport(), 7);
        let mut old_state = VaultState::default();
        old_state.apply(new_sk.device_id(), 1, &legacy);
        assert!(old_state.rejoins.is_empty());
        state.wipe();
        assert!(state.rejoins.is_empty());
    }

    #[test]
    fn device_key_binding_is_checked() {
        let sk = SigningKey::generate().unwrap();
        let vault = VaultId::random().unwrap();
        let noise = NoiseKeypair::generate().unwrap();
        let keys = DeviceKeys::new(&sk, &vault, noise.public());
        keys.verify_binding(&vault).unwrap();
        assert!(keys.verify_binding(&VaultId::random().unwrap()).is_err());
        let mut swapped = keys.clone();
        swapped.noise_pk = NoiseKeypair::generate().unwrap().public();
        assert!(swapped.verify_binding(&vault).is_err());
    }
}
