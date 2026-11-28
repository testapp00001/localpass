use super::*;
use crate::hlc::Hlc;
use crate::model::CustomField;

fn dev(n: u8) -> DeviceId {
    DeviceId([n; 32])
}

fn r(author: u8, seq: u64) -> Option<OpRef> {
    Some(OpRef {
        author: dev(author),
        seq,
    })
}

fn text(v: &str) -> FieldValue {
    FieldValue::Text(v.into())
}

fn legacy_set(item: ItemId, wall: u64, fields: Vec<(&str, FieldValue, Option<OpRef>)>) -> DataOp {
    DataOp::ItemSet {
        item,
        hlc: Hlc {
            wall_ms: wall,
            counter: 0,
        },
        fields: fields
            .into_iter()
            .map(|(k, value, base)| FieldSet {
                key: k.into(),
                value,
                base,
            })
            .collect(),
    }
}

fn lt(lamport: u64) -> LogicalTime {
    LogicalTime {
        lamport,
        wall_ms: 1_000 + lamport,
    }
}

/// A legacy state with history, a concurrent conflict, trash, a purge, a custom field and
/// folders (one deleted).
fn legacy_state() -> (VaultState, ItemId, ItemId) {
    let a = ItemId(uuid::Uuid::from_u128(1));
    let b = ItemId(uuid::Uuid::from_u128(2));
    let gone = ItemId(uuid::Uuid::from_u128(3));
    let mut s = VaultState::default();
    s.apply(
        dev(1),
        1,
        &legacy_set(
            a,
            10,
            vec![
                (keys::TITLE, text("Mail"), None),
                (keys::PASSWORD, text("pw-1"), None),
                (
                    "custom.pin",
                    FieldValue::Custom(CustomField {
                        label: "PIN".into(),
                        value: "1234".into(),
                        hidden: true,
                    }),
                    None,
                ),
            ],
        ),
    );
    s.apply(
        dev(1),
        2,
        &legacy_set(a, 20, vec![(keys::PASSWORD, text("pw-2"), r(1, 1))]),
    );
    // Two devices change the password concurrently (same base).
    s.apply(
        dev(1),
        3,
        &legacy_set(a, 30, vec![(keys::PASSWORD, text("home"), r(1, 2))]),
    );
    s.apply(
        dev(2),
        1,
        &legacy_set(a, 31, vec![(keys::PASSWORD, text("work"), r(1, 2))]),
    );
    s.apply(
        dev(2),
        2,
        &legacy_set(
            b,
            40,
            vec![
                (keys::TITLE, text("Old"), None),
                (keys::TRASHED, FieldValue::Bool(true), None),
            ],
        ),
    );
    s.apply(
        dev(1),
        4,
        &legacy_set(gone, 41, vec![(keys::TITLE, text("Gone"), None)]),
    );
    s.apply(
        dev(1),
        5,
        &DataOp::ItemPurge {
            item: gone,
            hlc: Hlc {
                wall_ms: 50,
                counter: 0,
            },
        },
    );
    let (kept, deleted) = (
        FolderId(uuid::Uuid::from_u128(10)),
        FolderId(uuid::Uuid::from_u128(11)),
    );
    for (seq, folder, wall, name) in [
        (6, kept, 60, Some("Work")),
        (7, deleted, 61, Some("Temp")),
        (8, deleted, 62, None),
    ] {
        s.apply(
            dev(1),
            seq,
            &DataOp::FolderSet {
                folder,
                hlc: Hlc {
                    wall_ms: wall,
                    counter: 0,
                },
                name: name.map(str::to_string),
            },
        );
    }
    s.apply(
        dev(2),
        3,
        &DataOp::DeviceMetaSet {
            device: dev(2),
            hlc: Hlc {
                wall_ms: 70,
                counter: 0,
            },
            name: "Laptop".into(),
            platform: "windows".into(),
        },
    );
    (s, a, b)
}

fn source(format: u32) -> SnapshotSource {
    let vv = BTreeMap::from([(dev(1), 8), (dev(2), 3)]);
    SnapshotSource::new(VaultId([9; 16]), format, &vv, 1_000_000).unwrap()
}

fn snap(state: &VaultState, format: u32) -> VaultSnapshot {
    VaultSnapshot::capture(
        state,
        source(format),
        Provenance::default(),
        &BTreeSet::new(),
        0,
    )
}

type NormField = Vec<(FieldValue, Option<Option<usize>>)>;
type NormItem = (ItemId, Vec<(String, NormField)>);

/// Everything but stamps and op refs: per field, each value in order with its base as the
/// position of the value it names in the same field (`Some(None)` = outside the field).
fn normal(state: &VaultState) -> (Vec<NormItem>, Vec<String>) {
    let items = state
        .items
        .values()
        .map(|it| {
            let fields = it
                .fields
                .iter()
                .map(|(k, entries)| {
                    let norm = entries
                        .iter()
                        .map(|e| {
                            let base = e
                                .base
                                .map(|b| entries.iter().position(|x| x.stamp.op_ref() == b));
                            (e.value.clone(), base)
                        })
                        .collect();
                    (k.clone(), norm)
                })
                .collect();
            (it.id, fields)
        })
        .collect();
    let mut rest: Vec<String> = state
        .folders
        .iter()
        .map(|(id, f)| format!("folder {id} {:?}", f.name))
        .collect();
    rest.extend(state.purged.keys().map(|id| format!("purged {id}")));
    (items, rest)
}

fn replay_into(snapshot: &VaultSnapshot, target: &mut VaultState, me: u8, first_lamport: u64) {
    let plan = plan_replay(snapshot, &ReplayTarget::of(target)).unwrap();
    let first_seq = 1;
    let ops = plan.build(dev(me), first_seq, first_lamport).unwrap();
    for (i, op) in ops.iter().enumerate() {
        target.apply(dev(me), first_seq + i as u64, op);
    }
}

#[test]
fn capture_keeps_every_value_in_order_and_encodes_deterministically() {
    let (state, a, b) = legacy_state();
    let s = snap(&state, 1);
    let item = s.items.iter().find(|i| i.id == a).unwrap();
    let pw = item
        .fields
        .iter()
        .find(|f| f.key == keys::PASSWORD)
        .unwrap();
    let values: Vec<_> = pw.entries.iter().map(|e| e.value.clone()).collect();
    assert_eq!(
        values,
        vec![text("pw-1"), text("pw-2"), text("home"), text("work")]
    );
    assert_eq!(
        pw.entries.iter().map(|e| e.current).collect::<Vec<_>>(),
        vec![false, false, false, true]
    );
    assert!(s.items.iter().any(|i| i.id == b && i.trashed()));
    assert_eq!(s.purged.len(), 1);
    assert_eq!(s.folders.len(), 2);
    assert!(s.folders.iter().any(|f| f.name.is_none()));

    let bytes = s.encode().unwrap();
    assert_eq!(
        &s.encode().unwrap()[..],
        &bytes[..],
        "same state, same bytes"
    );
    let back = VaultSnapshot::decode(&bytes).unwrap();
    assert_eq!(back, s);
    assert_eq!(&back.encode().unwrap()[..], &bytes[..]);
}

#[test]
fn another_snapshot_version_is_refused_by_name() {
    let (state, ..) = legacy_state();
    let mut s = snap(&state, 1);
    s.snapshot_version = 2;
    let bytes = cbor::to_vec(&s).unwrap();
    let err = VaultSnapshot::decode(&bytes).unwrap_err().to_string();
    assert!(err.contains("newer LocalPass"), "{err}");
    assert!(s.encode().is_err());
}

#[test]
fn garbage_and_oversized_input_is_refused() {
    assert!(VaultSnapshot::decode(b"").is_err());
    assert!(VaultSnapshot::decode(b"\xff\x00garbage").is_err());
    assert!(VaultSnapshot::decode(&cbor::to_vec(&"text").unwrap()).is_err());
    // A map with the right version but nothing else.
    #[derive(Serialize)]
    struct OnlyVersion {
        v: u32,
    }
    assert!(VaultSnapshot::decode(&cbor::to_vec(&OnlyVersion { v: 1 }).unwrap()).is_err());
    let huge = vec![0u8; MAX_SNAPSHOT_BYTES + 1];
    let err = VaultSnapshot::decode(&huge).unwrap_err().to_string();
    assert!(err.contains("too large"), "{err}");
}

#[test]
fn bounds_and_invariants_are_checked() {
    let (state, ..) = legacy_state();
    let good = snap(&state, 1);
    good.validate().unwrap();
    let rejected = |change: &dyn Fn(&mut VaultSnapshot)| {
        let mut s = good.clone();
        change(&mut s);
        assert!(s.validate().is_err());
        // Encoded anyway (bypassing `encode`), decoding refuses it too.
        let bytes = cbor::to_vec(&s).unwrap();
        assert!(VaultSnapshot::decode(&bytes).is_err());
    };
    // Values out of order, current flag on the wrong value, a time of another format.
    rejected(&|s| s.items[0].fields[1].entries.swap(0, 1));
    rejected(&|s| s.items[0].fields[1].entries[0].current = true);
    rejected(&|s| {
        s.items[0].fields[0].entries[0].stamp.time = SnapTime::Logical {
            lamport: 1,
            wall_ms: 0,
        }
    });
    rejected(&|s| s.source.format = 2);
    // Bad lengths and repeats.
    rejected(&|s| s.items[0].fields[0].entries[0].stamp.author = ArchivedDevice(vec![1; 5]));
    rejected(&|s| {
        let dup = s.items[0].clone();
        s.items.push(dup)
    });
    rejected(&|s| s.items[0].fields[0].entries.clear());
    rejected(&|s| s.items[0].fields[0].key = "k".repeat(MAX_KEY_BYTES + 1));
    rejected(&|s| s.items[0].fields[0].entries[0].value = text(&"x".repeat(MAX_VALUE_BYTES + 1)));
    rejected(&|s| s.folders[0].name = Some("n".repeat(MAX_NAME_BYTES + 1)));
    rejected(&|s| {
        let id = s.items[0].id;
        let stamp = s.purged[0].stamp.clone();
        s.purged.push(SnapPurge { id, stamp });
        s.purged.sort_by_key(|p| p.id);
    });
    // The revision must match the version vector.
    rejected(&|s| s.source.version_vector[0].seq += 1);
    rejected(&|s| {
        s.provenance.devices.push(DeviceProvenance {
            device: ArchivedDevice(vec![0; 31]),
            name: String::new(),
            platform: String::new(),
            stamp: s.items[0].fields[0].entries[0].stamp.clone(),
        })
    });
    // Too many values in one field.
    rejected(&|s| {
        let e = s.items[0].fields[0].entries[0].clone();
        s.items[0].fields[0].entries = (0..=MAX_ENTRIES_PER_FIELD as u64)
            .map(|i| SnapEntry {
                stamp: SnapStamp {
                    time: SnapTime::Legacy {
                        wall_ms: i,
                        counter: 0,
                    },
                    ..e.stamp.clone()
                },
                current: i == MAX_ENTRIES_PER_FIELD as u64,
                ..e.clone()
            })
            .collect();
    });
}

#[test]
fn sealed_snapshot_opens_only_with_its_key_and_untouched() {
    let (state, ..) = legacy_state();
    let s = snap(&state, 1);
    let key = Key32::random().unwrap();
    let sealed = seal(&s, &key).unwrap();
    assert!(sealed.starts_with(b"LPSNAPSH\x01"));
    assert_eq!(open(&sealed, &key).unwrap(), s);
    assert!(open(&sealed, &Key32::random().unwrap()).is_err());
    for at in [0, 8, 9, 20, sealed.len() / 2, sealed.len() - 1] {
        let mut t = sealed.clone();
        t[at] ^= 1;
        assert!(open(&t, &key).is_err(), "change at byte {at} accepted");
    }
    assert!(open(&sealed[..sealed.len() - 1], &key).is_err());
    let mut newer = sealed.clone();
    newer[8] = 2;
    assert!(
        open(&newer, &key)
            .unwrap_err()
            .to_string()
            .contains("newer")
    );
    // A backup-shaped or other ciphertext under the same key is not a snapshot.
    let other = crypto::seal(&key, b"", &s.encode().unwrap()).unwrap();
    assert!(open(&other, &key).is_err());
}

#[test]
fn replay_restores_order_history_conflicts_and_tombstones() {
    let (state, a, _) = legacy_state();
    let s = snap(&state, 1);
    let mut target = VaultState::default();
    replay_into(&s, &mut target, 7, 5);
    assert_eq!(normal(&target), normal(&state));
    let (src, dst) = (&state.items[&a], &target.items[&a]);
    assert_eq!(dst.text(keys::PASSWORD), Some("work"));
    let alts = |i: &crate::materialize::ItemState| -> Vec<FieldValue> {
        i.conflicts(keys::PASSWORD)
            .into_iter()
            .map(|e| e.value.clone())
            .collect()
    };
    assert_eq!(alts(dst), alts(src));
    assert_eq!(alts(dst), vec![text("home")]);
    // Every restored value is the restoring device's, in format 2.
    for it in target.items.values() {
        for e in it.fields.values().flatten() {
            assert_eq!(e.stamp.author, dev(7));
            assert!(matches!(e.stamp.time, OpTime::Logical(_)));
        }
    }
    // The purged id stays purged: a later edit of it is ignored.
    let gone = ItemId(uuid::Uuid::from_u128(3));
    target.apply(
        dev(7),
        100,
        &DataOp::ItemSet {
            item: gone,
            hlc: lt(1_000),
            fields: vec![],
        },
    );
    assert!(!target.items.contains_key(&gone));
    // Snapshotting the restored state and replaying again gives the same content.
    let again = VaultSnapshot::capture(
        &target,
        SnapshotSource::new(VaultId([1; 16]), 2, &BTreeMap::new(), 0).unwrap(),
        Provenance::default(),
        &BTreeSet::new(),
        0,
    );
    again.validate().unwrap();
    let mut third = VaultState::default();
    replay_into(&again, &mut third, 8, 1);
    assert_eq!(normal(&third), normal(&state));
}

#[test]
fn replay_skips_ids_the_target_has_and_keeps_its_tombstones() {
    let (state, a, b) = legacy_state();
    let s = snap(&state, 1);
    let mut target = VaultState::default();
    let gone = ItemId(uuid::Uuid::from_u128(3));
    // The target already has item `a` (its own content), and purged `b`.
    target.apply(
        dev(7),
        1,
        &DataOp::ItemSet {
            item: a,
            hlc: lt(1),
            fields: vec![FieldSet {
                key: keys::TITLE.into(),
                value: text("Mine"),
                base: None,
            }],
        },
    );
    target.apply(
        dev(7),
        2,
        &DataOp::ItemPurge {
            item: b,
            hlc: lt(2),
        },
    );
    // ... and has `gone` live (the source's purge must not delete it).
    target.apply(
        dev(7),
        3,
        &DataOp::ItemSet {
            item: gone,
            hlc: lt(3),
            fields: vec![],
        },
    );
    let plan = plan_replay(&s, &ReplayTarget::of(&target)).unwrap();
    assert_eq!(plan.report.skipped_items, vec![a]);
    assert_eq!(plan.report.skipped_purged_items, vec![b]);
    assert_eq!(plan.report.skipped_purges, vec![gone]);
    assert_eq!(plan.report.items, 0);
    assert_eq!(plan.report.folders, 2);
    let ops = plan.build(dev(7), 4, 4).unwrap();
    for (i, op) in ops.iter().enumerate() {
        target.apply(dev(7), 4 + i as u64, op);
    }
    assert_eq!(target.items[&a].text(keys::TITLE), Some("Mine"));
    assert!(target.items.contains_key(&gone));
    assert!(!target.items.contains_key(&b));
    assert_eq!(target.folders.len(), 2);
}

#[test]
fn replay_splits_values_that_no_longer_fit_one_op_and_keeps_bases() {
    let item = ItemId(uuid::Uuid::from_u128(5));
    let big = |c: char| text(&c.to_string().repeat(30_000));
    let mut state = VaultState::default();
    state.apply(
        dev(1),
        1,
        &DataOp::ItemSet {
            item,
            hlc: lt(1),
            fields: vec![
                FieldSet {
                    key: "custom.a".into(),
                    value: big('a'),
                    base: None,
                },
                FieldSet {
                    key: "custom.b".into(),
                    value: big('b'),
                    base: None,
                },
            ],
        },
    );
    // A small later op whose bases name the first one.
    state.apply(
        dev(1),
        2,
        &DataOp::ItemSet {
            item,
            hlc: lt(2),
            fields: vec![
                FieldSet {
                    key: "custom.a".into(),
                    value: text("a2"),
                    base: r(1, 1),
                },
                FieldSet {
                    key: "custom.b".into(),
                    value: text("b2"),
                    base: r(1, 1),
                },
            ],
        },
    );
    let s = snap_logical(&state);
    let plan = plan_replay(&s, &ReplayTarget::default()).unwrap();
    assert_eq!(
        plan.report.ops, 3,
        "the 60 KB of values are split over two ops"
    );
    let ops = plan.build(dev(7), 1, 1).unwrap();
    for op in &ops {
        assert!(cbor::to_vec(op).unwrap().len() <= MAX_DATA_OP_LEN);
    }
    let mut target = VaultState::default();
    for (i, op) in ops.iter().enumerate() {
        target.apply(dev(7), 1 + i as u64, op);
    }
    assert_eq!(normal(&target), normal(&state));
}

fn snap_logical(state: &VaultState) -> VaultSnapshot {
    let s = VaultSnapshot::capture(
        state,
        SnapshotSource::new(VaultId([2; 16]), 2, &BTreeMap::new(), 0).unwrap(),
        Provenance::default(),
        &BTreeSet::new(),
        0,
    );
    s.validate().unwrap();
    s
}

#[test]
fn bases_outside_the_snapshot_are_dropped_and_counted() {
    let item = ItemId(uuid::Uuid::from_u128(6));
    let mut state = VaultState::default();
    state.apply(
        dev(1),
        1,
        &DataOp::ItemSet {
            item,
            hlc: lt(5),
            fields: vec![FieldSet {
                key: keys::NOTES.into(),
                value: text("n"),
                base: r(4, 99),
            }],
        },
    );
    let plan = plan_replay(&snap_logical(&state), &ReplayTarget::default()).unwrap();
    assert_eq!(plan.report.unresolved_bases, 1);
    let ops = plan.build(dev(7), 1, 1).unwrap();
    let DataOp::ItemSet { fields, .. } = &ops[0] else {
        panic!("expected an item op")
    };
    assert_eq!(fields[0].base, None);
}

#[test]
fn replay_refuses_to_run_past_the_clock() {
    let (state, ..) = legacy_state();
    let plan = plan_replay(&snap(&state, 1), &ReplayTarget::default()).unwrap();
    assert!(plan.len() > 2);
    assert!(matches!(
        plan.build(dev(7), 1, MAX_LAMPORT - 1),
        Err(CoreError::ClockExhausted)
    ));
    assert!(matches!(
        plan.build(dev(7), 1, 0),
        Err(CoreError::ClockExhausted)
    ));
    assert!(plan.build(dev(7), 0, 1).is_err());
}

#[test]
fn provenance_is_data_only() {
    let (state, ..) = legacy_state();
    let records = vec![RosterRecord {
        author: dev(1),
        seq: 1,
        op: RosterOp::DeviceRevoked {
            device: dev(2),
            cutoff_seq: 3,
            revoked_ms: 9,
        },
    }];
    let p = Provenance::capture(&state.devices, &records, &genesis_only_view());
    assert_eq!(p.devices.len(), 1);
    assert_eq!(p.devices[0].name, "Laptop");
    assert_eq!(p.members.len(), 1);
    assert!(p.members[0].genesis);
    assert_eq!(
        p.roster[0].event,
        RosterEvent::Revoked {
            device: ArchivedDevice::of(&dev(2)),
            cutoff_seq: 3,
            revoked_ms: 9,
        }
    );
    let s = VaultSnapshot::capture(&state, source(1), p, &BTreeSet::new(), 0);
    let back = VaultSnapshot::decode(&s.encode().unwrap()).unwrap();
    assert_eq!(back.provenance, s.provenance);
}

/// A format 2 roster with only its genesis device.
fn genesis_only_view() -> RosterView {
    use crate::crypto::{NoiseKeypair, SigningKey};
    let sk = SigningKey::generate().unwrap();
    let vault = VaultId([9; 16]);
    let keys =
        crate::model::DeviceKeys::new(&sk, &vault, NoiseKeypair::generate().unwrap().public());
    RosterView::compute_for(
        crate::op::OpVersion::V2,
        vault,
        sk.device_id(),
        &[RosterRecord {
            author: sk.device_id(),
            seq: 1,
            op: RosterOp::Genesis {
                vault_id: vault,
                keys,
                created_ms: 0,
            },
        }],
    )
    .unwrap()
}
