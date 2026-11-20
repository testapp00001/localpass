//! Format 2 ordering (Phase 9.2): last-writer-wins by Lamport counter, then author, then seq.
//! Wall time is carried for display only. Includes the format 2 counterpart of the B-1
//! demonstration in `legacy_future_timestamp.rs` (which stays ignored as legacy documentation).

use lp_core::CoreError;
use lp_core::clock::{LamportClock, LogicalTime, MAX_LAMPORT, OpTime};
use lp_core::hlc::Hlc;
use lp_core::ids::{DeviceId, ItemId, OpRef};
use lp_core::materialize::{FutureDated, Stamp, VaultState, future_dated_entries};
use lp_core::model::{DataOp, FieldSet, FieldValue, keys};
use proptest::prelude::*;

const NOW: u64 = 1_800_000_000_000;
const YEAR_MS: u64 = 365 * 24 * 60 * 60 * 1000;

fn dev(n: u8) -> DeviceId {
    DeviceId([n; 32])
}

fn at(lamport: u64, wall_ms: u64) -> LogicalTime {
    LogicalTime { lamport, wall_ms }
}

fn set(item: ItemId, time: LogicalTime, key: &str, value: &str) -> DataOp<LogicalTime> {
    DataOp::ItemSet {
        item,
        hlc: time,
        fields: vec![FieldSet {
            key: key.into(),
            value: FieldValue::Text(value.into()),
            base: None,
        }],
    }
}

fn password(state: &VaultState, item: ItemId) -> Option<&str> {
    state.items.get(&item).and_then(|i| i.text(keys::PASSWORD))
}

/// B-1, format 2: a device with a clock a year ahead saves a password; another device sees it
/// and the user changes the password there with a correct clock. The later edit wins, in
/// either apply order, and the far-future value stays in the history.
#[test]
fn v2_a_later_edit_with_a_correct_clock_wins_over_a_far_future_wall_time() {
    let item = ItemId(uuid::Uuid::from_u128(1));
    let (wrong_clock_device, good_device) = (dev(1), dev(2));
    let ahead = at(1, NOW + YEAR_MS);
    let old = set(item, ahead, keys::PASSWORD, "old");

    // The good device observes the op, then writes.
    let mut clock = LamportClock::default();
    clock.observe(ahead.lamport);
    let later = clock.tick(NOW + 60_000).unwrap();
    assert!(later.wall_ms < ahead.wall_ms);
    let new = set(item, later, keys::PASSWORD, "new");

    for order in [
        [(&old, wrong_clock_device), (&new, good_device)],
        [(&new, good_device), (&old, wrong_clock_device)],
    ] {
        let mut state = VaultState::default();
        for (op, author) in order {
            state.apply(author, 1, op);
        }
        assert_eq!(password(&state, item), Some("new"));
        let history: Vec<_> = state.items[&item]
            .history(keys::PASSWORD)
            .map(|e| e.value.clone())
            .collect();
        assert_eq!(history, vec![FieldValue::Text("old".into())]);
        // Format 2 wall times are never reported as suspicious: they order nothing.
        assert!(future_dated_entries(&state, NOW).is_empty());
    }
}

#[test]
fn equal_lamports_tie_break_by_author_then_seq() {
    let item = ItemId(uuid::Uuid::from_u128(2));
    let mut s = VaultState::default();
    // Same Lamport value; wall times deliberately in the opposite order.
    s.apply(dev(2), 1, &set(item, at(5, 1), keys::PASSWORD, "author 2"));
    s.apply(
        dev(1),
        9,
        &set(item, at(5, 999), keys::PASSWORD, "author 1"),
    );
    assert_eq!(password(&s, item), Some("author 2"));
    s.apply(
        dev(2),
        3,
        &set(item, at(5, 0), keys::PASSWORD, "author 2 seq 3"),
    );
    assert_eq!(password(&s, item), Some("author 2 seq 3"));
    // A higher Lamport value beats any author.
    s.apply(dev(1), 10, &set(item, at(6, 0), keys::PASSWORD, "higher"));
    assert_eq!(password(&s, item), Some("higher"));

    let stamp = |author: u8, seq, lamport, wall| Stamp {
        time: OpTime::Logical(at(lamport, wall)),
        author: dev(author),
        seq,
    };
    assert!(stamp(1, 9, 5, 999) < stamp(2, 1, 5, 1));
    assert!(stamp(2, 1, 5, 1) < stamp(2, 3, 5, 0));
    assert!(stamp(9, 9, 5, u64::MAX) < stamp(0, 1, 6, 0));
}

#[test]
fn out_of_range_lamports_are_ignored_and_listed() {
    let item = ItemId(uuid::Uuid::from_u128(3));
    let mut s = VaultState::default();
    s.apply(dev(1), 1, &set(item, at(3, NOW), keys::PASSWORD, "kept"));
    for (seq, lamport) in [(1u64, 0u64), (2, MAX_LAMPORT + 1), (3, u64::MAX)] {
        s.apply(
            dev(2),
            seq,
            &set(item, at(lamport, NOW), keys::PASSWORD, "hostile"),
        );
        s.apply(
            dev(2),
            seq,
            &set(item, at(lamport, NOW), keys::PASSWORD, "hostile"),
        );
    }
    s.apply(
        dev(2),
        4,
        &DataOp::ItemPurge {
            item,
            hlc: at(0, NOW),
        },
    );
    assert_eq!(password(&s, item), Some("kept"));
    assert_eq!(s.items[&item].history(keys::PASSWORD).count(), 0);
    assert!(s.purged.is_empty());
    assert_eq!(s.out_of_range.len(), 4);
    assert!(s.out_of_range.contains(&OpRef {
        author: dev(2),
        seq: 2
    }));
    assert_eq!(s.max_lamport(), 3);
    // MAX_LAMPORT itself is in range.
    s.apply(
        dev(3),
        1,
        &set(item, at(MAX_LAMPORT, NOW), keys::PASSWORD, "max"),
    );
    assert_eq!(password(&s, item), Some("max"));
    assert_eq!(s.max_lamport(), MAX_LAMPORT);
}

#[test]
fn the_clock_refuses_to_run_out_instead_of_wrapping() {
    let mut c = LamportClock::new(MAX_LAMPORT);
    assert!(matches!(c.tick(NOW), Err(CoreError::ClockExhausted)));
    // Observing out-of-range values from others cannot push a device to exhaustion.
    let mut c = LamportClock::new(10);
    c.observe(u64::MAX);
    c.observe(MAX_LAMPORT + 1);
    assert_eq!(c.tick(NOW).unwrap().lamport, 11);
}

/// The legacy migration reader's review list: values more than 24 h ahead of now, current or
/// not, with item, field and op. Nothing is changed.
#[test]
fn legacy_reader_flags_far_future_values_for_review() {
    let item = ItemId(uuid::Uuid::from_u128(4));
    let other = ItemId(uuid::Uuid::from_u128(5));
    let legacy = |wall_ms, key: &str, v: &str, i| DataOp::ItemSet {
        item: i,
        hlc: Hlc {
            wall_ms,
            counter: 0,
        },
        fields: vec![FieldSet {
            key: key.into(),
            value: FieldValue::Text(v.into()),
            base: None,
        }],
    };
    let day = 24 * 60 * 60 * 1000;
    let mut s = VaultState::default();
    s.apply(
        dev(1),
        1,
        &legacy(NOW + YEAR_MS, keys::PASSWORD, "ahead", item),
    );
    s.apply(
        dev(2),
        1,
        &legacy(NOW + 60_000, keys::PASSWORD, "later edit", item),
    );
    s.apply(
        dev(2),
        2,
        &legacy(NOW + day, keys::TITLE, "exactly 24 h", item),
    );
    s.apply(
        dev(3),
        1,
        &legacy(NOW + day + 1, keys::USERNAME, "just over", other),
    );
    let flagged = future_dated_entries(&s, NOW);
    let mut expected = vec![
        FutureDated {
            item,
            field: keys::PASSWORD.into(),
            op: OpRef {
                author: dev(1),
                seq: 1,
            },
            wall_ms: NOW + YEAR_MS,
            current: true,
        },
        FutureDated {
            item: other,
            field: keys::USERNAME.into(),
            op: OpRef {
                author: dev(3),
                seq: 1,
            },
            wall_ms: NOW + day + 1,
            current: true,
        },
    ];
    expected.sort_by(|a, b| (a.item, &a.field, a.op).cmp(&(b.item, &b.field, b.op)));
    assert_eq!(flagged, expected);
    // Legacy ordering is unchanged: the far-future value is still the selected one, and the
    // later edit is kept as an alternative.
    assert_eq!(password(&s, item), Some("ahead"));
    assert_eq!(s.items[&item].history(keys::PASSWORD).count(), 1);
    // With a clock that has caught up, nothing is flagged.
    assert!(future_dated_entries(&s, NOW + 2 * YEAR_MS).is_empty());
}

type Snapshot = Vec<(ItemId, Vec<(String, Vec<(Stamp, FieldValue)>)>)>;

fn snapshot(s: &VaultState) -> (Snapshot, Vec<ItemId>, Vec<OpRef>) {
    let items = s
        .items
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
        .collect();
    (
        items,
        s.purged.keys().copied().collect(),
        s.out_of_range.iter().copied().collect(),
    )
}

/// (author, lamport, wall, item index, key index, value, purge)
fn arb_ops() -> impl Strategy<Value = Vec<(u8, u64, u64, usize, usize, String, bool)>> {
    proptest::collection::vec(
        (
            0u8..3,
            prop_oneof![
                8 => 1u64..12,
                1 => Just(0u64),
                1 => Just(MAX_LAMPORT + 1),
                1 => Just(MAX_LAMPORT),
            ],
            any::<u64>(),
            0usize..3,
            0usize..3,
            "[a-c]{1,2}",
            proptest::bool::weighted(0.1),
        ),
        1..40,
    )
}

fn numbered(
    ops: Vec<(u8, u64, u64, usize, usize, String, bool)>,
) -> Vec<(DeviceId, u64, DataOp<LogicalTime>)> {
    let items: Vec<ItemId> = (0..3).map(|i| ItemId(uuid::Uuid::from_u128(i))).collect();
    let mut next = [0u64; 3];
    ops.into_iter()
        .map(|(a, lamport, wall, idx, key_idx, value, purge)| {
            next[a as usize] += 1;
            let time = at(lamport, wall);
            let op = if purge {
                DataOp::ItemPurge {
                    item: items[idx],
                    hlc: time,
                }
            } else {
                let key = [keys::TITLE, keys::PASSWORD, keys::USERNAME][key_idx];
                set(items[idx], time, key, &value)
            };
            (dev(a), next[a as usize], op)
        })
        .collect()
}

fn shuffle<T>(v: &mut [T], seed: u64) {
    let mut x = seed | 1;
    for i in (1..v.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.swap(i, (x % (i as u64 + 1)) as usize);
    }
}

proptest! {
    /// Any apply order, with duplicates, gives the same state (values, history, purges and the
    /// out-of-range list).
    #[test]
    fn v2_apply_order_and_duplicates_do_not_matter(ops in arb_ops(), seed in any::<u64>()) {
        let ops = numbered(ops);
        let mut forward = VaultState::default();
        for (a, s, op) in &ops { forward.apply(*a, *s, op); }
        let mut shuffled = ops.clone();
        shuffle(&mut shuffled, seed);
        let mut other = VaultState::default();
        for (a, s, op) in &shuffled { other.apply(*a, *s, op); }
        for (a, s, op) in shuffled.iter().rev() { other.apply(*a, *s, op); }
        prop_assert_eq!(snapshot(&forward), snapshot(&other));
    }

    /// A local write made after observing any set of ops sorts after all of them, so it becomes
    /// the current value whatever the wall clocks say.
    #[test]
    fn v2_a_write_after_observing_sorts_after_everything_observed(
        ops in arb_ops(),
        start in 0u64..20,
        wall in any::<u64>(),
    ) {
        let ops = numbered(ops);
        let item = ItemId(uuid::Uuid::from_u128(1));
        let mut clock = LamportClock::new(start);
        let mut state = VaultState::default();
        for (a, s, op) in &ops {
            if let Some(t) = op.time() { clock.observe(t.lamport); }
            state.apply(*a, *s, op);
        }
        if clock.last() == MAX_LAMPORT {
            // Only an op at exactly the limit gets here; the next write refuses explicitly.
            prop_assert!(matches!(clock.tick(wall), Err(CoreError::ClockExhausted)));
            return Ok(());
        }
        let time = clock.tick(wall).unwrap();
        let me = dev(200);
        let mine = Stamp { time: OpTime::Logical(time), author: me, seq: 1 };
        for (a, s, op) in &ops {
            let t = op.time().unwrap();
            if t.in_range() {
                let theirs = Stamp { time: OpTime::Logical(t), author: *a, seq: *s };
                prop_assert!(mine > theirs);
            }
        }
        if !state.purged.contains_key(&item) {
            state.apply(me, 1, &set(item, time, keys::PASSWORD, "mine"));
            prop_assert_eq!(password(&state, item), Some("mine"));
        }
    }
}
