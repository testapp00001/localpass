//! Op times and the clocks that make them (Phase 9.2).
//!
//! Format 1 (legacy) stamps every data op with a hybrid logical clock ([`Hlc`]) and orders
//! last-writer-wins registers by it, so a device whose clock runs far ahead wins for good (audit
//! finding B-1). Format 2 stamps data ops with a [`LogicalTime`]: a Lamport counter, which alone
//! decides the order (ties broken by author, then sequence number), plus the author's wall time,
//! which is only shown and used for skew warnings.
//!
//! One vault never mixes the two: the op's header version says which one its body carries.

use serde::{Deserialize, Serialize, Serializer};

use crate::hlc::{Hlc, HlcClock};
use crate::op::OpVersion;
use crate::{CoreError, Result};

/// Highest Lamport value a format 2 op may carry. Every device ignores an op above it (or at
/// 0), deterministically, so a broken counter near `u64::MAX` cannot use up everybody's clock.
/// Honest devices only ever advance by one per op they write, so 2^62 is never reached in
/// practice. Known limit: a deliberately hostile *member* could write one op at exactly this
/// value, after which every device that observes it gets [`CoreError::ClockExhausted`] on its
/// next write; like any other hostile write by a member, the remedy is replacing the vault.
pub const MAX_LAMPORT: u64 = 1 << 62;

/// The time of a format 2 data op.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LogicalTime {
    /// Orders the op: higher wins. 1..=[`MAX_LAMPORT`].
    #[serde(rename = "l")]
    pub lamport: u64,
    /// The author's wall clock when it wrote the op: for display and skew warnings only.
    #[serde(rename = "w")]
    pub wall_ms: u64,
}

impl LogicalTime {
    /// Whether the materializer applies an op with this time (see [`MAX_LAMPORT`]).
    pub fn in_range(&self) -> bool {
        (1..=MAX_LAMPORT).contains(&self.lamport)
    }
}

/// A data op's time in either format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpTime {
    /// Format 1: ordered by wall time and counter.
    Legacy(Hlc),
    /// Format 2: ordered by the Lamport counter.
    Logical(LogicalTime),
}

impl OpTime {
    /// The author's wall time (display only in format 2).
    pub fn wall_ms(&self) -> u64 {
        match self {
            OpTime::Legacy(h) => h.wall_ms,
            OpTime::Logical(l) => l.wall_ms,
        }
    }

    /// The op version whose bodies carry this kind of time.
    pub fn version(&self) -> OpVersion {
        match self {
            OpTime::Legacy(_) => OpVersion::V1,
            OpTime::Logical(_) => OpVersion::V2,
        }
    }

    /// What last-writer-wins compares before author and sequence number. Wall time takes no
    /// part in it for format 2.
    pub(crate) fn order_key(&self) -> (u8, u64, u32) {
        match self {
            OpTime::Legacy(h) => (0, h.wall_ms, h.counter),
            OpTime::Logical(l) => (1, l.lamport, 0),
        }
    }
}

impl From<Hlc> for OpTime {
    fn from(h: Hlc) -> Self {
        OpTime::Legacy(h)
    }
}

impl From<LogicalTime> for OpTime {
    fn from(l: LogicalTime) -> Self {
        OpTime::Logical(l)
    }
}

/// Serializes exactly like the inner time, so a format 1 body written through [`OpTime`] has
/// the same bytes as one written with [`Hlc`]. There is deliberately no `Deserialize`: a body is
/// decoded as the type its op version names (`SignedOp::decode_data`), never guessed.
impl Serialize for OpTime {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            OpTime::Legacy(h) => h.serialize(s),
            OpTime::Logical(l) => l.serialize(s),
        }
    }
}

/// A device's Lamport clock for format 2.
#[derive(Clone, Debug, Default)]
pub struct LamportClock {
    last: u64,
}

impl LamportClock {
    /// Starts from a persisted value (the engine keeps it in `meta`).
    pub fn new(last: u64) -> Self {
        Self { last }
    }

    /// The highest value seen or used.
    pub fn last(&self) -> u64 {
        self.last
    }

    /// Folds in the time of an accepted op. Out-of-range values (0, above [`MAX_LAMPORT`])
    /// change nothing: the materializer ignores those ops as well.
    pub fn observe(&mut self, lamport: u64) {
        if lamport <= MAX_LAMPORT && lamport > self.last {
            self.last = lamport;
        }
    }

    /// The time for a new local op: one above everything seen, so it sorts after every op this
    /// device has observed. Fails instead of wrapping or saturating once [`MAX_LAMPORT`] is used.
    pub fn tick(&mut self, now_ms: u64) -> Result<LogicalTime> {
        let next = self
            .last
            .checked_add(1)
            .filter(|n| *n <= MAX_LAMPORT)
            .ok_or(CoreError::ClockExhausted)?;
        self.last = next;
        Ok(LogicalTime {
            lamport: next,
            wall_ms: now_ms,
        })
    }
}

/// The clock of an unlocked vault, matching its format.
#[derive(Clone, Debug)]
pub enum OpClock {
    Legacy(HlcClock),
    Logical(LamportClock),
}

impl OpClock {
    pub fn version(&self) -> OpVersion {
        match self {
            OpClock::Legacy(_) => OpVersion::V1,
            OpClock::Logical(_) => OpVersion::V2,
        }
    }

    /// Time for a new local op.
    pub fn tick(&mut self, now_ms: u64) -> Result<OpTime> {
        match self {
            OpClock::Legacy(c) => Ok(OpTime::Legacy(c.tick(now_ms))),
            OpClock::Logical(c) => c.tick(now_ms).map(OpTime::Logical),
        }
    }

    /// Folds in the time of an accepted op; a time of the other format is ignored.
    pub fn observe(&mut self, time: OpTime, now_ms: u64) {
        match (self, time) {
            (OpClock::Legacy(c), OpTime::Legacy(h)) => c.observe(h, now_ms),
            (OpClock::Logical(c), OpTime::Logical(l)) => c.observe(l.lamport),
            _ => {}
        }
    }

    /// The legacy clock's last value (persisted after local writes in format 1).
    pub fn last_hlc(&self) -> Option<Hlc> {
        match self {
            OpClock::Legacy(c) => Some(c.last()),
            OpClock::Logical(_) => None,
        }
    }

    /// The Lamport clock's last value (format 2).
    pub fn last_lamport(&self) -> Option<u64> {
        match self {
            OpClock::Legacy(_) => None,
            OpClock::Logical(c) => Some(c.last()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_is_one_above_everything_observed() {
        let mut c = LamportClock::default();
        assert_eq!(c.tick(5).unwrap().lamport, 1);
        c.observe(40);
        let t = c.tick(1).unwrap();
        assert_eq!(
            t,
            LogicalTime {
                lamport: 41,
                wall_ms: 1
            }
        );
        // Lower values never move it back.
        c.observe(3);
        assert_eq!(c.tick(1).unwrap().lamport, 42);
    }

    #[test]
    fn out_of_range_values_are_not_observed() {
        let mut c = LamportClock::new(7);
        c.observe(0);
        c.observe(MAX_LAMPORT + 1);
        c.observe(u64::MAX);
        assert_eq!(c.last(), 7);
        c.observe(MAX_LAMPORT);
        assert_eq!(c.last(), MAX_LAMPORT);
    }

    #[test]
    fn exhaustion_is_an_error_not_a_wrap() {
        let mut c = LamportClock::new(MAX_LAMPORT - 1);
        assert_eq!(c.tick(0).unwrap().lamport, MAX_LAMPORT);
        assert!(matches!(c.tick(0), Err(CoreError::ClockExhausted)));
        assert!(matches!(c.tick(0), Err(CoreError::ClockExhausted)));
        assert_eq!(c.last(), MAX_LAMPORT);
        // A corrupt persisted value past the limit (or at u64::MAX) also refuses.
        assert!(LamportClock::new(u64::MAX).tick(0).is_err());
        assert!(LamportClock::new(MAX_LAMPORT + 5).tick(0).is_err());
    }

    #[test]
    fn wall_time_does_not_order_logical_times() {
        let early = OpTime::Logical(LogicalTime {
            lamport: 2,
            wall_ms: u64::MAX / 2,
        });
        let late = OpTime::Logical(LogicalTime {
            lamport: 3,
            wall_ms: 1,
        });
        assert!(early.order_key() < late.order_key());
    }

    #[test]
    fn op_clock_ignores_the_other_format() {
        let mut c = OpClock::Logical(LamportClock::default());
        c.observe(
            OpTime::Legacy(Hlc {
                wall_ms: 99,
                counter: 9,
            }),
            0,
        );
        assert_eq!(c.last_lamport(), Some(0));
        assert_eq!(c.tick(0).unwrap().version(), OpVersion::V2);
        let mut legacy = OpClock::Legacy(HlcClock::default());
        legacy.observe(
            OpTime::Logical(LogicalTime {
                lamport: 5,
                wall_ms: 5,
            }),
            0,
        );
        assert_eq!(legacy.last_hlc(), Some(Hlc::default()));
        assert_eq!(legacy.tick(10).unwrap().version(), OpVersion::V1);
    }
}
