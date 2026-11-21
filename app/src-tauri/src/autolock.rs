//! When the vault locks by itself: after a time without activity, and (desktop) when the session
//! is locked or the computer goes to sleep, (Android) when the screen goes off. The decisions are pure functions so they can be
//! tested without a clock, a window or a vault.
//!
//! Idle time is measured with two clocks. The monotonic clock (`Instant`) cannot be set by the
//! user, but on Linux it stops while the computer is suspended. The wall clock (`SystemTime`)
//! keeps counting through a suspend, but can be set backwards. The idle time is the larger of
//! the two, so a suspend counts and setting the clock back never extends the time a vault stays
//! open (the monotonic clock still counts). Setting the clock forward can only lock early.

use std::time::{Duration, Instant, SystemTime};

/// The last time the user did something in the app (or unlocked the vault, in any way).
#[derive(Clone, Copy, Debug)]
pub struct Activity {
    mono: Instant,
    wall: SystemTime,
}

impl Activity {
    pub fn now() -> Self {
        Self::at(Instant::now(), SystemTime::now())
    }

    pub fn at(mono: Instant, wall: SystemTime) -> Self {
        Self { mono, wall }
    }

    /// How long ago the activity was: the larger of the monotonic and the wall-clock time. A wall
    /// clock that was set back before the activity counts as zero (the monotonic time stays).
    pub fn idle_at(&self, mono: Instant, wall: SystemTime) -> Duration {
        let by_mono = mono.saturating_duration_since(self.mono);
        let by_wall = wall.duration_since(self.wall).unwrap_or(Duration::ZERO);
        by_mono.max(by_wall)
    }

    pub fn idle(&self) -> Duration {
        self.idle_at(Instant::now(), SystemTime::now())
    }
}

/// What the auto-lock loop does on one tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tick {
    /// Nothing: the vault is not unlocked, or still in use, or "Never" is chosen.
    Nothing,
    /// The vault was unlocked since the last tick: count that as activity now. A backstop for
    /// the unlock event (B-2): an unlock for a browser never went through a UI command, and the
    /// last activity can be long ago.
    CountUnlock,
    /// Lock it: idle for the chosen time.
    Lock,
}

/// One tick of the auto-lock loop. `was_unlocked`: the vault was unlocked at the previous tick.
/// `minutes`: the "Lock after inactivity" setting, 0 = never.
pub fn tick(unlocked: bool, was_unlocked: bool, minutes: u32, idle: Duration) -> Tick {
    if !unlocked {
        return Tick::Nothing;
    }
    if !was_unlocked {
        return Tick::CountUnlock;
    }
    if idle_limit_passed(minutes, idle) {
        Tick::Lock
    } else {
        Tick::Nothing
    }
}

/// Whether the idle limit has passed (never with "Never").
pub fn idle_limit_passed(minutes: u32, idle: Duration) -> bool {
    minutes != 0 && idle >= Duration::from_secs(u64::from(minutes) * 60)
}

/// Something the session or the power manager told us (desktop), or the screen going off (Android).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub enum SessionEvent {
    /// The screen was locked (Windows: session lock, also on a user switch; Linux: logind
    /// `Lock` or `LockedHint`; Android: the screen went off, `android.rs` `onScreenOff`).
    Locked,
    /// The computer is about to sleep or hibernate.
    Suspending,
    /// The computer woke up.
    Resumed,
}

/// Whether to lock the vault for a session event. Screen lock and sleep always lock an unlocked
/// vault, also with "Lock after inactivity: Never": that setting is about inactivity only, and a
/// sleeping or locked computer is out of the user's hands. On waking up the vault locks when
/// the idle time (which counts the sleep) passed the limit, in case the sleep was not reported.
#[cfg_attr(
    not(any(windows, target_os = "linux", target_os = "android")),
    allow(dead_code)
)]
pub fn lock_for(event: SessionEvent, unlocked: bool, minutes: u32, idle: Duration) -> bool {
    unlocked
        && match event {
            SessionEvent::Locked | SessionEvent::Suspending => true,
            SessionEvent::Resumed => idle_limit_passed(minutes, idle),
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn idle_by_monotonic_time() {
        let (mono, wall) = (Instant::now(), SystemTime::now());
        let a = Activity::at(mono, wall);
        // The wall clock did not move (or moved less): the monotonic time counts.
        assert_eq!(a.idle_at(mono + 6 * MIN, wall + MIN), 6 * MIN);
        assert_eq!(
            tick(true, true, 5, a.idle_at(mono + 6 * MIN, wall)),
            Tick::Lock
        );
        assert_eq!(
            tick(true, true, 5, a.idle_at(mono + 4 * MIN, wall)),
            Tick::Nothing
        );
    }

    #[test]
    fn a_suspend_counts_through_the_wall_clock() {
        let (mono, wall) = (Instant::now(), SystemTime::now());
        let a = Activity::at(mono, wall);
        // Linux: the monotonic clock stood still for two hours of sleep.
        let idle = a.idle_at(mono + Duration::from_secs(10), wall + 120 * MIN);
        assert_eq!(idle, 120 * MIN);
        assert_eq!(tick(true, true, 5, idle), Tick::Lock);
        // The resume safeguard locks for the same reason.
        assert!(lock_for(SessionEvent::Resumed, true, 5, idle));
        assert!(!lock_for(
            SessionEvent::Resumed,
            true,
            5,
            a.idle_at(mono, wall + MIN)
        ));
    }

    #[test]
    fn a_clock_set_back_neither_unlocks_nor_crashes() {
        let (mono, wall) = (Instant::now(), SystemTime::now());
        let a = Activity::at(mono, wall);
        // The wall clock went back a day: the monotonic time still locks.
        let back = wall - 24 * 60 * MIN;
        assert_eq!(a.idle_at(mono + 6 * MIN, back), 6 * MIN);
        assert_eq!(
            tick(true, true, 5, a.idle_at(mono + 6 * MIN, back)),
            Tick::Lock
        );
        // A monotonic time before the activity (cannot happen, but) is zero, not a panic.
        let later = Activity::at(mono + MIN, wall);
        assert_eq!(later.idle_at(mono, back), Duration::ZERO);
    }

    #[test]
    fn never_means_no_idle_lock_but_sleep_and_screen_lock_still_lock() {
        let day = 24 * 60 * MIN;
        assert_eq!(tick(true, true, 0, day), Tick::Nothing);
        assert!(!lock_for(SessionEvent::Resumed, true, 0, day));
        assert!(lock_for(SessionEvent::Locked, true, 0, Duration::ZERO));
        assert!(lock_for(SessionEvent::Suspending, true, 0, Duration::ZERO));
        // A vault that is not unlocked has nothing to lock.
        assert!(!lock_for(SessionEvent::Locked, false, 5, day));
        assert_eq!(tick(false, true, 5, day), Tick::Nothing);
    }

    /// B-2: a browser unlocked the vault with Windows Hello. No UI command ran, so the last
    /// activity is long ago; the next tick must count the unlock, not lock at once.
    #[test]
    fn an_unlock_for_a_browser_does_not_lock_on_the_next_tick() {
        let (mono, wall) = (Instant::now(), SystemTime::now());
        let mut activity = Activity::at(mono, wall);
        let now = (mono + 30 * MIN, wall + 30 * MIN);
        // Without the unlock counting as activity the idle time is 30 minutes.
        assert_eq!(activity.idle_at(now.0, now.1), 30 * MIN);
        // The loop saw the vault locked last time: the unlock counts.
        assert_eq!(
            tick(true, false, 5, activity.idle_at(now.0, now.1)),
            Tick::CountUnlock
        );
        // What the app does on the unlock event and on `CountUnlock`: activity now.
        activity = Activity::at(now.0, now.1);
        let next = (
            now.0 + Duration::from_secs(5),
            now.1 + Duration::from_secs(5),
        );
        assert_eq!(
            tick(true, true, 5, activity.idle_at(next.0, next.1)),
            Tick::Nothing
        );
        // And it still locks after the idle time.
        let later = (now.0 + 5 * MIN, now.1 + 5 * MIN);
        assert_eq!(
            tick(true, true, 5, activity.idle_at(later.0, later.1)),
            Tick::Lock
        );
    }
}
