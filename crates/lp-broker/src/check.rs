//! What a user check or approval is about, and the session it belongs to (9.3b, audit L-6/L-9).
//!
//! Every question the broker puts to the user (connect a new client, unlock for a request, Windows
//! Hello or the master password for a fill or a passkey, "replace what is saved?") is a
//! [`UserCheck`]: which request it is, what it would allow, for which site, for which client, when
//! it expires and in which session of the vault it was asked. An answer counts only while that
//! session holds: a lock, an unlock or a vault replacement in between turns it into a no, in the
//! broker ([`crate::server`]) and in the app's own record of open dialogs ([`Approvals`]).

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use lp_engine::{Engine, VaultStatus};
use serde::Serialize;
use tokio::sync::oneshot;

/// A session of the vault: the engine's session generation and status, read together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub generation: u64,
    pub status: VaultStatus,
}

impl Session {
    pub fn of(engine: &Engine) -> Self {
        let (generation, status) = engine.session_state();
        Self { generation, status }
    }
}

/// What a user check would allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    /// Connect a new browser or provider.
    Pair,
    /// Only unlock (the client's own "unlock" request, or a request with no site).
    Unlock,
    /// Fill a login on a site.
    FillLogin,
    /// Save a new login for a site.
    SaveLogin,
    /// Search every login in the vault.
    SearchLogins,
    /// Replace a saved login's password.
    OverwriteLogin,
    /// Create a passkey for a site.
    CreatePasskey,
    /// Replace a passkey for the same account.
    OverwritePasskey,
    /// Sign in to a site with a passkey.
    SignIn,
}

impl Action {
    /// Whether the check is for a passkey operation (create or sign in).
    pub fn is_passkey(self) -> bool {
        matches!(self, Action::CreatePasskey | Action::SignIn)
    }
}

/// One question to the user, bound to what it approves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserCheck {
    /// Unique among the checks of one broker.
    pub request: u64,
    pub action: Action,
    /// The site, only from an origin or relying-party id that was checked (the page's host, a
    /// relying-party id valid for that origin), made safe to show. `None` when there is no site
    /// or it could not be checked.
    pub site: Option<String>,
    /// The asking client; `None` while it is still being paired.
    pub client_id: Option<String>,
    /// The client's name, made safe to show.
    pub client_name: String,
    pub created_ms: u64,
    pub expires_ms: u64,
    /// The session the check was asked in.
    pub session: Session,
}

/// Whether `now` is still the session a check was asked in: the same generation, or, for a check
/// that may unlock first (`may_unlock`, connecting a new client), exactly the one unlock that
/// followed a locked start. A lock, a second change or a replacement ends it.
pub fn same_session(start: Session, now: Session, may_unlock: bool) -> bool {
    now.generation == start.generation
        || (may_unlock
            && start.status == VaultStatus::Locked
            && now.status == VaultStatus::Unlocked
            && now.generation == start.generation + 1)
}

impl UserCheck {
    /// Whether the session `now` is still this check's (see [`same_session`]).
    pub fn holds(&self, now: Session) -> bool {
        same_session(self.session, now, self.action == Action::Pair)
    }

    /// Whether a yes may be accepted in session `now` at `now_ms`: the session holds, the vault is
    /// unlocked and the check has not expired.
    pub fn accepts(&self, now: Session, now_ms: u64) -> bool {
        self.holds(now) && now.status == VaultStatus::Unlocked && now_ms < self.expires_ms
    }

    /// What the request wants, for the app's own screens (the unlock screen, the notice beside
    /// Windows Hello): "Chrome extension wants to sign in to example.com with a passkey". Built
    /// only from the cleaned client name and the checked site.
    pub fn describe(&self) -> String {
        let who = &self.client_name;
        let site = self.site.as_deref();
        match (self.action, site) {
            (Action::Pair, _) => format!("{who} wants to connect to LocalPass"),
            (Action::Unlock, _) => format!("{who} wants to use your vault"),
            (Action::FillLogin, Some(s)) => format!("{who} wants to fill a login on {s}"),
            (Action::FillLogin, None) => format!("{who} wants to fill a login"),
            (Action::SaveLogin, Some(s)) => format!("{who} wants to save a login for {s}"),
            (Action::SaveLogin, None) => format!("{who} wants to save a login"),
            (Action::SearchLogins, _) => format!("{who} wants to search your logins"),
            (Action::OverwriteLogin, Some(s)) => {
                format!("{who} wants to replace a saved password for {s}")
            }
            (Action::OverwriteLogin, None) => format!("{who} wants to replace a saved password"),
            (Action::CreatePasskey, Some(s)) => format!("{who} wants to create a passkey for {s}"),
            (Action::CreatePasskey, None) => format!("{who} wants to create a passkey"),
            (Action::OverwritePasskey, Some(s)) => {
                format!("{who} wants to replace your passkey for {s}")
            }
            (Action::OverwritePasskey, None) => format!("{who} wants to replace a passkey"),
            (Action::SignIn, Some(s)) => format!("{who} wants to sign in to {s} with a passkey"),
            (Action::SignIn, None) => format!("{who} wants to sign in with a passkey"),
        }
    }
}

/// How an unlock that a request asked for ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlockOutcome {
    pub unlocked: bool,
    /// The check ([`UserCheck::request`]) whose action and site the unlock screen showed when the
    /// user unlocked, if any. Only then may the unlock count as that request's user check.
    pub shown: Option<u64>,
}

impl UnlockOutcome {
    pub const NOT_UNLOCKED: Self = Self {
        unlocked: false,
        shown: None,
    };

    /// Unlocked without showing what for (a quick unlock with Windows Hello, a test).
    pub const UNLOCKED_UNSHOWN: Self = Self {
        unlocked: true,
        shown: None,
    };

    /// Unlocked on a screen that showed `check`.
    pub fn unlocked_showing(check: &UserCheck) -> Self {
        Self {
            unlocked: true,
            shown: Some(check.request),
        }
    }
}

/// Why an answer from the app's UI was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No such question is open (answered, withdrawn, or never asked).
    NotPending,
    /// The question expired.
    Expired,
    /// The vault locked, unlocked again or was replaced since the question was asked.
    SessionChanged,
    /// The vault is locked.
    Locked,
}

struct Pending {
    answer: oneshot::Sender<bool>,
    check: UserCheck,
    /// The session generation the question was shown in.
    generation: u64,
}

/// The questions the app's UI shows for broker checks (connect a client, "replace?", the master
/// password check), each bound to its [`UserCheck`] and the session it was shown in. A yes counts
/// only for its own question, in that session, with the vault unlocked, before it expires.
#[derive(Default)]
pub struct Approvals {
    next: AtomicU64,
    pending: Mutex<HashMap<u64, Pending>>,
}

impl Approvals {
    /// Opens a question for `check` in the session `now`: its id (for the UI) and where the
    /// answer arrives. `None`, and nothing should be shown, when the vault is not unlocked or the
    /// session is no longer the check's.
    pub fn open(&self, check: &UserCheck, now: Session) -> Option<(u64, oneshot::Receiver<bool>)> {
        if now.status != VaultStatus::Unlocked || !check.holds(now) {
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let (answer, receiver) = oneshot::channel();
        self.pending.lock().expect("approvals").insert(
            id,
            Pending {
                answer,
                check: check.clone(),
                generation: now.generation,
            },
        );
        Some((id, receiver))
    }

    /// Forgets a question nobody waits for any more.
    pub fn forget(&self, id: u64) {
        self.pending.lock().expect("approvals").remove(&id);
    }

    /// The check behind an open question.
    pub fn check(&self, id: u64) -> Option<UserCheck> {
        self.pending
            .lock()
            .expect("approvals")
            .get(&id)
            .map(|p| p.check.clone())
    }

    /// Takes the user's answer to question `id` in session `now` at `now_ms`. A no always ends the
    /// question. A yes counts only in the session the question was shown in, with the vault
    /// unlocked and before it expired; otherwise the question ends as a no and the reason is
    /// returned. Either way the question is closed.
    pub fn answer(&self, id: u64, approve: bool, now: Session, now_ms: u64) -> Result<(), Refusal> {
        let pending = self
            .pending
            .lock()
            .expect("approvals")
            .remove(&id)
            .ok_or(Refusal::NotPending)?;
        let refusal = if !approve {
            None
        } else if now.status != VaultStatus::Unlocked {
            Some(Refusal::Locked)
        } else if now.generation != pending.generation || !pending.check.holds(now) {
            Some(Refusal::SessionChanged)
        } else if now_ms >= pending.check.expires_ms {
            Some(Refusal::Expired)
        } else {
            None
        };
        let delivered = pending.answer.send(approve && refusal.is_none()).is_ok();
        match refusal {
            Some(r) => Err(r),
            None if delivered => Ok(()),
            // The asking side gave up a moment ago.
            None => Err(Refusal::NotPending),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(generation: u64, status: VaultStatus) -> Session {
        Session { generation, status }
    }

    fn check(request: u64, action: Action, at: Session) -> UserCheck {
        UserCheck {
            request,
            action,
            site: Some("example.com".into()),
            client_id: Some("c1".into()),
            client_name: "Chrome extension".into(),
            created_ms: 1_000,
            expires_ms: 121_000,
            session: at,
        }
    }

    const UNLOCKED: VaultStatus = VaultStatus::Unlocked;
    const LOCKED: VaultStatus = VaultStatus::Locked;

    #[test]
    fn a_session_holds_until_it_changes_and_only_pairing_may_unlock_first() {
        let open = session(4, UNLOCKED);
        assert!(same_session(open, open, false));
        assert!(!same_session(open, session(5, LOCKED), false));
        assert!(!same_session(open, session(5, LOCKED), true));
        let locked = session(5, LOCKED);
        let unlocked = session(6, UNLOCKED);
        assert!(!same_session(locked, unlocked, false));
        assert!(same_session(locked, unlocked, true));
        // Unlocked, locked and unlocked again: another session.
        assert!(!same_session(locked, session(8, UNLOCKED), true));
        assert!(!same_session(
            locked,
            session(6, VaultStatus::NoVault),
            true
        ));
    }

    #[test]
    fn a_yes_counts_only_for_its_question_in_its_session_before_it_expires() {
        let approvals = Approvals::default();
        let now = session(2, UNLOCKED);
        let (a, mut a_answer) = approvals
            .open(&check(10, Action::OverwriteLogin, now), now)
            .unwrap();
        let (b, mut b_answer) = approvals
            .open(&check(11, Action::OverwriteLogin, now), now)
            .unwrap();
        assert_ne!(a, b);
        assert_eq!(approvals.check(b).unwrap().request, 11);
        // The answer for A answers A only.
        approvals.answer(a, true, now, 2_000).unwrap();
        assert_eq!(a_answer.try_recv(), Ok(true));
        assert!(b_answer.try_recv().is_err(), "B is still open");
        assert_eq!(
            approvals.answer(a, true, now, 2_000),
            Err(Refusal::NotPending)
        );
        // Locked meanwhile: the yes is refused and B ends as a no.
        assert_eq!(
            approvals.answer(b, true, session(3, LOCKED), 2_000),
            Err(Refusal::Locked)
        );
        assert_eq!(b_answer.try_recv(), Ok(false));

        // Locked and unlocked again: a stale dialog's yes is refused.
        let (c, mut c_answer) = approvals
            .open(&check(12, Action::OverwriteLogin, now), now)
            .unwrap();
        assert_eq!(
            approvals.answer(c, true, session(4, UNLOCKED), 2_000),
            Err(Refusal::SessionChanged)
        );
        assert_eq!(c_answer.try_recv(), Ok(false));

        // Expired.
        let (d, mut d_answer) = approvals
            .open(&check(13, Action::OverwriteLogin, now), now)
            .unwrap();
        assert_eq!(
            approvals.answer(d, true, now, 121_000),
            Err(Refusal::Expired)
        );
        assert_eq!(d_answer.try_recv(), Ok(false));

        // A no is always taken.
        let (e, mut e_answer) = approvals
            .open(&check(14, Action::OverwriteLogin, now), now)
            .unwrap();
        approvals
            .answer(e, false, session(9, LOCKED), 999_999)
            .unwrap();
        assert_eq!(e_answer.try_recv(), Ok(false));
    }

    #[test]
    fn nothing_is_opened_on_a_locked_vault_or_in_another_session() {
        let approvals = Approvals::default();
        let then = session(2, UNLOCKED);
        assert!(
            approvals
                .open(
                    &check(1, Action::OverwritePasskey, then),
                    session(3, LOCKED)
                )
                .is_none()
        );
        assert!(
            approvals
                .open(
                    &check(1, Action::OverwritePasskey, then),
                    session(4, UNLOCKED)
                )
                .is_none()
        );
        // A pairing asked on a locked vault opens after the one unlock that followed.
        let locked = session(3, LOCKED);
        assert!(
            approvals
                .open(&check(2, Action::Pair, locked), session(4, UNLOCKED))
                .is_some()
        );
        assert!(
            approvals
                .open(&check(2, Action::Pair, locked), locked)
                .is_none()
        );
    }

    #[test]
    fn the_description_names_the_client_the_action_and_the_checked_site() {
        let now = session(1, UNLOCKED);
        let mut c = check(1, Action::SignIn, now);
        assert_eq!(
            c.describe(),
            "Chrome extension wants to sign in to example.com with a passkey"
        );
        c.action = Action::FillLogin;
        assert_eq!(
            c.describe(),
            "Chrome extension wants to fill a login on example.com"
        );
        c.site = None;
        assert_eq!(c.describe(), "Chrome extension wants to fill a login");
        c.action = Action::SearchLogins;
        assert_eq!(c.describe(), "Chrome extension wants to search your logins");
    }
}
