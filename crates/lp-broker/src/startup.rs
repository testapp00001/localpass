//! Keeps the broker's listener (the named pipe, on Linux the Unix socket) running, and says how it
//! stands (9.3b, audit L-11). A listener that cannot start (another program, or another Windows
//! account, already holds the pipe name; no permission for the socket folder) is tried again a
//! few times with growing pauses, then waits for the user's "Try again". Every change of state is
//! reported, so the app can show it.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{Notify, watch};

/// Pauses before the automatic tries after a failure: five tries over about a minute. After the
/// last one the listener waits for [`Retry::now`].
pub const RETRY_DELAYS: [Duration; 5] = [
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(30),
];

/// How the browser connection stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum ListenerStatus {
    /// Being started.
    Starting,
    /// Listening: browsers and the provider can connect.
    Running,
    /// It failed and is tried again by itself (`attempt` of `of`).
    #[serde(rename_all = "camelCase")]
    Retrying {
        attempt: u32,
        of: u32,
        reason: String,
        detail: String,
    },
    /// It failed and the automatic tries are used up: "Try again" starts it once more.
    #[serde(rename_all = "camelCase")]
    Failed { reason: String, detail: String },
    /// This platform has no browser connection.
    Unsupported,
}

/// A short, actionable reason for a listener error, for the user.
pub fn reason(error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::AddrInUse | io::ErrorKind::AlreadyExists => {
            "Another program is using LocalPass's browser connection name. Close other copies of \
             LocalPass (also under other accounts on this computer), then try again."
                .into()
        }
        io::ErrorKind::PermissionDenied if cfg!(windows) => {
            "Another program or another Windows account is using LocalPass's browser connection \
             name, or access to it was denied. Close other copies of LocalPass (also under other \
             accounts on this computer), then try again."
                .into()
        }
        io::ErrorKind::PermissionDenied => {
            "Permission denied for LocalPass's browser connection socket or its folder.".into()
        }
        _ => "LocalPass's browser connection could not start.".into(),
    }
}

/// Asks a waiting listener to try again now.
#[derive(Clone, Default)]
pub struct Retry(Arc<Notify>);

impl Retry {
    /// Ends the current pause (or the wait after the last try) at once.
    pub fn now(&self) {
        self.0.notify_one();
    }
}

/// Called by the listener once it listens.
pub type Ready = Box<dyn FnOnce() + Send>;

/// Runs `start` until `stop` changes, trying again after a failure (see [`RETRY_DELAYS`]) and
/// reporting every change to `report`. `start` gets a [`Ready`] to call once it listens; it
/// returns `Ok` when it stopped because `stop` changed, and an error when it failed (also after it
/// had run for a while: the tries then start over).
pub async fn supervise<S, F>(
    mut start: S,
    report: Arc<dyn Fn(ListenerStatus) + Send + Sync>,
    retry: Retry,
    mut stop: watch::Receiver<bool>,
) where
    S: FnMut(Ready) -> F,
    F: Future<Output = io::Result<()>>,
{
    let tries = RETRY_DELAYS.len() as u32;
    let mut failures = 0u32;
    loop {
        report(ListenerStatus::Starting);
        let listening = Arc::new(AtomicBool::new(false));
        let ready: Ready = {
            let listening = listening.clone();
            let report = report.clone();
            Box::new(move || {
                listening.store(true, Ordering::SeqCst);
                report(ListenerStatus::Running);
            })
        };
        let error = tokio::select! {
            result = start(ready) => match result {
                Ok(()) => return,
                Err(e) => e,
            },
            _ = stop.changed() => return,
        };
        if listening.load(Ordering::SeqCst) {
            // It ran, then failed: a fresh round of tries.
            failures = 0;
        }
        failures += 1;
        let (why, detail) = (reason(&error), error.to_string());
        tracing::warn!(error = %error, failures, "the browser connection is unavailable");
        let pause = RETRY_DELAYS.get(failures as usize - 1).copied();
        match pause {
            Some(_) => report(ListenerStatus::Retrying {
                attempt: failures,
                of: tries,
                reason: why,
                detail,
            }),
            None => report(ListenerStatus::Failed {
                reason: why,
                detail,
            }),
        }
        let wait = async {
            match pause {
                Some(pause) => tokio::time::sleep(pause).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = wait => {}
            () = retry.0.notified() => {
                if pause.is_none() {
                    // The user asked after the automatic tries: a fresh round.
                    failures = 0;
                }
            }
            _ = stop.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    type Log = Arc<Mutex<Vec<ListenerStatus>>>;

    fn recorder() -> (Log, Arc<dyn Fn(ListenerStatus) + Send + Sync>) {
        let log: Log = Arc::default();
        let sink = log.clone();
        (log, Arc::new(move |s| sink.lock().unwrap().push(s)))
    }

    fn busy() -> io::Error {
        io::Error::from(io::ErrorKind::PermissionDenied)
    }

    fn states(log: &Log) -> Vec<String> {
        log.lock()
            .unwrap()
            .iter()
            .map(|s| match s {
                ListenerStatus::Starting => "starting".to_string(),
                ListenerStatus::Running => "running".to_string(),
                ListenerStatus::Retrying { attempt, of, .. } => format!("retry {attempt}/{of}"),
                ListenerStatus::Failed { .. } => "failed".to_string(),
                ListenerStatus::Unsupported => "unsupported".to_string(),
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn failures_are_retried_with_pauses_then_wait_for_the_user() {
        let (log, report) = recorder();
        let retry = Retry::default();
        let (stop, stopped) = watch::channel(false);
        let starts = Arc::new(Mutex::new(0u32));
        let counted = starts.clone();
        let task = tokio::spawn(supervise(
            move |ready: Ready| {
                let counted = counted.clone();
                async move {
                    let n = {
                        let mut n = counted.lock().unwrap();
                        *n += 1;
                        *n
                    };
                    // The seventh start works (after the user's "Try again").
                    if n < 7 {
                        Err(busy())
                    } else {
                        ready();
                        std::future::pending::<()>().await;
                        Ok(())
                    }
                }
            },
            report,
            retry.clone(),
            stopped,
        ));
        // About a minute: five tries after the first failure, then it waits.
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(*starts.lock().unwrap(), 6);
        let seen = states(&log);
        assert_eq!(
            seen.iter().filter(|s| s.starts_with("retry")).count(),
            5,
            "{seen:?}"
        );
        assert_eq!(seen.last().unwrap(), "failed");
        // It stays failed until asked.
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(*starts.lock().unwrap(), 6);
        if let ListenerStatus::Failed { reason, detail } = log.lock().unwrap().last().unwrap() {
            assert!(reason.contains("browser connection"), "{reason}");
            assert!(!detail.is_empty());
        } else {
            panic!("not failed");
        }

        retry.now();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(*starts.lock().unwrap(), 7);
        assert_eq!(states(&log).last().unwrap(), "running");

        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn try_again_cuts_a_pause_short_and_a_listener_that_ran_gets_fresh_tries() {
        let (log, report) = recorder();
        let retry = Retry::default();
        let (stop, stopped) = watch::channel(false);
        let starts = Arc::new(Mutex::new(0u32));
        let counted = starts.clone();
        let task = tokio::spawn(supervise(
            move |ready: Ready| {
                let counted = counted.clone();
                async move {
                    let n = {
                        let mut n = counted.lock().unwrap();
                        *n += 1;
                        *n
                    };
                    match n {
                        1 => Err(busy()),
                        // Runs for a while, then fails.
                        2 => {
                            ready();
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            Err(io::Error::from(io::ErrorKind::AddrInUse))
                        }
                        _ => {
                            ready();
                            std::future::pending::<()>().await;
                            Ok(())
                        }
                    }
                }
            },
            report,
            retry.clone(),
            stopped,
        ));
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(states(&log), ["starting", "retry 1/5"]);
        retry.now();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(*starts.lock().unwrap(), 2);
        tokio::time::sleep(Duration::from_secs(6)).await;
        // Failed after running: counted as the first failure of a new round.
        assert!(states(&log).contains(&"running".to_string()));
        assert_eq!(states(&log).last().unwrap(), "retry 1/5");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(*starts.lock().unwrap(), 3);
        assert_eq!(states(&log).last().unwrap(), "running");
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn reasons_say_what_to_do() {
        assert!(reason(&io::Error::from(io::ErrorKind::AddrInUse)).contains("Another program"));
        assert!(reason(&busy()).contains("browser connection"));
        assert!(reason(&io::Error::other("x")).contains("could not start"));
    }
}
