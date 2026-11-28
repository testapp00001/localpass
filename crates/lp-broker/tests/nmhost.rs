//! The native-messaging helper as a real child process: frames go in on its stdin and come out
//! of its stdout exactly as a browser would use it, with the app on the other side of a real
//! named pipe (on Linux, a Unix socket in a runtime folder of the test's own). The helper ends the
//! encrypted channel and speaks the stdio protocol of 9.3c (`{"t": ...}` messages).

#![cfg(any(windows, target_os = "linux"))]

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use lp_broker::nmhost::allowed_origin;
use lp_broker::server::BoxFuture;
use lp_broker::{
    Broker, ClientStore, Host, MemoryClientStore, OverwritePrompt, PairingPrompt, Policy,
    UnlockOutcome, UserCheck,
};
use lp_core::crypto::KdfParams;
use lp_engine::{Engine, EngineConfig, FileSecretStore};
use serde_json::{Value, json};

struct SimpleHost {
    engine: Engine,
    clients: MemoryClientStore,
}

impl Host for SimpleHost {
    fn engine(&self) -> &Engine {
        &self.engine
    }
    fn clients(&self) -> &dyn ClientStore {
        &self.clients
    }
    fn policy(&self) -> Policy {
        Policy::default()
    }
    fn approve_pairing<'a>(&'a self, _prompt: &'a PairingPrompt) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
    fn unlock<'a>(&'a self, _check: &'a UserCheck) -> BoxFuture<'a, UnlockOutcome> {
        Box::pin(async { UnlockOutcome::NOT_UNLOCKED })
    }
    fn verify_user<'a>(&'a self, _check: &'a UserCheck, _reason: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
    fn confirm_overwrite<'a>(
        &'a self,
        _check: &'a UserCheck,
        _prompt: &'a OverwritePrompt,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
}

fn helper_path() -> PathBuf {
    // Cargo may put tests in deps/ or build/<crate>/<hash>/out/. Find the built
    // example from either layout, also with a custom target directory or profile.
    let executable = std::env::current_exe().unwrap();
    executable
        .ancestors()
        .skip(1)
        .map(|dir| {
            dir.join("examples")
                .join(format!("nmhost{}", std::env::consts::EXE_SUFFIX))
        })
        .find(|path| path.is_file())
        .expect("build the helper first: cargo build -p lp-broker --examples")
}

/// The runtime folder the tests' sockets live in (Linux), so no test ever touches the user's own.
#[cfg(target_os = "linux")]
fn runtime_dir() -> &'static std::path::Path {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    DIR.get_or_init(|| tempfile::tempdir().unwrap()).path()
}

fn kill(pid: u32) {
    #[cfg(windows)]
    let _ = Command::new("taskkill")
        .args(["/F", "/PID", &pid.to_string()])
        .output();
    #[cfg(not(windows))]
    let _ = Command::new("kill").args(["-9", &pid.to_string()]).output();
}

struct Helper {
    child: Child,
}

impl Helper {
    fn start(origin: &str, profile: &str) -> Self {
        let mut command = Command::new(helper_path());
        command
            .arg(origin)
            .env("LOCALPASS_PROFILE", profile)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "linux")]
        command.env("XDG_RUNTIME_DIR", runtime_dir());
        let child = command
            .spawn()
            .expect("start the helper (is the nmhost example built?)");
        // A stuck helper must not hang the test run.
        let pid = child.id();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(30));
            kill(pid);
        });
        Self { child }
    }

    fn send(&mut self, value: &Value) {
        let bytes = serde_json::to_vec(value).unwrap();
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin
            .write_all(&(bytes.len() as u32).to_le_bytes())
            .unwrap();
        stdin.write_all(&bytes).unwrap();
        stdin.flush().unwrap();
    }

    fn recv(&mut self) -> Option<Value> {
        let stdout = self.child.stdout.as_mut().unwrap();
        let mut len = [0u8; 4];
        stdout.read_exact(&mut len).ok()?;
        let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
        stdout.read_exact(&mut body).ok()?;
        Some(serde_json::from_slice(&body).unwrap())
    }

    fn finish(mut self) -> i32 {
        self.finish_with_stderr().0
    }

    /// Closes stdin, waits, and returns the exit code and everything written to stderr.
    fn finish_with_stderr(&mut self) -> (i32, String) {
        drop(self.child.stdin.take());
        let code = self.child.wait().unwrap().code().unwrap_or(-1);
        let mut stderr = String::new();
        if let Some(mut pipe) = self.child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        (code, stderr)
    }
}

/// The running test app: its stop switch, the listener task, its data folder and the broker.
type App = (
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<std::io::Result<()>>,
    tempfile::TempDir,
    Arc<Broker<SimpleHost>>,
);

fn start_app(profile: &str) -> App {
    // SAFETY: only this test binary reads the variables, before the pipe is created.
    unsafe { std::env::set_var("LOCALPASS_PROFILE", profile) };
    #[cfg(target_os = "linux")]
    unsafe {
        std::env::set_var("XDG_RUNTIME_DIR", runtime_dir())
    };
    let dir = tempfile::tempdir().unwrap();
    let mut config = EngineConfig::new(dir.path(), "test");
    config.kdf = KdfParams::insecure_for_tests();
    config.sync.mdns = false;
    let engine = Engine::open(
        config,
        Arc::new(FileSecretStore::new(dir.path().join("device.key"))),
    )
    .unwrap();
    engine.create_vault("test master pw", "Test PC").unwrap();
    let host = Arc::new(SimpleHost {
        engine,
        clients: MemoryClientStore::default(),
    });
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let broker = Broker::new(host);
    let server = tokio::spawn(lp_broker::pipe::serve(broker.clone(), stopped));
    (stop, server, dir, broker)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stdio_protocol_pairs_relays_and_logs_in_again() {
    let profile = format!("nmhost-{}", std::process::id());
    let (stop, server, _dir, broker) = start_app(&profile);
    tokio::time::sleep(Duration::from_millis(300)).await;
    broker.open_pairing(None).unwrap();

    let result = tokio::task::spawn_blocking(move || {
        // Pair: the code first, then the credentials, then requests on the same port.
        let mut helper = Helper::start(&allowed_origin(), &profile);
        helper.send(&json!({"t": "pair", "name": "Chrome extension"}));
        let shown = helper.recv().unwrap();
        assert_eq!(shown["t"], "pairing", "{shown}");
        assert_eq!(shown["code"].as_str().unwrap().len(), 6);
        let paired = helper.recv().unwrap();
        assert_eq!(paired["t"], "paired", "{paired}");
        assert_eq!(paired["status"], "unlocked");
        let client_id = paired["clientId"].as_str().unwrap().to_string();
        let secret = paired["secret"].as_str().unwrap().to_string();
        helper.send(&json!({"t": "req", "body": {"id": 1, "op": "status"}}));
        let reply = helper.recv().unwrap();
        assert_eq!(reply["t"], "res");
        assert_eq!(reply["body"]["id"], 1);
        assert_eq!(reply["body"]["result"]["status"], "unlocked");
        // The browser closing the port ends the helper cleanly, and nothing was logged.
        let (code, stderr) = helper.finish_with_stderr();
        assert_eq!(code, 0);
        assert!(!stderr.contains(&secret), "the secret reached stderr");

        // A second helper logs in with the stored secret.
        let mut helper = Helper::start(&allowed_origin(), &profile);
        helper.send(&json!({"t": "open", "clientId": client_id, "secret": secret}));
        let ready = helper.recv().unwrap();
        assert_eq!(ready["t"], "ready", "{ready}");
        assert_eq!(ready["status"], "unlocked");
        helper.send(&json!({"t": "req", "body": {"id": 7, "op": "status"}}));
        assert_eq!(helper.recv().unwrap()["body"]["id"], 7);
        let (code, stderr) = helper.finish_with_stderr();
        assert_eq!(code, 0);
        assert!(!stderr.contains(&secret), "the secret reached stderr");

        // A wrong secret is refused and never turns into a pairing.
        let mut helper = Helper::start(&allowed_origin(), &profile);
        let wrong = lp_core::passkey::b64u::encode(&[3u8; 32]);
        helper.send(&json!({"t": "open", "clientId": client_id, "secret": wrong}));
        let refused = helper.recv().unwrap();
        assert_eq!(refused["t"], "error");
        assert_eq!(refused["code"], "authFailed");
        // The window was used up by the first pairing: asking to pair now is refused.
        helper.send(&json!({"t": "pair", "name": "Chrome extension"}));
        assert_eq!(helper.recv().unwrap()["code"], "pairingClosed");
        assert_eq!(helper.finish(), 0);

        // What an extension from before protocol 2 sends first.
        let mut helper = Helper::start(&allowed_origin(), &profile);
        helper.send(
            &json!({"type": "hello", "v": 1, "name": "Chrome extension", "kind": "extension"}),
        );
        let old = helper.recv().unwrap();
        assert_eq!(old["t"], "error");
        assert_eq!(old["code"], "updateRequired");
        assert!(helper.recv().is_none(), "the helper ends");
        helper.finish()
    })
    .await
    .unwrap();
    assert_eq!(result, 0);
    stop.send(true).unwrap();
    server.await.unwrap().unwrap();
}

#[test]
fn the_helper_refuses_other_extensions() {
    let mut helper = Helper::start("chrome-extension://someotherextensionid/", "nmhost-refuse");
    let reply = helper.recv().expect("a refusal message");
    assert_eq!(reply["t"], "error");
    assert_eq!(reply["code"], "forbidden");
    assert_eq!(helper.finish(), 1);
}

#[test]
fn the_helper_reports_that_the_app_is_not_running() {
    let mut helper = Helper::start(&allowed_origin(), "nmhost-no-app");
    let secret = lp_core::passkey::b64u::encode(&[0u8; 32]);
    helper.send(&json!({"t": "open", "clientId": "someone", "secret": secret}));
    let reply = helper.recv().expect("an error message");
    assert_eq!(reply["t"], "error");
    assert_eq!(reply["code"], "appNotRunning");
    assert_eq!(helper.finish(), 0);
}
