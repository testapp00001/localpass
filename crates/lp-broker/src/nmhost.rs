//! The native-messaging helper. A browser starts it when the extension connects. It ends the
//! broker's encrypted channel (protocol version 2, [`crate::protocol`]) itself and speaks a small
//! JSON protocol to the extension over native-messaging stdio (4-byte little-endian length and
//! JSON, which only the browser that started it can read or write):
//!
//! ```text
//! extension -> helper                         helper -> extension
//! {"t":"open","clientId":..,"secret":..}      {"t":"ready","status":..,"appVersion":..}
//!                                             | {"t":"error","code":"authFailed"|...}
//! {"t":"pair","name":..}                      {"t":"pairing","code":"123456"}
//!                                             then {"t":"paired","clientId":..,"secret":..,"status":..}
//!                                             | {"t":"error","code":"pairingClosed"|"denied"|"busy"|...}
//! {"t":"req","body":{"id":1,"op":..}}         {"t":"res","body":{"id":1,"ok":..}}   (after ready/paired)
//! ```
//!
//! `secret` is the client secret in base64url without padding (32 bytes). Anything an older
//! extension sends (a `type` hello, a bare request) gets `{"t":"error","code":"updateRequired"}`
//! and the helper ends. The secret is never logged. See `docs/handoff-phase9.md`, "9.3c-1", for
//! every error code.
//!
//! The helper is not a separate program: `localpass.exe` runs this when the browser starts it
//! (the browser passes the extension's origin as the first argument).

use std::future::Future;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::client::{Client, ClientError, Credentials, Options};
use crate::clients::ClientKind;
use crate::framing::{MAX_MESSAGE, read_message, write_message};

/// The fixed id of the LocalPass extension: Chrome and Edge derive it from the public key in
/// `extension/manifest.json`, so every unpacked copy gets the same one. Only this extension is
/// listed in the native-messaging manifest, and the helper checks it again.
pub const EXTENSION_ID: &str = "khlgdnhadbjfghhonaohnhdmedgnenlc";

/// The name of the native-messaging host the extension asks for.
pub const HOST_NAME: &str = "app.localpass.host";

/// The fixed id of the Firefox build of the extension (`browser_specific_settings.gecko.id` in
/// the generated Firefox manifest). Firefox only lets the add-ons listed in `allowed_extensions`
/// start the helper, and the helper checks it again.
pub const FIREFOX_EXTENSION_ID: &str = "localpass@localpass.local";

/// Longest client name the helper passes on (the app shows at most 60 characters).
const MAX_NAME: usize = 200;

/// The file name of the host manifest. Firefox passes the manifest's path as the first argument.
fn manifest_file_name() -> String {
    format!("{HOST_NAME}.json")
}

/// Whether `args` (the full command line) are those of a browser starting a native host.
/// Chrome and Edge pass `<chrome-extension://id/>`; Firefox passes `<manifest path> <add-on id>`.
pub fn is_native_host_invocation(args: &[String]) -> bool {
    args.get(1).is_some_and(|a| {
        a.starts_with("chrome-extension://")
            || a.starts_with("moz-extension://")
            || (args.len() >= 3 && is_firefox_manifest(a))
    })
}

fn is_firefox_manifest(arg: &str) -> bool {
    std::path::Path::new(arg)
        .file_name()
        .is_some_and(|n| n.to_string_lossy() == manifest_file_name())
}

/// Whether the browser that started the helper is one we serve: Chrome/Edge with our extension's
/// origin, or Firefox with our add-on's id.
pub fn is_allowed_caller(args: &[String]) -> bool {
    match args.get(1).map(String::as_str) {
        Some(first) if first == allowed_origin() => true,
        Some(first) if is_firefox_manifest(first) => {
            args.get(2).map(String::as_str) == Some(FIREFOX_EXTENSION_ID)
        }
        _ => false,
    }
}

/// The one origin allowed to talk to the helper (Chrome and Edge).
pub fn allowed_origin() -> String {
    format!("chrome-extension://{EXTENSION_ID}/")
}

/// Starts the app when it isn't running. Returns once the process is spawned.
pub type LaunchApp<'a> = &'a (dyn Fn() -> std::io::Result<()> + Sync);

/// `{"t":"error","code":..,"message":..}` to the extension.
fn error_frame(code: &str, message: &str) -> Vec<u8> {
    json!({"t": "error", "code": code, "message": message})
        .to_string()
        .into_bytes()
}

/// The stdio error code for a failed `open` or `pair`.
fn error_code(e: &ClientError) -> &str {
    match e {
        ClientError::Unpaired => "authFailed",
        ClientError::ServerProofMismatch => "notLocalPass",
        ClientError::UpdateRequired => "updateRequired",
        ClientError::PairingClosed => "pairingClosed",
        ClientError::Denied => "denied",
        ClientError::Busy => "busy",
        ClientError::Locked => "locked",
        // An app older than this helper is still running (an update was installed meanwhile).
        ClientError::Remote { code, .. } if code == "version" => "appOutdated",
        ClientError::Remote { code, .. } => code,
        ClientError::Timeout(_) => "timeout",
        ClientError::Io(_) | ClientError::Closed => "appClosed",
        ClientError::Protocol(_) => "protocol",
    }
}

/// Whether a message from the extension is from an older extension (protocol version 1): a
/// handshake message with `type`, or a bare request with `op`.
fn is_old_message(message: &Value) -> bool {
    message.get("type").is_some() || message.get("op").is_some()
}

/// Runs one browser connection: reads the extension's messages from `from_browser`, answers on
/// `to_browser`, and opens a pipe to the app with `connect` when the extension asks (`open` or
/// `pair`). Returns the process exit code. Public for tests, which pass in-memory streams.
pub async fn serve_browser<I, O, P, C, F>(from_browser: I, mut to_browser: O, connect: C) -> i32
where
    I: AsyncRead + Unpin,
    O: AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin + Send,
    C: Fn() -> F,
    F: Future<Output = std::io::Result<P>>,
{
    // The browser's messages are read in one place and queued, so waiting for the app never
    // leaves half a message read.
    let (queue, mut browser) = mpsc::channel::<Vec<u8>>(8);
    let reader = async move {
        let mut from_browser = from_browser;
        while let Ok(Some(frame)) = read_message(&mut from_browser).await {
            if queue.send(frame).await.is_err() {
                break;
            }
        }
    };
    let work = async {
        loop {
            let Some(frame) = browser.recv().await else {
                return 0; // the browser closed the port
            };
            let Ok(message) = serde_json::from_slice::<Value>(&frame) else {
                let _ = write_message(&mut to_browser, &error_frame("invalid", "not JSON")).await;
                return 0;
            };
            drop(frame);
            match message.get("t").and_then(Value::as_str) {
                Some("open") => {
                    let Some(credentials) = credentials_of(&message) else {
                        let _ = write_message(
                            &mut to_browser,
                            &error_frame("invalid", "open needs clientId and a 32-byte secret"),
                        )
                        .await;
                        continue;
                    };
                    drop(message);
                    let pipe = match connect().await {
                        Ok(pipe) => pipe,
                        Err(e) => {
                            let _ = write_message(&mut to_browser, &not_running(&e)).await;
                            continue;
                        }
                    };
                    let options = Options::new("Browser extension", ClientKind::Extension);
                    match Client::connect(pipe, &options, &credentials).await {
                        Ok(client) => {
                            let ready = json!({
                                "t": "ready",
                                "status": client.status(),
                                "appVersion": client.app_version(),
                            });
                            if write_message(&mut to_browser, ready.to_string().as_bytes())
                                .await
                                .is_err()
                            {
                                return 0;
                            }
                            return relay(client, &mut browser, &mut to_browser).await;
                        }
                        Err(e) => {
                            let _ = write_message(
                                &mut to_browser,
                                &error_frame(error_code(&e), &e.to_string()),
                            )
                            .await;
                        }
                    }
                }
                Some("pair") => {
                    let name = message
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .chars()
                        .take(MAX_NAME)
                        .collect::<String>();
                    let pipe = match connect().await {
                        Ok(pipe) => pipe,
                        Err(e) => {
                            let _ = write_message(&mut to_browser, &not_running(&e)).await;
                            continue;
                        }
                    };
                    let options = Options::new(name, ClientKind::Extension);
                    let pending = match Client::start_pairing(pipe, &options).await {
                        Ok(pending) => pending,
                        Err(e) => {
                            let _ = write_message(
                                &mut to_browser,
                                &error_frame(error_code(&e), &e.to_string()),
                            )
                            .await;
                            continue;
                        }
                    };
                    let shown = json!({"t": "pairing", "code": pending.code()});
                    if write_message(&mut to_browser, shown.to_string().as_bytes())
                        .await
                        .is_err()
                    {
                        return 0;
                    }
                    // Any message from the extension while the user decides cancels the
                    // pairing (the app withdraws its dialog); a closed port ends the helper.
                    let answer = tokio::select! {
                        answer = pending.finish() => Some(answer),
                        message = browser.recv() => match message {
                            None => return 0,
                            Some(_) => None,
                        },
                    };
                    match answer {
                        None => {
                            let _ = write_message(
                                &mut to_browser,
                                &error_frame("cancelled", "the pairing was cancelled"),
                            )
                            .await;
                        }
                        Some(Ok((client, paired))) => {
                            let secret = Zeroizing::new(lp_core::passkey::b64u::encode(
                                &paired.credentials.secret,
                            ));
                            let message = Zeroizing::new(
                                json!({
                                    "t": "paired",
                                    "clientId": paired.credentials.client_id,
                                    "secret": secret.as_str(),
                                    "status": paired.status,
                                })
                                .to_string(),
                            );
                            if write_message(&mut to_browser, message.as_bytes())
                                .await
                                .is_err()
                            {
                                return 0;
                            }
                            return relay(client, &mut browser, &mut to_browser).await;
                        }
                        Some(Err(e)) => {
                            let _ = write_message(
                                &mut to_browser,
                                &error_frame(error_code(&e), &e.to_string()),
                            )
                            .await;
                        }
                    }
                }
                _ if is_old_message(&message) => {
                    let _ = write_message(
                        &mut to_browser,
                        &error_frame(
                            "updateRequired",
                            "this version of the LocalPass extension is too old for the app; update it",
                        ),
                    )
                    .await;
                    return 0;
                }
                _ => {
                    let _ =
                        write_message(&mut to_browser, &error_frame("invalid", "unknown message"))
                            .await;
                    return 0;
                }
            }
        }
    };
    tokio::pin!(reader, work);
    let mut reading = true;
    loop {
        tokio::select! {
            code = &mut work => return code,
            () = &mut reader, if reading => reading = false,
        }
    }
}

fn not_running(e: &std::io::Error) -> Vec<u8> {
    error_frame(
        "appNotRunning",
        &format!("LocalPass is not running and could not be started ({e})"),
    )
}

/// The credentials of an `open` message: a client id and a 32-byte base64url secret.
fn credentials_of(message: &Value) -> Option<Credentials> {
    let client_id = message.get("clientId")?.as_str()?;
    if client_id.is_empty() || client_id.len() > 128 {
        return None;
    }
    let secret = message.get("secret")?.as_str()?;
    let secret = Zeroizing::new(lp_core::passkey::b64u::decode(secret).ok()?);
    (secret.len() == 32).then(|| Credentials {
        client_id: client_id.to_string(),
        secret,
    })
}

/// Relays `req` messages to the app and its answers back as `res`, until either side ends.
async fn relay<S, O>(
    client: Client<S>,
    browser: &mut mpsc::Receiver<Vec<u8>>,
    to_browser: &mut O,
) -> i32
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    O: AsyncWrite + Unpin,
{
    let (mut rx, mut tx) = client.into_split();
    let (answers, mut from_app) = mpsc::channel::<Option<Zeroizing<Vec<u8>>>>(8);
    let app_reader = async move {
        loop {
            let message = rx.recv().await.ok().flatten();
            let end = message.is_none();
            if answers.send(message).await.is_err() || end {
                break;
            }
        }
    };
    let work = async {
        loop {
            tokio::select! {
                frame = browser.recv() => {
                    let Some(frame) = frame else {
                        return 0; // the browser closed the port
                    };
                    let message: Option<Value> = serde_json::from_slice(&frame).ok();
                    let body = match message {
                        Some(Value::Object(mut m))
                            if m.get("t").and_then(Value::as_str) == Some("req") =>
                        {
                            match m.remove("body") {
                                Some(body @ Value::Object(_)) => body,
                                _ => {
                                    let _ = write_message(
                                        to_browser,
                                        &error_frame("invalid", "req needs an object body"),
                                    )
                                    .await;
                                    continue;
                                }
                            }
                        }
                        Some(m) if is_old_message(&m) => {
                            let _ = write_message(
                                to_browser,
                                &error_frame("updateRequired", "this extension is too old"),
                            )
                            .await;
                            return 0;
                        }
                        _ => {
                            let _ = write_message(
                                to_browser,
                                &error_frame("invalid", "unknown message"),
                            )
                            .await;
                            return 0;
                        }
                    };
                    let bytes = Zeroizing::new(serde_json::to_vec(&body).expect("a JSON value serializes"));
                    drop(body);
                    match tx.send(&bytes).await {
                        Ok(()) => {}
                        Err(ClientError::Remote { code, message }) => {
                            let _ = write_message(to_browser, &error_frame(&code, &message)).await;
                        }
                        Err(_) => {
                            let _ = write_message(
                                to_browser,
                                &error_frame("appClosed", "LocalPass closed the connection"),
                            )
                            .await;
                            return 0;
                        }
                    }
                }
                answer = from_app.recv() => {
                    let Some(Some(answer)) = answer else {
                        let _ = write_message(
                            to_browser,
                            &error_frame("appClosed", "LocalPass closed the connection"),
                        )
                        .await;
                        return 0;
                    };
                    let Ok(body) = serde_json::from_slice::<Value>(&answer) else {
                        continue;
                    };
                    let id = body.get("id").cloned();
                    let wrapped = Zeroizing::new(json!({"t": "res", "body": body}).to_string());
                    // Chrome takes at most 1 MiB from a native host: an answer that only fits
                    // without the wrapper becomes `tooLarge`, as the app does for bigger ones.
                    let sent = if wrapped.len() > MAX_MESSAGE {
                        let refusal = json!({"t": "res", "body": {
                            "id": id, "ok": false,
                            "error": {"code": "tooLarge", "message": "the answer is too large to send"},
                        }});
                        write_message(to_browser, refusal.to_string().as_bytes()).await
                    } else {
                        write_message(to_browser, wrapped.as_bytes()).await
                    };
                    if sent.is_err() {
                        return 0;
                    }
                }
            }
        }
    };
    tokio::pin!(app_reader, work);
    let mut reading = true;
    loop {
        tokio::select! {
            code = &mut work => return code,
            () = &mut app_reader, if reading => reading = false,
        }
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub use platform::run;

#[cfg(any(windows, target_os = "linux"))]
mod platform {
    use std::io;
    use std::time::{Duration, Instant};

    use super::{LaunchApp, error_frame, is_allowed_caller, serve_browser};
    use crate::framing::write_message;
    use crate::pipe;

    /// How long to wait for the app's pipe after launching it.
    const APP_START_WAIT: Duration = Duration::from_secs(25);

    /// Runs the helper until the browser or the app closes the connection. Returns the process
    /// exit code.
    pub fn run(args: &[String], launch_app: LaunchApp<'_>) -> i32 {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return 2;
        };
        let code = runtime.block_on(async {
            let mut stdout = tokio::io::stdout();
            if !is_allowed_caller(args) {
                let _ = write_message(
                    &mut stdout,
                    &error_frame("forbidden", "this extension may not use LocalPass"),
                )
                .await;
                return 1;
            }
            serve_browser(tokio::io::stdin(), stdout, || connect_or_start(launch_app)).await
        });
        // The read of stdin runs on a blocking thread that only ends when the browser closes the
        // port: do not wait for it.
        runtime.shutdown_background();
        code
    }

    /// Connects to the app, starting it first if the pipe isn't there.
    async fn connect_or_start(launch_app: LaunchApp<'_>) -> io::Result<pipe::Stream> {
        match pipe::connect().await {
            Ok(client) => return Ok(client),
            Err(e) if !pipe::app_not_running(&e) => return Err(e),
            Err(_) => {}
        }
        launch_app()?;
        let started = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_millis(300)).await;
            match pipe::connect().await {
                Ok(client) => return Ok(client),
                Err(e) if pipe::app_not_running(&e) && started.elapsed() < APP_START_WAIT => {}
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn run(_args: &[String], _launch_app: LaunchApp<'_>) -> i32 {
    eprintln!("the native-messaging helper is only available on Windows and Linux");
    2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_invocations_are_recognised() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(is_native_host_invocation(&args(&[
            "localpass.exe",
            "chrome-extension://abc/",
            "--parent-window=1"
        ])));
        assert!(is_native_host_invocation(&args(&[
            "localpass.exe",
            "moz-extension://abc/"
        ])));
        assert!(!is_native_host_invocation(&args(&["localpass.exe"])));
        assert!(!is_native_host_invocation(&args(&[
            "localpass.exe",
            "--minimized"
        ])));
        assert_eq!(
            allowed_origin(),
            format!("chrome-extension://{EXTENSION_ID}/")
        );
    }

    #[test]
    fn firefox_invocations_are_recognised_and_checked() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let manifest = "/home/me/.mozilla/native-messaging-hosts/app.localpass.host.json";
        let ours = args(&["localpass", manifest, FIREFOX_EXTENSION_ID]);
        assert!(is_native_host_invocation(&ours));
        assert!(is_allowed_caller(&ours));
        // Another add-on id, no id at all, or another manifest file is not ours.
        let other = args(&["localpass", manifest, "evil@example.com"]);
        assert!(is_native_host_invocation(&other));
        assert!(!is_allowed_caller(&other));
        assert!(!is_native_host_invocation(&args(&["localpass", manifest])));
        assert!(!is_allowed_caller(&args(&["localpass", manifest])));
        let wrong_file = args(&["localpass", "/tmp/other.json", FIREFOX_EXTENSION_ID]);
        assert!(!is_native_host_invocation(&wrong_file));
        assert!(!is_allowed_caller(&wrong_file));
        // Chrome's form still works, and only with our extension id.
        let chrome = args(&["localpass", &allowed_origin(), "--parent-window=0"]);
        assert!(is_allowed_caller(&chrome));
        assert!(!is_allowed_caller(&args(&[
            "localpass",
            "chrome-extension://abc/"
        ])));
        assert!(!is_allowed_caller(&args(&["localpass"])));
    }

    #[test]
    fn linux_chrome_invocations_are_recognised_and_checked() {
        // Chrome, Chromium, Brave, Edge and Vivaldi on Linux pass only the caller's origin (no
        // `--parent-window`, which is Windows only).
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let ours = args(&["/usr/bin/localpass", &allowed_origin()]);
        assert!(is_native_host_invocation(&ours));
        assert!(is_allowed_caller(&ours));
        let other = args(&[
            "/usr/bin/localpass",
            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/",
        ]);
        assert!(is_native_host_invocation(&other));
        assert!(!is_allowed_caller(&other));
        // Our id without the trailing slash is not the exact origin Chrome passes.
        let no_slash = args(&[
            "/usr/bin/localpass",
            &format!("chrome-extension://{EXTENSION_ID}"),
        ]);
        assert!(!is_allowed_caller(&no_slash));
    }
}
