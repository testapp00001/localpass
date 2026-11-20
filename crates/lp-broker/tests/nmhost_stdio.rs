//! The native-messaging helper's stdio protocol (9.3c) in process: `serve_browser` with in-memory
//! streams for the browser's stdin/stdout and the real broker behind it.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use lp_broker::ClientStore;
use lp_broker::framing::{read_message, write_message};
use lp_core::passkey::b64u;
use serde_json::{Value, json};
use tokio::io::DuplexStream;
use tokio::task::JoinHandle;

/// The extension's end of a helper: what it writes to the helper's stdin and reads from its
/// stdout.
struct Port {
    to_helper: DuplexStream,
    from_helper: DuplexStream,
    helper: JoinHandle<i32>,
}

impl Port {
    fn start(s: &Setup) -> Self {
        let (to_helper, stdin) = tokio::io::duplex(1 << 20);
        let (stdout, from_helper) = tokio::io::duplex(1 << 20);
        let broker = s.broker.clone();
        let helper = tokio::spawn(async move {
            lp_broker::nmhost::serve_browser(stdin, stdout, move || {
                let (client, server) = tokio::io::duplex(1 << 16);
                let broker = broker.clone();
                tokio::spawn(async move { broker.serve(server).await });
                async move { Ok(client) }
            })
            .await
        });
        Self {
            to_helper,
            from_helper,
            helper,
        }
    }

    async fn send(&mut self, value: &Value) {
        write_message(&mut self.to_helper, &serde_json::to_vec(value).unwrap())
            .await
            .unwrap();
    }

    async fn recv(&mut self) -> Option<Value> {
        let frame =
            tokio::time::timeout(Duration::from_secs(5), read_message(&mut self.from_helper))
                .await
                .expect("timed out waiting for the helper")
                .ok()??;
        Some(serde_json::from_slice(&frame).unwrap())
    }

    async fn close(self) -> i32 {
        drop(self.to_helper);
        tokio::time::timeout(Duration::from_secs(5), self.helper)
            .await
            .expect("the helper ends when the port closes")
            .unwrap()
    }
}

/// Pairs through the helper and returns the port (ready for requests) and the credentials.
async fn pair_through(s: &Setup) -> (Port, String, String) {
    open_window(s);
    let mut port = Port::start(s);
    port.send(&json!({"t": "pair", "name": "Chrome extension"}))
        .await;
    let shown = port.recv().await.unwrap();
    assert_eq!(shown["t"], "pairing", "{shown}");
    assert_eq!(
        shown["code"],
        s.host.prompts.lock().unwrap().last().unwrap().code.as_str(),
        "the extension shows the code the app shows"
    );
    let paired = port.recv().await.unwrap();
    assert_eq!(paired["t"], "paired", "{paired}");
    assert_eq!(paired["status"], "unlocked");
    let id = paired["clientId"].as_str().unwrap().to_string();
    let secret = paired["secret"].as_str().unwrap().to_string();
    assert_eq!(b64u::decode(&secret).unwrap().len(), 32);
    (port, id, secret)
}

#[tokio::test]
async fn pairing_then_requests_on_the_same_port_and_logging_in_again() {
    let s = setup(false, false);
    let (mut port, id, secret) = pair_through(&s).await;
    port.send(&json!({"t": "req", "body": {"id": 1, "op": "status"}}))
        .await;
    let reply = port.recv().await.unwrap();
    assert_eq!(reply["t"], "res");
    assert_eq!(reply["body"]["id"], 1);
    assert_eq!(reply["body"]["result"]["status"], "unlocked");
    // A request the app does not know is answered by the app, as before.
    port.send(&json!({"t": "req", "body": {"id": 2, "op": "nope"}}))
        .await;
    assert_eq!(
        port.recv().await.unwrap()["body"]["error"]["code"],
        "unsupported"
    );
    assert_eq!(port.close().await, 0);

    let mut port = Port::start(&s);
    port.send(&json!({"t": "open", "clientId": id, "secret": secret}))
        .await;
    let ready = port.recv().await.unwrap();
    assert_eq!(ready["t"], "ready", "{ready}");
    assert_eq!(ready["status"], "unlocked");
    assert_eq!(ready["appVersion"], env!("CARGO_PKG_VERSION"));
    port.send(&json!({"t": "req", "body": {"id": 5, "op": "lock"}}))
        .await;
    assert_eq!(
        port.recv().await.unwrap()["body"]["result"]["status"],
        "locked"
    );
    assert_eq!(port.close().await, 0);
}

#[tokio::test]
async fn a_wrong_secret_is_refused_and_never_turns_into_pairing() {
    let s = setup(false, false);
    let (port, id, _secret) = pair_through(&s).await;
    port.close().await;
    let prompts = s.host.prompts.lock().unwrap().len();

    let mut port = Port::start(&s);
    let wrong = b64u::encode(&[9u8; 32]);
    port.send(&json!({"t": "open", "clientId": id, "secret": wrong}))
        .await;
    let refused = port.recv().await.unwrap();
    assert_eq!(refused["t"], "error");
    assert_eq!(refused["code"], "authFailed");
    // The helper stays for another try, and asking to pair is a separate, explicit step that
    // needs the window.
    port.send(&json!({"t": "pair", "name": "Chrome extension"}))
        .await;
    assert_eq!(port.recv().await.unwrap()["code"], "pairingClosed");
    // Malformed credentials.
    port.send(&json!({"t": "open", "clientId": id, "secret": "c2hvcnQ"}))
        .await;
    assert_eq!(port.recv().await.unwrap()["code"], "invalid");
    // Requests before `ready` are not relayed.
    port.send(&json!({"t": "req", "body": {"id": 1, "op": "status"}}))
        .await;
    assert_eq!(port.recv().await.unwrap()["code"], "invalid");
    assert_eq!(s.host.prompts.lock().unwrap().len(), prompts);
    assert_eq!(s.host.unlocks.load(Ordering::SeqCst), 0);
    assert_eq!(s.host.clients.list().len(), 1);
}

#[tokio::test]
async fn messages_of_an_old_extension_get_update_required() {
    let s = setup(false, false);
    open_window(&s);
    for old in [
        json!({"type": "hello", "v": 1, "name": "Chrome extension", "kind": "extension"}),
        json!({"id": 1, "op": "status"}),
        json!({"type": "pair"}),
    ] {
        let mut port = Port::start(&s);
        port.send(&old).await;
        let reply = port.recv().await.unwrap();
        assert_eq!(reply["t"], "error");
        assert_eq!(reply["code"], "updateRequired");
        assert!(port.recv().await.is_none(), "the helper ends");
        assert_eq!(port.close().await, 0);
    }
    assert!(s.host.prompts.lock().unwrap().is_empty());
    assert!(s.broker.pairing_status().open, "nothing reached the app");
}

#[tokio::test]
async fn a_message_while_the_user_decides_cancels_the_pairing() {
    let s = setup(true, false);
    open_window(&s);
    let mut port = Port::start(&s);
    port.send(&json!({"t": "pair", "name": "Chrome extension"}))
        .await;
    assert_eq!(port.recv().await.unwrap()["t"], "pairing");
    eventually("the pairing prompt", || {
        s.host.prompts.lock().unwrap().len() == 1
    })
    .await;
    port.send(&json!({"t": "cancel"})).await;
    assert_eq!(port.recv().await.unwrap()["code"], "cancelled");
    eventually("the prompt to be withdrawn", || {
        s.host.cancelled.approvals.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(s.host.clients.list().is_empty());
}

#[tokio::test]
async fn a_refused_pairing_and_a_closed_window_are_reported() {
    let s = setup(false, false);
    let mut port = Port::start(&s);
    port.send(&json!({"t": "pair", "name": "Chrome extension"}))
        .await;
    assert_eq!(port.recv().await.unwrap()["code"], "pairingClosed");

    s.host.approve.store(false, Ordering::SeqCst);
    open_window(&s);
    port.send(&json!({"t": "pair", "name": "Chrome extension"}))
        .await;
    assert_eq!(port.recv().await.unwrap()["t"], "pairing");
    assert_eq!(port.recv().await.unwrap()["code"], "denied");
    assert!(s.host.clients.list().is_empty());
}

#[tokio::test]
async fn the_app_going_away_is_reported() {
    let s = setup(false, false);
    let (mut port, id, _) = pair_through(&s).await;
    s.host.clients.remove(&id).unwrap();
    s.broker.revoke(&id);
    let gone = port.recv().await.unwrap();
    assert_eq!(gone["t"], "error");
    assert_eq!(gone["code"], "appClosed");
}
