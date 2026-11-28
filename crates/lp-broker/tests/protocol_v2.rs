//! Broker protocol version 2 (9.3c, audit L-5 and L-10): the encrypted channel, the pairing window
//! and the refusal of older clients, end to end against the real broker with a scripted host.

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use lp_broker::channel::{self, MAX_CHUNK};
use lp_broker::client::{Client, ClientError, Credentials};
use lp_broker::framing::{MAX_MESSAGE, read_message, write_message};
use lp_broker::protocol::ServerMessage;
use lp_broker::{ClientKind, ClientRecord, ClientStore};
use lp_core::passkey::b64u;
use lp_engine::VaultStatus;
use serde_json::json;
use tokio::io::{AsyncWriteExt, DuplexStream};
use zeroize::Zeroizing;

/// Nothing at all was asked of the user (or the OS) on behalf of a client.
fn nobody_was_asked(s: &Setup) {
    assert!(
        s.host.prompts.lock().unwrap().is_empty(),
        "a pairing prompt"
    );
    assert_eq!(s.host.unlocks.load(Ordering::SeqCst), 0, "an unlock prompt");
    assert_eq!(s.host.verifies.load(Ordering::SeqCst), 0, "a user check");
}

fn pre_upgrade_client(s: &Setup) -> Credentials {
    // As a version 1 pairing left it: an id and a 32-byte secret in the client store.
    let secret = vec![0x5a; 32];
    s.host
        .clients
        .insert(ClientRecord {
            id: "pre-upgrade-client".into(),
            name: "Chrome extension".into(),
            kind: ClientKind::Extension,
            secret: secret.clone(),
            created_ms: 1,
            last_used_ms: 1,
        })
        .unwrap();
    Credentials {
        client_id: "pre-upgrade-client".into(),
        secret: Zeroizing::new(secret),
    }
}

/// What a relay between the client and the app does with the client's frames.
#[derive(Clone, Copy, Default)]
struct Meddle {
    /// Flip the last byte of the client's frame with this index (0 is the hello).
    flip: Option<usize>,
}

/// Every byte the relay forwarded, each way.
#[derive(Clone, Default)]
struct Seen {
    up: Arc<Mutex<Vec<u8>>>,
    down: Arc<Mutex<Vec<u8>>>,
}

/// A connection to the broker through a relay that sees (and may change) every frame, as a
/// same-user process in the middle of the pipe could.
fn relayed(s: &Setup, meddle: Meddle) -> (DuplexStream, Seen) {
    let (client, mut relay_client_side) = tokio::io::duplex(1 << 20);
    let mut relay_server_side = connect_stream(s);
    let seen = Seen::default();
    let record = seen.clone();
    tokio::spawn(async move {
        let (mut from_client, mut to_client) = tokio::io::split(&mut relay_client_side);
        let (mut from_server, mut to_server) = tokio::io::split(&mut relay_server_side);
        let up = async {
            let mut n = 0;
            while let Ok(Some(mut frame)) = read_message(&mut from_client).await {
                record.up.lock().unwrap().extend_from_slice(&frame);
                if meddle.flip == Some(n) {
                    let last = frame.len() - 1;
                    frame[last] ^= 0x01;
                }
                n += 1;
                if write_message(&mut to_server, &frame).await.is_err() {
                    break;
                }
            }
            let _ = to_server.shutdown().await;
        };
        let down = async {
            while let Ok(Some(frame)) = read_message(&mut from_server).await {
                record.down.lock().unwrap().extend_from_slice(&frame);
                if write_message(&mut to_client, &frame).await.is_err() {
                    break;
                }
            }
            let _ = to_client.shutdown().await;
        };
        tokio::join!(up, down);
    });
    (client, seen)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn a_pairing_made_before_the_upgrade_keeps_working() {
    let s = setup(false, false);
    let credentials = pre_upgrade_client(&s);
    let mut c = Client::connect(
        connect_stream(&s),
        &options(ClientKind::Extension),
        &credentials,
    )
    .await
    .expect("the stored secret still logs in");
    assert_eq!(
        ok(c.request(&json!({"op": "status"})).await)["status"],
        "unlocked"
    );
    nobody_was_asked(&s);
}

#[tokio::test]
async fn a_wrong_secret_never_reaches_pairing_or_any_prompt_and_backs_off() {
    let s = setup(false, false);
    let credentials = pre_upgrade_client(&s);
    // Even with the pairing window open and the vault locked.
    open_window(&s);
    let wrong = Credentials {
        client_id: credentials.client_id.clone(),
        secret: Zeroizing::new(vec![1; 32]),
    };
    let refused =
        Client::connect(connect_stream(&s), &options(ClientKind::Extension), &wrong).await;
    assert!(matches!(refused, Err(ClientError::Unpaired)), "{refused:?}");
    s.host.engine.lock();
    for _ in 0..2 {
        let refused =
            Client::connect(connect_stream(&s), &options(ClientKind::Extension), &wrong).await;
        assert!(matches!(refused, Err(ClientError::Unpaired)), "{refused:?}");
    }
    nobody_was_asked(&s);
    assert_eq!(s.host.clients.list().len(), 1, "nothing was paired");
    assert_eq!(s.host.engine.status(), VaultStatus::Locked);
    s.host.engine.unlock(MASTER).unwrap();

    // Three failures in a row: the client has to wait, even with the right secret.
    let waiting = Client::connect(
        connect_stream(&s),
        &options(ClientKind::Extension),
        &credentials,
    )
    .await;
    assert!(
        matches!(&waiting, Err(ClientError::Remote { code, .. }) if code == "retryLater"),
        "{waiting:?}"
    );
}

#[tokio::test]
async fn a_paired_client_that_names_another_kind_is_refused() {
    let s = setup(false, false);
    // Paired as an extension; the right secret with a provider hello is still refused.
    let credentials = pre_upgrade_client(&s);
    open_window(&s);
    let refused = Client::connect(
        connect_stream(&s),
        &options(ClientKind::Provider),
        &credentials,
    )
    .await;
    assert!(matches!(refused, Err(ClientError::Unpaired)), "{refused:?}");
    nobody_was_asked(&s);
    assert_eq!(s.host.clients.list().len(), 1, "nothing was paired");
    // The kind it was paired as still works.
    Client::connect(
        connect_stream(&s),
        &options(ClientKind::Extension),
        &credentials,
    )
    .await
    .expect("the stored kind logs in");
}

#[tokio::test]
async fn an_unknown_client_with_the_window_closed_is_told_so_and_nobody_is_asked() {
    let s = setup(false, false);
    for locked in [false, true] {
        if locked {
            s.host.engine.lock();
        }
        let outcome = Client::pair(connect_stream(&s), &options(ClientKind::Extension), |_| {
            panic!("no code without a window")
        })
        .await;
        assert!(
            matches!(outcome, Err(ClientError::PairingClosed)),
            "{outcome:?}"
        );
    }
    // By hand: the refusal is plaintext and the connection closes.
    let mut c = Raw::connect(&s);
    c.hello(ClientKind::Extension, "Chrome extension", None)
        .await;
    let mut hs = channel::pair_handshake(true, ClientKind::Extension, "Chrome extension").unwrap();
    c.send_raw(&channel::handshake_frame(&mut hs).unwrap())
        .await;
    assert!(matches!(c.recv_plain().await, ServerMessage::PairingClosed));
    assert!(c.recv_bytes().await.is_none());
    nobody_was_asked(&s);
    assert!(s.host.clients.list().is_empty());
}

#[tokio::test]
async fn a_window_for_the_provider_does_not_pair_an_extension() {
    let s = setup(false, false);
    s.broker.open_pairing(Some(ClientKind::Provider)).unwrap();
    let outcome = Client::pair(connect_stream(&s), &options(ClientKind::Extension), |_| {}).await;
    assert!(matches!(outcome, Err(ClientError::PairingClosed)));
    assert!(
        s.broker.pairing_status().open,
        "still open for the provider"
    );
    let (_c, paired) = Client::pair(connect_stream(&s), &options(ClientKind::Provider), |_| {})
        .await
        .expect("the provider pairs");
    assert_eq!(
        s.host
            .clients
            .get(&paired.credentials.client_id)
            .unwrap()
            .kind,
        ClientKind::Provider
    );
}

#[tokio::test]
async fn pairing_shows_one_code_on_both_sides_and_the_secret_never_travels_in_clear() {
    let s = setup(false, false);
    open_window(&s);
    let (stream, seen) = relayed(&s, Meddle::default());
    let mut shown = None;
    let (_client, paired) = Client::pair(stream, &options(ClientKind::Extension), |code| {
        shown = Some(code.to_string())
    })
    .await
    .expect("pairing works");
    let prompt = s.host.prompts.lock().unwrap()[0].clone();
    assert_eq!(shown.as_deref(), Some(prompt.code.as_str()));
    // The status the UI saw while it waited, and the window closed after the one pairing.
    assert!(!s.broker.pairing_status().open);

    let down = seen.down.lock().unwrap().clone();
    let secret = &paired.credentials.secret;
    assert!(!contains(&down, secret), "the raw secret on the wire");
    assert!(
        !contains(&down, b64u::encode(secret).as_bytes()),
        "the encoded secret on the wire"
    );
    assert!(!contains(&down, paired.credentials.client_id.as_bytes()));
    assert!(
        !contains(&down, prompt.code.as_bytes()),
        "the code is sent encrypted too"
    );
}

#[tokio::test(start_paused = true)]
async fn a_pairing_nobody_answers_times_out_and_closes_the_window() {
    let s = setup(true, false);
    open_window(&s);
    let outcome = Client::pair(connect_stream(&s), &options(ClientKind::Extension), |_| {}).await;
    assert!(matches!(outcome, Err(ClientError::Denied)), "{outcome:?}");
    assert!(!s.broker.pairing_status().open);
    assert!(s.host.clients.list().is_empty());
    let again = Client::pair(connect_stream(&s), &options(ClientKind::Extension), |_| {}).await;
    assert!(matches!(again, Err(ClientError::PairingClosed)));
}

#[tokio::test]
async fn closing_the_window_refuses_a_waiting_pairing() {
    let s = setup(true, false);
    open_window(&s);
    let pairing = tokio::spawn({
        let stream = connect_stream(&s);
        async move { Client::pair(stream, &options(ClientKind::Extension), |_| {}).await }
    });
    eventually("the pairing prompt", || {
        s.host.prompts.lock().unwrap().len() == 1
    })
    .await;
    let status = s.broker.pairing_status();
    assert!(status.open);
    let pending = status.pending.expect("the pending pairing is shown");
    assert_eq!(pending.code, s.host.prompts.lock().unwrap()[0].code);
    s.broker.close_pairing();
    assert!(matches!(pairing.await.unwrap(), Err(ClientError::Denied)));
    assert!(s.host.clients.list().is_empty());
}

#[tokio::test]
async fn a_relay_in_the_middle_can_neither_read_nor_change_requests() {
    let s = setup(false, false);
    let credentials = pre_upgrade_client(&s);

    // Reading: nothing of the request or the answer is visible on the wire.
    let (stream, seen) = relayed(&s, Meddle::default());
    let mut c = Client::connect(stream, &options(ClientKind::Extension), &credentials)
        .await
        .unwrap();
    let saved = ok(c
        .request(
            &json!({"op": "saveLogin", "origin": "https://secret-site.example",
            "username": "alice", "password": "hunter2-very-secret"}),
        )
        .await);
    assert_eq!(saved["status"], "created");
    let up = seen.up.lock().unwrap().clone();
    let down = seen.down.lock().unwrap().clone();
    assert!(!contains(&up, b"hunter2-very-secret"));
    assert!(!contains(&up, b"secret-site"));
    assert!(!contains(&up, b"saveLogin"));
    assert!(!contains(&down, b"created"));
    let items = s.host.engine.list_items(&Default::default()).unwrap().len();

    // Changing: one flipped bit in the first request ends the connection, and nothing is done.
    let (stream, _seen) = relayed(&s, Meddle { flip: Some(2) });
    let mut c = Client::connect(stream, &options(ClientKind::Extension), &credentials)
        .await
        .unwrap();
    let changed = c
        .request(
            &json!({"op": "saveLogin", "origin": "https://other.example",
            "username": "bob", "password": "pw"}),
        )
        .await;
    assert!(
        matches!(changed, Err(ClientError::Closed | ClientError::Io(_))),
        "{changed:?}"
    );
    assert_eq!(
        s.host.engine.list_items(&Default::default()).unwrap().len(),
        items
    );

    // Changing the handshake: the app refuses the client's first message.
    let (stream, _seen) = relayed(&s, Meddle { flip: Some(1) });
    let refused = Client::connect(stream, &options(ClientKind::Extension), &credentials).await;
    assert!(matches!(refused, Err(ClientError::Unpaired)), "{refused:?}");
}

#[tokio::test]
async fn a_relay_that_pairs_with_both_sides_shows_two_different_codes() {
    let s = setup(true, false);
    open_window(&s);
    let (client_end, mut relay) = tokio::io::duplex(1 << 16);
    let pairing = tokio::spawn(async move {
        Client::start_pairing(client_end, &options(ClientKind::Extension))
            .await
            .map(|pending| pending.code().to_string())
    });

    // The relay answers the client with its own handshake...
    let hello = read_message(&mut relay).await.unwrap().unwrap();
    let first = read_message(&mut relay).await.unwrap().unwrap();
    let mut towards_client =
        channel::pair_handshake(false, ClientKind::Extension, "Chrome extension").unwrap();
    channel::read_handshake_frame(&mut towards_client, &first).unwrap();
    write_message(
        &mut relay,
        &channel::handshake_frame(&mut towards_client).unwrap(),
    )
    .await
    .unwrap();
    let client_code = channel::comparison_code(towards_client.get_handshake_hash());
    let (to_client, _) = channel::split(towards_client).unwrap();

    // ... and pairs with the app on its own.
    let mut app = Raw::connect(&s);
    app.send_raw(&hello).await;
    let mut towards_app =
        channel::pair_handshake(true, ClientKind::Extension, "Chrome extension").unwrap();
    app.send_raw(&channel::handshake_frame(&mut towards_app).unwrap())
        .await;
    channel::read_handshake_frame(&mut towards_app, &app.recv_bytes().await.unwrap()).unwrap();
    let (_, mut from_app) = channel::split(towards_app).unwrap();
    let shown = app.recv_sealed(&mut from_app).await.unwrap();
    let app_code = shown["code"].as_str().unwrap().to_string();
    assert_eq!(app_code, s.host.prompts.lock().unwrap()[0].code);

    // Passing the app's code on does not help: the client checks it against its own.
    let forwarded = serde_json::to_vec(&json!({"type": "pairing", "code": app_code})).unwrap();
    for frame in to_client.seal(&forwarded).unwrap() {
        write_message(&mut relay, &frame).await.unwrap();
    }
    let outcome = pairing.await.unwrap();
    assert!(
        matches!(outcome, Err(ClientError::Protocol(_))),
        "{outcome:?}"
    );
    // What the user would compare differs (one chance in a million that it does not).
    assert_ne!(client_code, app_code);
}

#[tokio::test]
async fn replayed_reordered_and_foreign_frames_end_the_connection() {
    let s = setup(false, false);
    let credentials = pre_upgrade_client(&s);

    // Replayed.
    let mut raw = Raw::connect(&s);
    let (sealer, mut opener) = raw.login(&credentials).await;
    let frames = sealer
        .seal(&serde_json::to_vec(&json!({"id": 1, "op": "status"})).unwrap())
        .unwrap();
    raw.send_raw(&frames[0]).await;
    assert_eq!(raw.recv_sealed(&mut opener).await.unwrap()["id"], 1);
    raw.send_raw(&frames[0]).await;
    assert!(raw.recv_bytes().await.is_none(), "a replay closes it");

    // Reordered.
    let mut raw = Raw::connect(&s);
    let (sealer, _opener) = raw.login(&credentials).await;
    let first = sealer.seal(br#"{"id":1,"op":"status"}"#).unwrap();
    let second = sealer.seal(br#"{"id":2,"op":"lock"}"#).unwrap();
    raw.send_raw(&second[0]).await;
    assert!(raw.recv_bytes().await.is_none(), "out of order closes it");
    drop(first);
    assert_eq!(s.host.engine.status(), VaultStatus::Unlocked, "nothing ran");

    // A frame from another session.
    let mut one = Raw::connect(&s);
    let (one_sealer, _o1) = one.login(&credentials).await;
    let mut two = Raw::connect(&s);
    let (_s2, _o2) = two.login(&credentials).await;
    let foreign = one_sealer.seal(br#"{"id":1,"op":"lock"}"#).unwrap();
    two.send_raw(&foreign[0]).await;
    assert!(two.recv_bytes().await.is_none());
    assert_eq!(s.host.engine.status(), VaultStatus::Unlocked);
}

#[tokio::test]
async fn a_message_cut_off_before_its_last_chunk_is_discarded() {
    let s = setup(false, false);
    let credentials = pre_upgrade_client(&s);
    let lock = json!({"id": 1, "op": "lock", "pad": "x".repeat(MAX_CHUNK + 10)});
    let bytes = serde_json::to_vec(&lock).unwrap();

    let mut raw = Raw::connect(&s);
    let (sealer, _opener) = raw.login(&credentials).await;
    let frames = sealer.seal(&bytes).unwrap();
    assert_eq!(frames.len(), 2);
    raw.send_raw(&frames[0]).await;
    raw.stream.shutdown().await.unwrap();
    assert!(raw.recv_bytes().await.is_none());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        s.host.engine.status(),
        VaultStatus::Unlocked,
        "half a request never runs"
    );

    // The whole message does run.
    let mut raw = Raw::connect(&s);
    let (sealer, mut opener) = raw.login(&credentials).await;
    for frame in sealer.seal(&bytes).unwrap() {
        raw.send_raw(&frame).await;
    }
    assert_eq!(raw.recv_sealed(&mut opener).await.unwrap()["id"], 1);
    assert_eq!(s.host.engine.status(), VaultStatus::Locked);
}

#[tokio::test]
async fn a_request_that_grows_past_the_limit_ends_the_connection() {
    let s = setup(false, false);
    let credentials = pre_upgrade_client(&s);
    let mut raw = Raw::connect(&s);
    let (sealer, _opener) = raw.login(&credentials).await;
    // A whole message of the largest size, minus its last chunk, then the start of another: the
    // reassembled request passes 1 MiB.
    let full = sealer.seal(&vec![b' '; MAX_MESSAGE]).unwrap();
    for frame in &full[..full.len() - 1] {
        raw.send_raw(frame).await;
    }
    let more = sealer.seal(&vec![b' '; 2 * MAX_CHUNK]).unwrap();
    raw.send_raw(&more[0]).await;
    assert!(raw.recv_bytes().await.is_none());
    // The client side refuses to send one in the first place, and its connection lives on.
    let mut c = Client::connect(
        connect_stream(&s),
        &options(ClientKind::Extension),
        &credentials,
    )
    .await
    .unwrap();
    let big = json!({"op": "status", "pad": "x".repeat(MAX_MESSAGE)});
    assert_eq!(error_code(c.request(&big).await), "tooLarge");
    assert_eq!(
        ok(c.request(&json!({"op": "status"})).await)["status"],
        "unlocked"
    );
}

#[tokio::test]
async fn an_old_client_is_told_to_update_and_nothing_else_happens() {
    let s = setup(false, false);
    let credentials = pre_upgrade_client(&s);
    open_window(&s);
    for hello in [
        json!({"type": "hello", "v": 1, "name": "Chrome extension", "kind": "extension"}),
        json!({"type": "hello", "v": 1, "name": "Chrome extension", "kind": "extension",
            "clientId": credentials.client_id}),
        json!({"type": "hello", "v": 3, "name": "Future client"}),
    ] {
        let mut c = Raw::connect(&s);
        c.send_json(&hello).await;
        let bytes = c.recv_bytes().await.unwrap();
        assert_eq!(bytes, br#"{"type":"updateRequired","min":2}"#);
        assert!(c.recv_bytes().await.is_none());
    }
    assert!(
        s.broker.pairing_status().open,
        "an old client does not use up the window"
    );
    s.host.engine.lock();
    let mut c = Raw::connect(&s);
    c.send_json(&json!({"type": "hello", "v": 1, "name": "x"}))
        .await;
    assert!(matches!(
        c.recv_plain().await,
        ServerMessage::UpdateRequired { min: 2 }
    ));
    nobody_was_asked(&s);
    assert_eq!(s.host.clients.list().len(), 1);
}

#[tokio::test]
async fn the_window_needs_an_unlocked_vault_and_reports_its_state() {
    let s = setup(false, false);
    assert!(!s.broker.pairing_status().open);
    let status = s.broker.open_pairing(Some(ClientKind::Provider)).unwrap();
    assert!(status.open);
    assert_eq!(status.kind, Some(ClientKind::Provider));
    assert!(status.expires_ms.is_some() && status.pending.is_none());
    s.broker.close_pairing();
    assert!(!s.broker.pairing_status().open);
    s.host.engine.lock();
    let locked = s.broker.open_pairing(None).unwrap_err();
    assert_eq!(locked.code, "locked");
}
