//! Phase 9.1 containment and the Phase 9.2 format 2 engine paths. A vault whose format is
//! older than the engine's current one keeps local inspection and recovery but takes no ops and
//! runs no network sync or pairing. Format 2 is current, so legacy fixtures are made by engines
//! opened with `EngineConfig::with_current_vault_format(LEGACY_VAULT_FORMAT)` and then reopened
//! with the real [`CURRENT_VAULT_FORMAT`].

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use lp_core::crypto::{KdfParams, Key32};
use lp_core::passkey::{PasskeyAssertRequest, PasskeyCreateRequest};
use lp_sync::service::SyncConfig;

use lp_core::clock::MAX_LAMPORT;

use super::*;
use crate::format::{META_VAULT_FORMAT, encode};

const PW: &str = "phone master pw";

fn config(dir: &Path, current: u32) -> EngineConfig {
    let mut c = EngineConfig::new(dir, "test").with_current_vault_format(current);
    c.sync = SyncConfig {
        port: 0,
        bind: std::net::Ipv4Addr::LOCALHOST,
        mdns: false,
        tick: Duration::from_millis(200),
        resync_every: Duration::from_secs(3600),
        addrbook_every: Duration::from_secs(3600),
    };
    c.kdf = KdfParams::insecure_for_tests();
    c.auto_approve_joins = true;
    c
}

fn open(dir: &Path, current: u32) -> Engine {
    Engine::open(
        config(dir, current),
        Arc::new(FileSecretStore::new(dir.join("device.key"))),
    )
    .unwrap()
}

fn port(e: &Engine) -> u16 {
    e.sync_status().port.expect("sync running")
}

fn passkey_request() -> PasskeyCreateRequest {
    PasskeyCreateRequest {
        origin: "https://example.com".into(),
        rp_id: "example.com".into(),
        rp_name: "Example".into(),
        user_handle: b"user-1".to_vec(),
        user_name: "alice".into(),
        user_display_name: "Alice".into(),
        algorithms: vec![-7],
        exclude: vec![],
        user_verified: true,
    }
}

/// Everything that identifies the op log's contents: total count and each author's last seq.
fn log_state(e: &Engine) -> (u64, String, Option<Vec<u8>>) {
    let ctx = e.ctx().unwrap();
    let store = ctx.replica.store();
    (
        store.op_count().unwrap(),
        format!("{:?}", store.version_vector().unwrap()),
        store.meta_get(meta::DEVICE_NAME).unwrap(),
    )
}

fn migration_required(r: Result<impl std::fmt::Debug>) {
    match r {
        Err(EngineError::MigrationRequired) => {}
        other => panic!("expected MigrationRequired, got {other:?}"),
    }
}

/// A legacy phone vault with logins (one with TOTP), a folder, a trashed item and a passkey,
/// paired with a laptop. Returns the laptop, the laptop's device id and the phone's old port.
async fn legacy_pair(phone_dir: &Path, laptop_dir: &Path) -> (Engine, String, u16) {
    let phone = open(phone_dir, LEGACY_VAULT_FORMAT);
    phone.create_vault(PW, "Phone").unwrap();
    phone.start_sync().await.unwrap();
    let folder = phone.save_folder(None, "Work").unwrap();
    phone
        .save_item(&ItemInput {
            title: "Example login".into(),
            username: "alice".into(),
            password: "example-pw-1".into(),
            urls: vec!["https://example.com".into()],
            totp: "JBSWY3DPEHPK3PXP".into(),
            folder: Some(folder),
            ..Default::default()
        })
        .unwrap();
    let old = phone
        .save_item(&ItemInput {
            title: "Old".into(),
            username: "bob".into(),
            password: "old-pw-1".into(),
            urls: vec!["https://old.example".into()],
            ..Default::default()
        })
        .unwrap();
    phone.trash_item(&old).unwrap();
    phone.passkey_create(&passkey_request()).unwrap();

    let invite = phone.invite_start().unwrap();
    let laptop = open(laptop_dir, LEGACY_VAULT_FORMAT);
    laptop
        .join(
            &invite.code,
            &[format!("127.0.0.1:{}", port(&phone))],
            "laptop master pw",
            "Laptop",
        )
        .await
        .unwrap();
    let laptop_id = laptop.device_id().unwrap();
    let old_port = port(&phone);
    phone.stop_sync();
    laptop.stop_sync();
    (laptop, laptop_id, old_port)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migration_required_vault_refuses_every_write_and_all_sync() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, laptop_id, old_port) = legacy_pair(pd.path(), ld.path()).await;

    let phone = open(pd.path(), CURRENT_VAULT_FORMAT);
    assert_eq!(
        phone.format_state(),
        Some(FormatState::MigrationRequired {
            found: LEGACY_VAULT_FORMAT,
            current: CURRENT_VAULT_FORMAT
        })
    );
    // Sync is refused while locked too (it never needs the vault key).
    migration_required(phone.start_sync().await);
    assert!(!phone.sync_running());
    phone.unlock(PW).unwrap();
    let before = log_state(&phone);

    let items = phone.list_items(&ItemQuery::default()).unwrap();
    let example = items
        .iter()
        .find(|i| i.title == "Example login")
        .unwrap()
        .id
        .clone();
    let trashed = phone
        .list_items(&ItemQuery {
            trash: true,
            ..Default::default()
        })
        .unwrap()[0]
        .id
        .clone();
    let folder = phone.folders().unwrap()[0].id.clone();
    let view = phone.get_item(&example).unwrap();

    // Every write is refused before anything is appended.
    migration_required(phone.save_item(&ItemInput {
        title: "New".into(),
        ..Default::default()
    }));
    migration_required(phone.save_item(&ItemInput {
        id: Some(example.clone()),
        title: "Renamed".into(),
        ..Default::default()
    }));
    migration_required(phone.trash_item(&example));
    migration_required(phone.restore_item(&trashed));
    migration_required(phone.set_favorite(&example, true));
    migration_required(phone.purge_item(&trashed));
    migration_required(phone.empty_trash());
    migration_required(phone.resolve_conflict(&example, "password", "x"));
    migration_required(phone.save_folder(None, "Home"));
    migration_required(phone.save_folder(Some(&folder), "Renamed"));
    migration_required(phone.delete_folder(&folder));
    migration_required(phone.rename_this_device("Renamed phone"));
    migration_required(phone.revoke(&laptop_id));
    migration_required(phone.save_login("https://new.example", "carol", "new-pw-1", None));
    // Even a save that would change nothing answers the same way.
    migration_required(phone.save_login("https://example.com", "alice", "example-pw-1", None));
    migration_required(phone.create_login("https://new.example", "carol", "new-pw-1", None));
    migration_required(phone.update_login_password(&example, "example-pw-2"));
    migration_required(phone.passkey_can_create(&passkey_request()));
    migration_required(phone.passkey_would_replace(&passkey_request()));
    migration_required(phone.passkey_create(&passkey_request()));
    let backup = phone.export_backup("backup password").unwrap();
    migration_required(phone.import_file(&backup, Some("backup password"), None, false));
    migration_required(phone.import_file(b"name,url,username,password\n", None, None, false));
    migration_required(phone.write_device_meta("Phone"));
    // The defensive backstop under every data write.
    {
        let ctx = phone.ctx().unwrap();
        let mut guard = phone.session();
        let s = guard.as_mut().unwrap();
        let hlc = s.tick().unwrap();
        migration_required(Engine::write_data(
            s,
            &ctx,
            DataOp::ItemPurge {
                item: ItemId::parse(&example).unwrap(),
                hlc,
            },
        ));
    }

    // No network sync or pairing: nothing listens, dials or advertises.
    migration_required(phone.start_sync().await);
    migration_required(phone.sync_once(Duration::from_millis(10)).await);
    migration_required(phone.sync_now().await);
    let laptop_addr: SocketAddr = format!("127.0.0.1:{old_port}").parse().unwrap();
    migration_required(phone.sync_with(laptop_addr, false).await);
    migration_required(phone.add_manual_peer("127.0.0.1:7000", false));
    migration_required(phone.invite_start());
    migration_required(phone.invite_respond(1, true));
    assert!(!phone.sync_running());
    assert!(phone.sync_status().port.is_none());

    // A peer that tries the phone's old address finds nobody, and nothing reaches the phone.
    laptop.start_sync().await.unwrap();
    laptop
        .save_item(&ItemInput {
            title: "From laptop".into(),
            ..Default::default()
        })
        .unwrap();
    let phone_addr: SocketAddr = format!("127.0.0.1:{old_port}").parse().unwrap();
    assert!(laptop.sync_with(phone_addr, false).await.is_err());
    laptop.stop_sync();

    assert_eq!(log_state(&phone), before, "the op log must be unchanged");
    assert_eq!(phone.get_item(&example).unwrap().title, view.title);
    assert_eq!(phone.device_name().as_deref(), Some("Phone"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migration_required_vault_keeps_local_inspection_and_recovery() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (_laptop, _, _) = legacy_pair(pd.path(), ld.path()).await;

    let phone = open(pd.path(), CURRENT_VAULT_FORMAT);
    assert_eq!(phone.status(), VaultStatus::Locked);
    assert!(phone.verify_password(PW).unwrap());
    assert!(!phone.verify_password("not the password").unwrap());
    phone.unlock(PW).unwrap();
    let before = log_state(&phone);

    let items = phone.list_items(&ItemQuery::default()).unwrap();
    let example = items
        .iter()
        .find(|i| i.title == "Example login")
        .unwrap()
        .id
        .clone();
    assert_eq!(phone.get_item(&example).unwrap().username, "alice");
    assert_eq!(
        phone.field_secret(&example, "password").unwrap().as_str(),
        "example-pw-1"
    );
    assert!(phone.totp_code(&example).is_ok());
    assert!(Engine::generate_password(&Default::default()).is_ok());
    assert_eq!(phone.folders().unwrap().len(), 1);
    assert_eq!(phone.devices().unwrap().len(), 2);
    assert_eq!(phone.find_logins("https://example.com").unwrap().len(), 1);
    assert_eq!(
        phone
            .fill_login(&example, "https://example.com")
            .unwrap()
            .password,
        "example-pw-1"
    );
    assert!(
        phone
            .fill_login_anywhere(&example, "https://other.example")
            .is_ok()
    );
    assert!(phone.login_label(&example).is_ok());
    assert!(!phone.search_logins("exam", 10).unwrap().is_empty());
    assert!(
        phone
            .plan_save_login("https://example.com", "alice", "example-pw-1")
            .is_ok()
    );
    assert!(phone.find_duplicate_logins(false).is_ok());
    let candidates = phone
        .passkey_candidates("https://example.com", "example.com", &[])
        .unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(phone.passkey_list_all().unwrap().len(), 1);
    let assertion = phone
        .passkey_assert(&PasskeyAssertRequest {
            origin: "https://example.com".into(),
            rp_id: "example.com".into(),
            item_id: candidates[0].item_id.clone(),
            client_data_hash: vec![7; 32],
            user_verified: true,
        })
        .unwrap();
    assert!(!assertion.signature.is_empty());
    assert!(phone.export_json().unwrap().contains("Example login"));
    assert!(!phone.export_items(false).unwrap().is_empty());
    assert_eq!(phone.passkeys_left_out_of_plain_export().unwrap(), 1);
    let backup = phone.export_backup("backup password").unwrap();
    assert!(!phone.catch_up().unwrap());
    let _ = phone.sync_status();

    // Local key rewrapping writes no op.
    phone.change_master_password(PW, "new phone pw").unwrap();
    let quick = Key32::random().unwrap();
    phone.quick_unlock_enable(&quick).unwrap();
    phone.lock();
    assert_eq!(phone.status(), VaultStatus::Locked);
    phone.unlock_quick(&quick).unwrap();
    phone.lock();
    phone.unlock("new phone pw").unwrap();
    phone.quick_unlock_disable().unwrap();
    assert!(!phone.quick_unlock_enabled());
    assert_eq!(log_state(&phone), before, "reading must not append ops");

    // The backup restores into a fresh engine with the default (current) format.
    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh = open(fresh_dir.path(), CURRENT_VAULT_FORMAT);
    fresh.create_vault("fresh master pw", "Fresh").unwrap();
    assert_eq!(fresh.format_state(), Some(FormatState::Current));
    let report = fresh
        .import_file(&backup, Some("backup password"), None, false)
        .unwrap();
    assert!(report.imported >= 2, "{report:?}");
    let restored = fresh.list_items(&ItemQuery::default()).unwrap();
    assert!(restored.iter().any(|i| i.title == "Example login"));
    assert_eq!(fresh.passkey_list_all().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_from_a_newer_build_is_not_unlocked_changed_or_synced() {
    let dir = tempfile::tempdir().unwrap();
    {
        let e = open(dir.path(), LEGACY_VAULT_FORMAT);
        e.create_vault(PW, "Phone").unwrap();
        e.store_handle()
            .lock()
            .unwrap()
            .meta_set(META_VAULT_FORMAT, &encode(LEGACY_VAULT_FORMAT + 2))
            .unwrap();
    }
    let e = open(dir.path(), CURRENT_VAULT_FORMAT);
    let unsupported = |r: Result<()>| match r {
        Err(EngineError::UnsupportedVaultFormat { found, supported }) => {
            assert_eq!(
                (found, supported),
                (LEGACY_VAULT_FORMAT + 2, CURRENT_VAULT_FORMAT)
            );
        }
        other => panic!("expected UnsupportedVaultFormat, got {other:?}"),
    };
    assert!(matches!(
        e.format_state(),
        Some(FormatState::Unsupported { .. })
    ));
    assert_eq!(e.status(), VaultStatus::Locked);
    unsupported(e.unlock(PW));
    unsupported(e.verify_password(PW).map(|_| ()));
    unsupported(e.change_master_password(PW, "another pw 1"));
    unsupported(e.unlock_quick(&Key32::random().unwrap()));
    unsupported(e.save_item(&ItemInput::default()).map(|_| ()));
    unsupported(e.start_sync().await);
    unsupported(e.sync_once(Duration::from_millis(10)).await.map(|_| ()));
    assert!(!e.sync_running());
    assert_eq!(e.status(), VaultStatus::Locked);

    // An unreadable marker counts as an unknown newer format.
    drop(e);
    {
        let e = open(dir.path(), CURRENT_VAULT_FORMAT);
        e.store_handle()
            .lock()
            .unwrap()
            .meta_set(META_VAULT_FORMAT, b"??")
            .unwrap();
    }
    let e = open(dir.path(), CURRENT_VAULT_FORMAT);
    assert_eq!(
        e.format_state(),
        Some(FormatState::Unsupported {
            found: u32::MAX,
            supported: CURRENT_VAULT_FORMAT
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_vault_is_created_or_joined_in_a_format_this_build_cannot_write() {
    let dir = tempfile::tempdir().unwrap();
    let e = open(dir.path(), CURRENT_VAULT_FORMAT + 1);
    assert!(matches!(
        e.create_vault(PW, "Phone"),
        Err(EngineError::Unsupported(_))
    ));
    assert_eq!(e.status(), VaultStatus::NoVault);
    assert!(
        e.store_handle()
            .lock()
            .unwrap()
            .meta_get(meta::VAULT_ID)
            .unwrap()
            .is_none()
    );
    // Refused before any discovery or pairing traffic.
    assert!(matches!(
        e.join("12345678", &["127.0.0.1:1".into()], PW, "Phone")
            .await,
        Err(EngineError::Unsupported(_))
    ));
    assert_eq!(e.status(), VaultStatus::NoVault);
    assert!(!e.sync_running());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_sync_stops_when_the_vault_is_not_current() {
    let dir = tempfile::tempdir().unwrap();
    let e = open(dir.path(), LEGACY_VAULT_FORMAT);
    e.create_vault(PW, "Phone").unwrap();
    e.start_sync().await.unwrap();
    assert!(e.sync_running());
    // Cannot happen in practice (the state is fixed when the vault loads): swap the context.
    {
        let mut slot = e.inner.vault.write().unwrap();
        let old = slot.take().unwrap();
        *slot = Some(Arc::new(VaultCtx::new(
            old.vault_id,
            old.me,
            old.replica.clone(),
            old.net.lock().unwrap().clone(),
            format::classify(LEGACY_VAULT_FORMAT, CURRENT_VAULT_FORMAT),
            old.op_version,
            old.generation,
        )));
    }
    migration_required(e.sync_now().await);
    assert!(!e.sync_running());
}

/// Replaces the 9.1 `the_default_build_keeps_legacy_vaults_current_and_writes_no_marker`: the
/// default build now creates format 2 vaults (marker stored with the keys, version 2 ops) and
/// treats every legacy vault (no marker) as migration-required.
#[test]
fn the_default_build_creates_format_2_vaults_and_contains_legacy_ones() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = EngineConfig::new(dir.path(), "test");
    c.kdf = KdfParams::insecure_for_tests();
    assert_eq!(c.current_vault_format(), CURRENT_VAULT_FORMAT);
    assert_eq!(CURRENT_VAULT_FORMAT, LOGICAL_VAULT_FORMAT);
    let e = Engine::open(
        c.clone(),
        Arc::new(FileSecretStore::new(dir.path().join("device.key"))),
    )
    .unwrap();
    assert_eq!(e.format_state(), None);
    e.create_vault(PW, "Phone").unwrap();
    assert_eq!(e.format_state(), Some(FormatState::Current));
    assert_eq!(e.op_version(), Some(OpVersion::V2));
    assert!(!e.device_removal_supported());
    e.save_item(&ItemInput {
        title: "Works".into(),
        ..Default::default()
    })
    .unwrap();
    assert!(e.ensure_writable().is_ok());
    assert_eq!(
        e.store_handle()
            .lock()
            .unwrap()
            .meta_get(META_VAULT_FORMAT)
            .unwrap(),
        Some(encode(LOGICAL_VAULT_FORMAT).to_vec())
    );
    {
        let ctx = e.ctx().unwrap();
        let store = ctx.replica.store();
        // Genesis, device name and the item: every op is version 2.
        assert_eq!(store.op_count().unwrap(), 3);
        for seq in 1..=3 {
            let op = store.get_op(&ctx.me, seq).unwrap().unwrap();
            assert_eq!(op.version(), OpVersion::V2);
            assert_eq!(op.header_bytes()[0], 2);
        }
    }
    drop(e);
    let e = Engine::open(
        c,
        Arc::new(FileSecretStore::new(dir.path().join("device.key"))),
    )
    .unwrap();
    assert_eq!(e.format_state(), Some(FormatState::Current));
    e.unlock(PW).unwrap();
    assert_eq!(e.list_items(&ItemQuery::default()).unwrap().len(), 1);

    // A legacy vault (a test fixture now) has no marker and needs the migration by default.
    let legacy_dir = tempfile::tempdir().unwrap();
    {
        let l = open(legacy_dir.path(), LEGACY_VAULT_FORMAT);
        l.create_vault(PW, "Old").unwrap();
        assert_eq!(l.op_version(), Some(OpVersion::V1));
        assert!(
            l.store_handle()
                .lock()
                .unwrap()
                .meta_get(META_VAULT_FORMAT)
                .unwrap()
                .is_none()
        );
        assert!(l.device_removal_supported());
    }
    let l = open(legacy_dir.path(), CURRENT_VAULT_FORMAT);
    assert_eq!(
        l.format_state(),
        Some(FormatState::MigrationRequired {
            found: LEGACY_VAULT_FORMAT,
            current: CURRENT_VAULT_FORMAT
        })
    );
    assert_eq!(l.op_version(), Some(OpVersion::V1));
    l.unlock(PW).unwrap();
    migration_required(l.save_item(&ItemInput {
        title: "Refused".into(),
        ..Default::default()
    }));
}

/// A legacy store mislabelled as format 2 does not open: its version 1 genesis is not read
/// with version 2 rules.
#[test]
fn a_marker_that_does_not_match_the_log_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    {
        let e = open(dir.path(), LEGACY_VAULT_FORMAT);
        e.create_vault(PW, "Phone").unwrap();
        e.store_handle()
            .lock()
            .unwrap()
            .meta_set(META_VAULT_FORMAT, &encode(LOGICAL_VAULT_FORMAT))
            .unwrap();
    }
    assert!(
        Engine::open(
            config(dir.path(), CURRENT_VAULT_FORMAT),
            Arc::new(FileSecretStore::new(dir.path().join("device.key"))),
        )
        .is_err()
    );
}

fn created_lamport(e: &Engine, id: &str) -> u64 {
    let id = ItemId::parse(id).unwrap();
    e.with_session(|s, _| match s.state.items[&id].created.time {
        OpTime::Logical(l) => Ok(l.lamport),
        other => panic!("expected a logical time, got {other:?}"),
    })
    .unwrap()
}

fn stored_lamport(e: &Engine) -> Option<u64> {
    e.store_handle()
        .lock()
        .unwrap()
        .meta_get(meta::CLOCK_LAMPORT)
        .unwrap()
        .map(|b| u64::from_be_bytes(b.try_into().unwrap()))
}

fn titled(title: &str) -> ItemInput {
    ItemInput {
        title: title.into(),
        ..Default::default()
    }
}

/// The Lamport clock is stored with every local write and survives restarts; a value stored
/// for a write that never reached the log (crash) is not handed out again.
#[test]
fn v2_logical_clock_persists_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let e = open(dir.path(), CURRENT_VAULT_FORMAT);
    e.create_vault(PW, "Phone").unwrap();
    // The device name is lamport 1.
    assert_eq!(stored_lamport(&e), Some(1));
    let a = e.save_item(&titled("A")).unwrap();
    let b = e.save_item(&titled("B")).unwrap();
    assert_eq!(created_lamport(&e, &a), 2);
    assert_eq!(created_lamport(&e, &b), 3);
    assert_eq!(stored_lamport(&e), Some(3));
    drop(e);

    let e = open(dir.path(), CURRENT_VAULT_FORMAT);
    e.unlock(PW).unwrap();
    let c = e.save_item(&titled("C")).unwrap();
    assert_eq!(created_lamport(&e, &c), 4);
    e.lock();

    // A crash after storing the clock but before appending the op: the value is skipped.
    e.store_handle()
        .lock()
        .unwrap()
        .meta_set(meta::CLOCK_LAMPORT, &500u64.to_be_bytes())
        .unwrap();
    e.unlock(PW).unwrap();
    let d = e.save_item(&titled("D")).unwrap();
    assert_eq!(created_lamport(&e, &d), 501);
    e.lock();

    // A lost or damaged stored value never moves the clock below the log.
    e.store_handle()
        .lock()
        .unwrap()
        .meta_delete(meta::CLOCK_LAMPORT)
        .unwrap();
    e.unlock(PW).unwrap();
    let f = e.save_item(&titled("F")).unwrap();
    assert_eq!(created_lamport(&e, &f), 502);
    e.lock();
    e.store_handle()
        .lock()
        .unwrap()
        .meta_set(meta::CLOCK_LAMPORT, b"bad")
        .unwrap();
    e.unlock(PW).unwrap();
    let g = e.save_item(&titled("G")).unwrap();
    assert_eq!(created_lamport(&e, &g), 503);
    assert_eq!(stored_lamport(&e), Some(503));
}

/// Exhaustion is an explicit error before anything is signed or stored.
#[test]
fn v2_exhausted_clock_refuses_writes() {
    let dir = tempfile::tempdir().unwrap();
    let e = open(dir.path(), CURRENT_VAULT_FORMAT);
    e.create_vault(PW, "Phone").unwrap();
    let id = e.save_item(&titled("Before")).unwrap();
    e.lock();
    e.store_handle()
        .lock()
        .unwrap()
        .meta_set(meta::CLOCK_LAMPORT, &MAX_LAMPORT.to_be_bytes())
        .unwrap();
    e.unlock(PW).unwrap();
    let before = log_state(&e);
    for r in [
        e.save_item(&titled("After")).map(|_| ()),
        e.trash_item(&id),
        e.save_folder(None, "Work").map(|_| ()),
        e.rename_this_device("Renamed"),
    ] {
        assert!(matches!(r, Err(EngineError::ClockExhausted)), "{r:?}");
    }
    let (count, vv, _) = log_state(&e);
    assert_eq!((count, vv), (before.0, before.1), "nothing was appended");
    assert_eq!(stored_lamport(&e), Some(MAX_LAMPORT));
    // Reading still works.
    assert_eq!(e.get_item(&id).unwrap().title, "Before");
}

/// A format 2 device cannot join a legacy vault, and a legacy device cannot join a format 2
/// vault: the pairing is refused and the joiner keeps no vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_of_different_formats_do_not_pair() {
    for (inviter_format, joiner_format) in [
        (LEGACY_VAULT_FORMAT, CURRENT_VAULT_FORMAT),
        (CURRENT_VAULT_FORMAT, LEGACY_VAULT_FORMAT),
    ] {
        let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let phone = open(pd.path(), inviter_format);
        phone.create_vault(PW, "Phone").unwrap();
        phone.start_sync().await.unwrap();
        let invite = phone.invite_start().unwrap();
        let laptop = open(ld.path(), joiner_format);
        let err = laptop
            .join(
                &invite.code,
                &[format!("127.0.0.1:{}", port(&phone))],
                "laptop master pw",
                "Laptop",
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("different format"), "{err}");
        assert_eq!(laptop.status(), VaultStatus::NoVault);
        assert!(
            laptop
                .store_handle()
                .lock()
                .unwrap()
                .meta_get(meta::VAULT_ID)
                .unwrap()
                .is_none()
        );
        phone.stop_sync();
    }
}

/// Moved from `tests/scenario.rs` (`revoked_device_is_refused_everywhere`): revocation is
/// legacy behaviour now, so it runs on an explicit legacy fixture. Format 2 refuses `revoke`
/// (see `scenario.rs`, `removing_a_device_is_refused_in_format_2`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_revoked_device_is_refused_everywhere() {
    let (pd, hd, wd) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let addr = |e: &Engine| format!("127.0.0.1:{}", port(e));
    let phone = open(pd.path(), LEGACY_VAULT_FORMAT);
    phone.create_vault("phone master pw", "Phone").unwrap();
    phone.start_sync().await.unwrap();
    let home = open(hd.path(), LEGACY_VAULT_FORMAT);
    home.join(
        &phone.invite_start().unwrap().code,
        &[addr(&phone)],
        "home master pw",
        "Home",
    )
    .await
    .unwrap();
    let work = open(wd.path(), LEGACY_VAULT_FORMAT);
    work.join(
        &phone.invite_start().unwrap().code,
        &[addr(&phone)],
        "work master pw",
        "Work",
    )
    .await
    .unwrap();
    home.sync_with(addr(&phone).parse().unwrap(), false)
        .await
        .unwrap();

    // The work laptop is lost; the home laptop revokes it.
    let work_id = work.device_id().unwrap();
    assert!(
        home.devices()
            .unwrap()
            .iter()
            .any(|d| d.id == work_id && d.removable)
    );
    home.revoke(&work_id).unwrap();
    let status = |e: &Engine| {
        e.devices()
            .unwrap()
            .into_iter()
            .find(|d| d.id == work_id)
            .unwrap()
            .status
    };
    assert_eq!(status(&home), "revoked");

    // The revocation reaches the phone, which then refuses the work laptop too.
    home.sync_with(addr(&phone).parse().unwrap(), false)
        .await
        .unwrap();
    assert_eq!(status(&phone), "revoked");
    for target in [&phone, &home] {
        let err = work
            .sync_with(addr(target).parse().unwrap(), false)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                EngineError::Sync(lp_sync::SyncError::Remote(_) | lp_sync::SyncError::Revoked)
            ),
            "unexpected error: {err}"
        );
    }
}
