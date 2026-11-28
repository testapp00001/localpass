//! Phase 9.2 task 3a: recovery activation on the initiating device, against real engines
//! (temp dirs, fast KDF, loopback sync with mDNS off).

use std::path::Path;
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use lp_core::crypto::sha256;
use lp_core::op::OpClass;
use lp_core::passkey::{PasskeyAssertRequest, PasskeyPublic};
use lp_core::snapshot::VaultSnapshot;
use lp_sync::SyncError;

use super::*;
use crate::generation::{self, STATE_FILE};
use crate::recovery::{Action, Hooks, Step, fingerprint};
use crate::snapshot_tests::{PW, addr, conflicts, login, normal, op_count, open, rich_pair, sync};

/// A paired phone (creator) and laptop, both syncing.
async fn pair(pd: &Path, ld: &Path) -> (Engine, Engine) {
    let phone = open(pd, CURRENT_VAULT_FORMAT);
    phone.create_vault(PW, "Phone").unwrap();
    phone.start_sync().await.unwrap();
    let laptop = open(ld, CURRENT_VAULT_FORMAT);
    laptop
        .join(
            &phone.invite_start().unwrap().code,
            &[addr(&phone)],
            "laptop master pw",
            "Laptop",
        )
        .await
        .unwrap();
    laptop.start_sync().await.unwrap();
    (phone, laptop)
}

/// One device with history, trash, a purge and folders (one deleted).
fn single(dir: &Path) -> Engine {
    let e = open(dir, CURRENT_VAULT_FORMAT);
    e.create_vault(PW, "Phone").unwrap();
    let id = e.save_item(&login("Mail", "pw-1")).unwrap();
    e.update_login_password(&id, "pw-2").unwrap();
    let old = e.save_item(&login("Old", "old-pw")).unwrap();
    e.trash_item(&old).unwrap();
    let gone = e.save_item(&login("Gone", "gone-pw")).unwrap();
    e.purge_item(&gone).unwrap();
    let temp = e.save_folder(None, "Temp").unwrap();
    e.delete_folder(&temp).unwrap();
    e.save_folder(None, "Work").unwrap();
    e
}

async fn recover(e: &Engine) -> RecoveryReport {
    let preview = e.recovery_preview(PW).await.unwrap();
    e.recovery_commit(&preview.token).await.unwrap()
}

/// What must not change when a recovery does not happen.
fn source_state(e: &Engine) -> (u64, String, Option<Vec<u8>>, u64) {
    let ctx = e.ctx().unwrap();
    let store = ctx.replica.store();
    (
        store.op_count().unwrap(),
        format!("{:?}", store.version_vector().unwrap()),
        store.meta_get(meta::KEYS_VAULT).unwrap(),
        ctx.generation,
    )
}

/// Nothing staged, nothing pending, generation 0 active.
fn nothing_staged(dir: &Path) {
    let state = generation::load(dir).unwrap();
    assert_eq!(state.active, 0);
    assert!(state.pending.is_none(), "{state:?}");
    assert!(state.archives.is_empty());
    for g in 1..=3 {
        for f in generation::files(dir, g) {
            assert!(!f.exists(), "{f:?} left behind");
        }
    }
}

fn old_keys(e: &Engine) -> (Key32, Key32, NoisePub, Vec<u8>) {
    let ctx = e.ctx().unwrap();
    let (nk, noise) = ctx.net.lock().unwrap().clone().unwrap();
    let vk = e.with_session(|s, _| Ok(s.vk.clone())).unwrap();
    let salt = ctx
        .replica
        .store()
        .meta_get(meta::KDF_SALT)
        .unwrap()
        .unwrap();
    (vk, nk, noise.public(), salt)
}

type NoisePub = lp_core::ids::NoisePublicKey;

fn proof_of(e: &Engine) -> (NoisePub, Vec<SignedOp>) {
    let ctx = e.ctx().unwrap();
    let noise = ctx.net.lock().unwrap().clone().unwrap().1.public();
    (noise, ctx.replica.membership_proof().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_replaces_identity_and_keys_and_keeps_every_value() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, laptop, shared, created) = rich_pair(pd.path(), ld.path()).await;
    let public = PasskeyPublic::from_cose(&created.public_key).unwrap();
    let source = phone.snapshot().unwrap();
    let before_conflicts = conflicts(&phone);
    let old = phone.ctx().unwrap();
    let (old_vk, old_nk, old_noise, old_salt) = old_keys(&phone);

    let preview = phone.recovery_preview(PW).await.unwrap();
    assert_eq!(preview.source.format, LOGICAL_VAULT_FORMAT);
    assert_eq!(preview.source.generation, 0);
    assert_eq!(
        preview.source.vault_fingerprint,
        fingerprint(old.vault_id.as_bytes())
    );
    assert_eq!(
        preview.source.revision,
        data_encoding::HEXLOWER.encode(&source.source.revision),
        "nothing changed since the snapshot"
    );
    assert_eq!(preview.this_device.fingerprint, old.me.fingerprint());
    assert_eq!(preview.this_device.name, "Phone");
    let c = &preview.counts;
    assert_eq!((c.live_items, c.trashed_items), (4, 1), "{c:?}");
    assert_eq!((c.folders, c.passkeys, c.purged), (1, 1, 1), "{c:?}");
    assert_eq!(c.conflicted_fields, 1);
    assert!(c.history_values >= 4, "{c:?}");
    assert_eq!(preview.review.future_dated, 0);
    assert_eq!(preview.devices.len(), 2);
    let me_row = preview.devices.iter().find(|d| d.is_this_device).unwrap();
    assert_eq!(me_row.fingerprint, old.me.fingerprint());
    assert!(me_row.applied_seq > 5);
    let laptop_row = preview.devices.iter().find(|d| !d.is_this_device).unwrap();
    assert_eq!(laptop_row.name, "Laptop");
    assert_eq!(
        laptop_row.fingerprint,
        laptop.ctx().unwrap().me.fingerprint()
    );
    assert!(laptop_row.applied_seq >= 2);
    let fx = &preview.effects;
    assert_eq!(fx.devices_that_must_rejoin, 1);
    assert!(!fx.quick_unlock_will_be_disabled && !fx.legacy_migration);
    assert!(fx.browser_and_provider_sessions_close && fx.source_kept_as_archive);
    // The preview names no secret, value, title or account name.
    let json = serde_json::to_string(&preview).unwrap();
    for secret in [
        "pw-1",
        "concurrent",
        "Mail",
        "alice",
        "secret note",
        "4111111111111111",
        "JBSWY3DP",
        "example.com",
    ] {
        assert!(!json.contains(secret), "{secret} in {json}");
    }
    assert!(json.contains("\"devicesThatMustRejoin\":1"), "{json}");

    let mut events = phone.subscribe();
    let report = phone.recovery_commit(&preview.token).await.unwrap();
    assert_eq!((report.new_generation, report.archived_generation), (1, 0));
    assert_eq!(report.replay.items, source.items.len());
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(!report.quick_unlock_was_enabled);
    assert_eq!(report.devices_to_rejoin.len(), 1);
    assert_eq!(report.devices_to_rejoin[0].name, "Laptop");
    let mut seen = Vec::new();
    while let Ok(ev) = events.try_recv() {
        seen.push(format!("{ev:?}"));
    }
    let pos = |p: &str| seen.iter().position(|e| e.starts_with(p));
    let replaced = pos("VaultReplaced").expect("VaultReplaced sent");
    assert!(pos("Status(Unlocked)").unwrap() > replaced, "{seen:?}");

    // Everything about the identity and keys is new.
    let new = phone.ctx().unwrap();
    let (new_vk, new_nk, new_noise, new_salt) = old_keys(&phone);
    assert_ne!(new.vault_id, old.vault_id);
    assert_ne!(new.me, old.me);
    assert!(new_vk != old_vk && new_nk != old_nk);
    assert_ne!(new_noise, old_noise);
    assert_ne!(new_salt, old_salt);
    assert_eq!(new.generation, 1);
    assert_eq!(new.format, FormatState::Current);
    assert_eq!(
        report.new_vault_fingerprint,
        fingerprint(new.vault_id.as_bytes())
    );
    let roster = new.replica.store().ops_by_class(OpClass::Roster).unwrap();
    assert_eq!(roster.len(), 1);
    assert_eq!((roster[0].author(), roster[0].seq()), (new.me, 1));
    assert_eq!(phone.devices().unwrap().len(), 1);
    for (author, _) in new.replica.version_vector().unwrap() {
        assert_eq!(author, new.me);
    }

    // The content is the same, value for value.
    let again = phone.snapshot().unwrap();
    assert_eq!(normal(&again), normal(&source));
    assert_eq!(conflicts(&phone), before_conflicts);
    assert_eq!(phone.get_item(&shared).unwrap().conflicts.len(), 1);

    // The passkey still signs for the key the site registered.
    let candidates = phone
        .passkey_candidates("https://example.com", "example.com", &[])
        .unwrap();
    assert_eq!(candidates[0].item_id, created.item_id);
    let client_data = br#"{"type":"webauthn.get","challenge":"cmVjb3ZlcmVk"}"#;
    let got = phone
        .passkey_assert(&PasskeyAssertRequest {
            origin: "https://example.com".into(),
            rp_id: "example.com".into(),
            item_id: candidates[0].item_id.clone(),
            client_data_hash: sha256(client_data).to_vec(),
            user_verified: true,
        })
        .unwrap();
    let mut signed = got.auth_data.clone();
    signed.extend_from_slice(&sha256(client_data));
    public.verify(&signed, &got.signature).unwrap();

    // The state file and the inert archive.
    let state = generation::load(pd.path()).unwrap();
    assert_eq!((state.active, state.pending.clone()), (1, None));
    assert_eq!(state.archives.len(), 1);
    assert_eq!(state.archives[0].generation, 0);
    assert_eq!(state.archives[0].vault_id, old.vault_id.to_hex());
    assert_eq!(state.archives[0].format, LOGICAL_VAULT_FORMAT);
    {
        let archive = Store::open(&generation::db_path(pd.path(), 0)).unwrap();
        assert!(archive.meta_get(meta::KEYS_QUICK).unwrap().is_none());
        assert!(archive.meta_get(meta::KEYS_NET).unwrap().is_none());
        assert!(archive.meta_get(meta::KEYS_VAULT).unwrap().is_some());
    }
    // Sync was on, so it runs again, for the new vault; writes work.
    assert!(phone.sync_running());
    phone.save_item(&login("After", "after-pw")).unwrap();
    // The recovery record is materialized apart from devices.
    phone
        .with_session(|s, _| {
            assert_eq!(s.state.recoveries.len(), 1);
            let r = &s.state.recoveries.values().next().unwrap().record;
            assert_eq!(r.source_vault, old.vault_id.as_bytes().to_vec());
            assert_eq!(r.source_device.as_bytes(), old.me.as_bytes());
            assert_eq!(r.revision, source.source.revision);
            assert_eq!(r.baseline, source.source.version_vector);
            assert_eq!(r.replay_through, 2 + report.replay.ops as u64);
            assert_eq!(s.state.devices.len(), 1);
            Ok(())
        })
        .unwrap();
    drop(laptop);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_keys_cannot_reach_the_recovered_vault() {
    let (pd, ld, td) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (phone, laptop) = pair(pd.path(), ld.path()).await;
    phone.save_item(&login("Mail", "pw-1")).unwrap();
    sync(&phone, &laptop).await;
    let (old_vk, _, _, _) = old_keys(&phone);
    let laptop_proof = proof_of(&laptop);
    let phone_proof = proof_of(&phone);
    recover(&phone).await;
    let id = phone.save_item(&login("New", "new-pw")).unwrap();
    assert!(phone.sync_running());

    let check = |e: &Engine| {
        let ctx = e.ctx().unwrap();
        for (noise, proof) in [&laptop_proof, &phone_proof] {
            assert!(matches!(
                ctx.replica.verify_peer(noise, proof),
                Err(SyncError::NotMember)
            ));
        }
        // New data does not open with the old vault key.
        let store = ctx.replica.store();
        let mine = store.version_vector().unwrap();
        for (author, max) in mine {
            for op in store.ops_after(&author, 0, max as usize).unwrap() {
                if op.class() == OpClass::Data {
                    assert!(op.decode_data(&old_vk).is_err());
                }
            }
        }
    };
    check(&phone);
    let target: std::net::SocketAddr = addr(&phone).parse().unwrap();
    assert!(laptop.sync_with(target, false).await.is_err());

    // The same after a restart.
    drop(phone);
    let phone = open(pd.path(), CURRENT_VAULT_FORMAT);
    assert_eq!(phone.status(), VaultStatus::Locked);
    phone.unlock(PW).unwrap();
    assert_eq!(phone.get_item(&id).unwrap().title, "New");
    phone.start_sync().await.unwrap();
    check(&phone);
    let target: std::net::SocketAddr = addr(&phone).parse().unwrap();
    assert!(laptop.sync_with(target, false).await.is_err());

    // A fresh device joins the new vault by pairing; the old keys still get nowhere.
    let third = open(td.path(), CURRENT_VAULT_FORMAT);
    third
        .join(
            &phone.invite_start().unwrap().code,
            &[addr(&phone)],
            "third master pw",
            "Tablet",
        )
        .await
        .unwrap();
    third.start_sync().await.unwrap();
    sync(&third, &phone).await;
    third.catch_up().unwrap();
    assert_eq!(
        normal(&third.snapshot().unwrap()),
        normal(&phone.snapshot().unwrap())
    );
    check(&phone);
    check(&third);
    let third_addr: std::net::SocketAddr = addr(&third).parse().unwrap();
    assert!(laptop.sync_with(third_addr, false).await.is_err());
    assert!(laptop.sync_with(target, false).await.is_err());
    assert_eq!(phone.devices().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_legacy_vault_migrates_to_a_writable_format_2_vault() {
    let dir = tempfile::tempdir().unwrap();
    let now = now_ms();
    let item;
    {
        let legacy = open(dir.path(), LEGACY_VAULT_FORMAT);
        legacy.create_vault(PW, "Old phone").unwrap();
        item = legacy.save_item(&login("Bank", "bank-1")).unwrap();
        let id = ItemId::parse(&item).unwrap();
        legacy
            .with_session(|s, ctx| {
                for (wall, value) in [
                    (now + 10 * 24 * 3_600_000, "from-the-future"),
                    (now + 1, "later"),
                ] {
                    let base = s.state.items[&id]
                        .winner("password")
                        .map(|w| w.stamp.op_ref());
                    Engine::write_data(
                        s,
                        ctx,
                        DataOp::ItemSet {
                            item: id,
                            hlc: OpTime::Legacy(Hlc {
                                wall_ms: wall,
                                counter: 0,
                            }),
                            fields: vec![FieldSet {
                                key: "password".into(),
                                value: FieldValue::Text(value.into()),
                                base,
                            }],
                        },
                    )?;
                }
                Ok(())
            })
            .unwrap();
    }
    let e = open(dir.path(), CURRENT_VAULT_FORMAT);
    assert!(matches!(
        e.format_state(),
        Some(FormatState::MigrationRequired { .. })
    ));
    e.unlock(PW).unwrap();
    let source = e.snapshot().unwrap();
    let before = op_count(&e);
    let preview = e.recovery_preview(PW).await.unwrap();
    assert_eq!(op_count(&e), before, "a preview writes nothing");
    assert!(preview.effects.legacy_migration);
    assert_eq!(preview.source.format, LEGACY_VAULT_FORMAT);
    assert_eq!(preview.review.future_dated, 1);
    let report = e.recovery_commit(&preview.token).await.unwrap();
    assert!(
        report.warnings.iter().any(|w| w.contains("future")),
        "{:?}",
        report.warnings
    );
    assert_eq!(e.format_state(), Some(FormatState::Current));
    assert_eq!(e.op_version(), Some(OpVersion::V2));
    assert_eq!(e.get_item(&item).unwrap().password, "from-the-future");
    assert_eq!(normal(&e.snapshot().unwrap()), normal(&source));
    e.update_login_password(&item, "bank-2").unwrap();
    assert_eq!(e.get_item(&item).unwrap().password, "bank-2");
    e.start_sync().await.unwrap();
    // The archive keeps the legacy vault (format 1) and its review list.
    let state = generation::load(dir.path()).unwrap();
    assert_eq!(state.archives[0].format, LEGACY_VAULT_FORMAT);
    let archive = e.provenance_archive().unwrap();
    assert_eq!(archive[0].review.future_dated.len(), 1);
    // After a restart it is still the format 2 vault.
    drop(e);
    let e = open(dir.path(), CURRENT_VAULT_FORMAT);
    assert_eq!(e.format_state(), Some(FormatState::Current));
    e.unlock(PW).unwrap();
    assert_eq!(e.get_item(&item).unwrap().password, "bank-2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_and_invalid_previews_change_nothing() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, laptop) = pair(pd.path(), ld.path()).await;
    phone.save_item(&login("Mail", "pw-1")).unwrap();

    assert!(matches!(
        phone.recovery_preview("not the password").await,
        Err(EngineError::WrongPassword)
    ));
    assert!(matches!(
        phone.recovery_commit("00").await,
        Err(EngineError::StalePreview)
    ));

    // A local edit after the preview.
    let p = phone.recovery_preview(PW).await.unwrap();
    phone.save_item(&login("Edit", "pw")).unwrap();
    let before = source_state(&phone);
    assert!(matches!(
        phone.recovery_commit(&p.token).await,
        Err(EngineError::StalePreview)
    ));
    assert_eq!(source_state(&phone), before);
    nothing_staged(pd.path());
    assert!(phone.sync_running(), "sync is back on");
    phone.save_item(&login("Works", "pw")).unwrap();

    // An incoming sync after the preview cannot land: sync is paused while it is pending. A
    // cancel with a wrong token keeps the preview (and the pause); the right one ends both.
    let phone_addr = addr(&phone).parse().unwrap();
    let p = phone.recovery_preview(PW).await.unwrap();
    assert!(!phone.sync_running(), "paused by the preview");
    laptop.save_item(&login("From laptop", "pw")).unwrap();
    assert!(laptop.sync_with(phone_addr, false).await.is_err());
    assert!(matches!(
        phone.sync_now().await,
        Err(EngineError::RecoveryInProgress)
    ));
    phone.start_sync().await.unwrap();
    assert!(!phone.sync_running(), "only noted while paused");
    assert!(matches!(
        phone.recovery_cancel("00"),
        Err(EngineError::StalePreview)
    ));
    assert!(!phone.sync_running());
    phone.recovery_cancel(&p.token).unwrap();
    wait_for_sync(&phone).await;
    nothing_staged(pd.path());
    assert!(matches!(
        phone.recovery_commit(&p.token).await,
        Err(EngineError::StalePreview)
    ));
    // ... and sync works again.
    laptop.save_item(&login("Again", "pw")).unwrap();
    sync(&laptop, &phone).await;

    // A second preview replaces the first; a wrong token does not use it up.
    let first = phone.recovery_preview(PW).await.unwrap();
    let second = phone.recovery_preview(PW).await.unwrap();
    assert!(matches!(
        phone.recovery_commit(&first.token).await,
        Err(EngineError::StalePreview)
    ));
    // Locking discards it, and sync comes back.
    assert!(!phone.sync_running());
    phone.lock();
    wait_for_sync(&phone).await;
    phone.unlock(PW).unwrap();
    assert!(matches!(
        phone.recovery_commit(&second.token).await,
        Err(EngineError::StalePreview)
    ));
    // Expiry (the commit checks it).
    phone.set_recovery_hooks(Hooks {
        ttl: Some(Duration::ZERO),
        at: None,
        ..Default::default()
    });
    let p = phone.recovery_preview(PW).await.unwrap();
    std::thread::sleep(Duration::from_millis(5));
    assert!(matches!(
        phone.recovery_commit(&p.token).await,
        Err(EngineError::StalePreview)
    ));
    wait_for_sync(&phone).await;
    // Expiry with nobody asking: the preview's timer ends the pause.
    phone.set_recovery_hooks(Hooks {
        ttl: Some(Duration::from_millis(200)),
        at: None,
        ..Default::default()
    });
    let _unused = phone.recovery_preview(PW).await.unwrap();
    assert!(!phone.sync_running());
    wait_for_sync(&phone).await;
    phone.set_recovery_hooks(Hooks::default());
    nothing_staged(pd.path());

    // Locked: no preview.
    phone.lock();
    assert!(matches!(
        phone.recovery_preview(PW).await,
        Err(EngineError::Locked)
    ));
    phone.unlock(PW).unwrap();

    // A token works once.
    let p = phone.recovery_preview(PW).await.unwrap();
    phone.recovery_commit(&p.token).await.unwrap();
    assert!(matches!(
        phone.recovery_commit(&p.token).await,
        Err(EngineError::StalePreview)
    ));
    assert_eq!(generation::load(pd.path()).unwrap().active, 1);
}

#[tokio::test]
async fn a_vault_from_a_newer_build_is_not_recovered() {
    let dir = tempfile::tempdir().unwrap();
    {
        let e = open(dir.path(), CURRENT_VAULT_FORMAT);
        e.create_vault(PW, "Phone").unwrap();
        e.store_handle()
            .lock()
            .unwrap()
            .meta_set(
                format::META_VAULT_FORMAT,
                &format::encode(LOGICAL_VAULT_FORMAT + 1),
            )
            .unwrap();
    }
    let e = open(dir.path(), CURRENT_VAULT_FORMAT);
    assert!(matches!(
        e.recovery_preview(PW).await,
        Err(EngineError::UnsupportedVaultFormat { .. })
    ));
    assert!(!dir.path().join(STATE_FILE).exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_crash_at_any_step_resolves_on_restart_without_a_partial_vault() {
    for step in [
        Step::BeforeStaging,
        Step::DuringReplay,
        Step::BeforeVerify,
        Step::AfterPrepared,
        Step::AfterActivation,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let e = single(dir.path());
        let source = e.snapshot().unwrap();
        let before = source_state(&e);
        let source_vault = e.ctx().unwrap().vault_id;
        e.set_recovery_hooks(Hooks {
            ttl: None,
            at: Some((step, Action::Crash)),
            ..Default::default()
        });
        let p = e.recovery_preview(PW).await.unwrap();
        assert!(e.recovery_commit(&p.token).await.is_err(), "{step:?}");
        if step == Step::DuringReplay {
            assert!(
                generation::db_path(dir.path(), 1).exists(),
                "the crash left a partial generation"
            );
        }
        drop(e);

        let e = open(dir.path(), CURRENT_VAULT_FORMAT);
        let state = generation::load(dir.path()).unwrap();
        assert!(state.pending.is_none(), "{step:?}: {state:?}");
        match step {
            Step::BeforeStaging | Step::DuringReplay | Step::BeforeVerify => {
                nothing_staged(dir.path());
                assert_eq!(source_state(&e), before, "{step:?}");
                assert_eq!(e.ctx().unwrap().vault_id, source_vault);
                e.unlock(PW).unwrap();
                e.save_item(&login("After", "pw")).unwrap();
                // A later recovery never reuses a number a staged one had.
                let report = recover(&e).await;
                let expected = if step == Step::BeforeStaging { 1 } else { 2 };
                assert_eq!(report.new_generation, expected, "{step:?}");
            }
            Step::AfterPrepared | Step::AfterActivation => {
                assert_eq!(state.active, 1, "{step:?}");
                assert_eq!(state.archives.len(), 1);
                let ctx = e.ctx().unwrap();
                assert_eq!(ctx.generation, 1);
                assert_ne!(ctx.vault_id, source_vault);
                assert_eq!(ctx.format, FormatState::Current);
                assert_eq!(e.status(), VaultStatus::Locked);
                e.unlock(PW).unwrap();
                assert_eq!(normal(&e.snapshot().unwrap()), normal(&source), "{step:?}");
                e.save_item(&login("After", "pw")).unwrap();
                let archive = Store::open(&generation::db_path(dir.path(), 0)).unwrap();
                assert!(archive.meta_get(meta::KEYS_NET).unwrap().is_none());
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_recovery_changes_nothing_and_everything_works_after() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, laptop) = pair(pd.path(), ld.path()).await;
    let id = phone.save_item(&login("Mail", "pw-1")).unwrap();
    phone.update_login_password(&id, "pw-2").unwrap();
    phone.save_folder(None, "Work").unwrap();
    for (step, action, expect) in [
        (Step::DuringReplay, Action::Fail, "injected failure"),
        (Step::BeforeVerify, Action::Tamper, "recovery check failed"),
        (Step::BeforeVerify, Action::Fail, "injected failure"),
        (Step::AfterPrepared, Action::Fail, "injected failure"),
    ] {
        let before = source_state(&phone);
        phone.set_recovery_hooks(Hooks {
            ttl: None,
            at: Some((step, action)),
            ..Default::default()
        });
        let p = phone.recovery_preview(PW).await.unwrap();
        match phone.recovery_commit(&p.token).await {
            Err(e) => assert!(e.to_string().contains(expect), "{step:?}: {e}"),
            Ok(r) => panic!("{step:?}: {r:?}"),
        }
        assert_eq!(source_state(&phone), before, "{step:?}");
        nothing_staged(pd.path());
        assert!(phone.sync_running(), "{step:?}");
        phone.save_item(&login("Still writable", "pw")).unwrap();
        sync(&phone, &laptop).await;
        laptop.save_item(&login("From laptop", "pw")).unwrap();
        sync(&laptop, &phone).await;
    }
    phone.set_recovery_hooks(Hooks::default());
    let source = {
        phone.catch_up().unwrap();
        phone.snapshot().unwrap()
    };
    let report = recover(&phone).await;
    assert_eq!(report.new_generation, 5, "failed attempts used 1 to 4");
    assert_eq!(normal(&phone.snapshot().unwrap()), normal(&source));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ctx_from_before_the_switch_cannot_write_the_new_vault() {
    let dir = tempfile::tempdir().unwrap();
    let e = single(dir.path());
    let old = e.ctx().unwrap();
    recover(&e).await;
    let new = e.ctx().unwrap();
    assert!(!Arc::ptr_eq(
        &old.replica.store_handle(),
        &new.replica.store_handle()
    ));
    let ops = op_count(&e);
    assert!(matches!(
        old.check_writable(),
        Err(EngineError::VaultReplaced)
    ));
    assert!(matches!(
        e.with_ctx_session(&old, |_, _| Ok(())),
        Err(EngineError::VaultReplaced)
    ));
    // The new session with the old ctx: refused before anything is signed.
    let res = e.with_session(|s, _| {
        let hlc = s.tick()?;
        Engine::write_data(
            s,
            &old,
            DataOp::FolderSet {
                folder: FolderId::random()?,
                hlc,
                name: Some("stale".into()),
            },
        )
    });
    assert!(matches!(res, Err(EngineError::VaultReplaced)));
    assert_eq!(op_count(&e), ops);
    assert!(matches!(
        e.finish_unlock(
            &old,
            keys::VaultKeys {
                vk: Key32::random().unwrap(),
                sk: SigningKey::generate().unwrap(),
                nk: Key32::random().unwrap(),
                noise: NoiseKeypair::generate().unwrap(),
            }
        ),
        Err(EngineError::VaultReplaced)
    ));
    // A replica kept from before only reaches the old file.
    assert_eq!(old.replica.store().op_count().unwrap(), {
        Store::open(&generation::db_path(dir.path(), 0))
            .unwrap()
            .op_count()
            .unwrap()
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_file_holds_a_plaintext_secret_after_recovery() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, _laptop, _, created) = rich_pair(pd.path(), ld.path()).await;
    let snap: VaultSnapshot = phone.snapshot().unwrap();
    let private_key = snap
        .items
        .iter()
        .find(|i| i.id.to_string() == created.item_id)
        .and_then(|i| {
            i.fields
                .iter()
                .find(|f| f.key == fkeys::PASSKEY_PRIVATE_KEY)
        })
        .and_then(|f| f.entries.last())
        .and_then(|e| e.value.as_text().map(str::to_string))
        .unwrap();
    let raw_key = BASE64URL_NOPAD.decode(private_key.as_bytes()).unwrap();
    drop(snap);
    recover(&phone).await;
    phone
        .save_item(&login("After", "after-recovery-pw"))
        .unwrap();
    phone.lock();
    let secrets: Vec<Vec<u8>> = [
        "phone-concurrent",
        "laptop-concurrent",
        "a secret note",
        "4111111111111111",
        "after-recovery-pw",
        private_key.as_str(),
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .chain([raw_key])
    .collect();
    let mut files = 0;
    let mut stack = vec![pd.path().to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            files += 1;
            let bytes = std::fs::read(&path).unwrap();
            for s in &secrets {
                assert!(
                    !bytes.windows(s.len()).any(|w| w == s.as_slice()),
                    "{path:?} holds a secret in plain text"
                );
            }
        }
    }
    assert!(
        files >= 3,
        "vault.db, vault-g1.db and the state file at least"
    );
}

#[test]
fn quick_unlock_is_turned_off_by_a_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let e = single(dir.path());
    let quick = Key32::random().unwrap();
    e.quick_unlock_enable(&quick).unwrap();
    assert!(e.quick_unlock_enabled());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let p = rt.block_on(e.recovery_preview(PW)).unwrap();
    assert!(p.effects.quick_unlock_will_be_disabled);
    let report = rt.block_on(e.recovery_commit(&p.token)).unwrap();
    assert!(report.quick_unlock_was_enabled);
    assert!(!e.quick_unlock_enabled());
    e.lock();
    assert!(e.unlock_quick(&quick).is_err());
    let archive = Store::open(&generation::db_path(dir.path(), 0)).unwrap();
    assert!(archive.meta_get(meta::KEYS_QUICK).unwrap().is_none());
    e.unlock(PW).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_lists_archives_and_devices_and_archives_need_their_fingerprint() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, laptop) = pair(pd.path(), ld.path()).await;
    let old_vault = phone.ctx().unwrap().vault_id;
    let status = phone.recovery_status().unwrap();
    assert!(!status.in_progress && status.archives.is_empty() && status.recovered_from.is_none());
    recover(&phone).await;

    let status = phone.recovery_status().unwrap();
    assert!(!status.in_progress);
    assert_eq!(status.archives.len(), 1);
    let archive_fp = fingerprint(old_vault.as_bytes());
    assert_eq!(status.archives[0].vault_fingerprint, archive_fp);
    let from = status.recovered_from.clone().unwrap();
    assert_eq!(
        (from.vault_fingerprint.as_str(), from.format),
        (archive_fp.as_str(), 2)
    );
    assert_eq!(status.outstanding_devices.len(), 1);
    assert_eq!(status.outstanding_devices[0].name, "Laptop");
    assert_eq!(
        status.outstanding_devices[0].fingerprint,
        laptop.ctx().unwrap().me.fingerprint()
    );
    // Locked: the archives only.
    phone.lock();
    let locked = phone.recovery_status().unwrap();
    assert_eq!(locked.archives.len(), 1);
    assert!(locked.recovered_from.is_none() && locked.outstanding_devices.is_empty());

    // Never the active vault; only with the archive's fingerprint.
    let active_fp = fingerprint(phone.ctx().unwrap().vault_id.as_bytes());
    assert!(phone.delete_recovery_archive(1, &active_fp).is_err());
    assert!(phone.delete_recovery_archive(0, &active_fp).is_err());
    assert!(phone.delete_recovery_archive(7, &archive_fp).is_err());
    assert!(generation::db_path(pd.path(), 0).exists());
    drop(phone);
    let phone = open(pd.path(), CURRENT_VAULT_FORMAT);
    // The commit waited for every sync session, so nothing holds the old file open.
    phone
        .delete_recovery_archive(0, &archive_fp.to_lowercase())
        .unwrap();
    for f in generation::files(pd.path(), 0) {
        assert!(!f.exists());
    }
    assert!(phone.recovery_status().unwrap().archives.is_empty());
    phone.unlock(PW).unwrap();
    assert_eq!(
        phone.recovery_status().unwrap().outstanding_devices.len(),
        1
    );
}

/// Test-only: `e` writes a `VaultRecovered` op of its own, placed where a recovery puts the
/// record (right after the author's last op) so that only the author rule can refuse it.
fn write_record(e: &Engine, mut record: lp_core::model::RecoveryRecord) {
    e.with_session(|s, ctx| {
        let mine = ctx.replica.store().version_vector()?;
        record.replay_through = mine.get(&ctx.me).copied().unwrap_or(0);
        let hlc = s.tick()?;
        Engine::write_data(
            s,
            ctx,
            DataOp::VaultRecovered {
                hlc,
                recovery: record,
            },
        )
    })
    .unwrap();
    e.after_local_write();
}

/// A record with a fake source vault, baseline and device list.
fn forged(genuine: &lp_core::model::RecoveryRecord) -> lp_core::model::RecoveryRecord {
    let fake = lp_core::snapshot::ArchivedDevice::of(&DeviceId::from_slice(&[7; 32]).unwrap());
    let mut r = genuine.clone();
    r.source_vault = vec![9; 16];
    r.baseline = vec![lp_core::snapshot::SnapVersion {
        device: fake.clone(),
        seq: u64::MAX / 2,
    }];
    r.source_devices = vec![lp_core::model::RecoveredDevice {
        device: fake,
        name: "Forged".into(),
        platform: "windows".into(),
    }];
    r.taken_ms = genuine.taken_ms + 1_000_000;
    r
}

fn record_count(e: &Engine) -> usize {
    e.catch_up().unwrap();
    e.with_session(|s, _| Ok(s.state.recoveries.len())).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_vaults_own_recovery_record_counts() {
    let (pd, ld, td) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (phone, laptop) = pair(pd.path(), ld.path()).await;
    let old_vault = phone.ctx().unwrap().vault_id;
    let laptop_fp = laptop.ctx().unwrap().me.fingerprint();
    recover(&phone).await;
    let genuine = phone
        .with_session(|s, ctx| Ok(crate::recovery::vault_recovery_record(s, ctx)))
        .unwrap()
        .unwrap();
    let check = |e: &Engine| {
        let st = e.recovery_status().unwrap();
        let from = st.recovered_from.expect("the genuine record");
        assert_eq!(from.vault_fingerprint, fingerprint(old_vault.as_bytes()));
        assert_eq!(from.taken_ms, genuine.taken_ms);
        assert_eq!(
            st.outstanding_devices.len(),
            1,
            "{:?}",
            st.outstanding_devices
        );
        assert_eq!(st.outstanding_devices[0].name, "Laptop");
        assert_eq!(st.outstanding_devices[0].fingerprint, laptop_fp);
    };

    // A device that joined the recovered vault by pairing writes a forged, newer record.
    let third = open(td.path(), CURRENT_VAULT_FORMAT);
    third
        .join(
            &phone.invite_start().unwrap().code,
            &[addr(&phone)],
            "third master pw",
            "Tablet",
        )
        .await
        .unwrap();
    third.start_sync().await.unwrap();
    write_record(&third, forged(&genuine));
    sync(&third, &phone).await;
    assert_eq!(record_count(&phone), 2, "the forged record arrived");
    check(&phone);
    check(&third);

    // A later record by the recovering device itself does not replace its first one either.
    write_record(&phone, forged(&genuine));
    assert_eq!(record_count(&phone), 3);
    check(&phone);
    sync(&third, &phone).await;
    assert_eq!(record_count(&third), 3);
    check(&third);

    // A normally created vault has none, whatever a member writes.
    let (nd, md) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (creator, member) = pair(nd.path(), md.path()).await;
    write_record(&member, forged(&genuine));
    sync(&member, &creator).await;
    assert_eq!(record_count(&creator), 1);
    for e in [&creator, &member] {
        let st = e.recovery_status().unwrap();
        assert!(st.recovered_from.is_none() && st.outstanding_devices.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_session_still_running_stops_the_commit_before_staging() {
    let dir = tempfile::tempdir().unwrap();
    let e = single(dir.path());
    e.start_sync().await.unwrap();
    let before = source_state(&e);
    e.set_recovery_hooks(Hooks {
        drain: Some(Duration::from_millis(300)),
        ..Default::default()
    });
    // An inbound connection that has sent nothing yet: its session task keeps running. The
    // preview pauses sync first, so it is the preview that stops (the commit drains as a
    // backstop).
    let quiet = tokio::net::TcpStream::connect(addr(&e)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let err = e.recovery_preview(PW).await.unwrap_err();
    assert!(matches!(err, EngineError::SyncStillRunning), "{err}");
    assert!(err.to_string().contains("try again"));
    wait_for_sync(&e).await;
    // Nothing was staged or changed; writes and sync work again.
    nothing_staged(dir.path());
    assert_eq!(source_state(&e), before);
    assert!(e.sync_running());
    e.save_item(&login("After", "after-pw")).unwrap();
    assert!(!e.recovery_status().unwrap().in_progress);

    // Once the session has ended, a new preview goes through.
    drop(quiet);
    tokio::time::sleep(Duration::from_millis(100)).await;
    e.set_recovery_hooks(Hooks::default());
    let report = recover(&e).await;
    assert_eq!(report.new_generation, 1);
}

/// Waits (bounded) until sync runs again after a preview ended.
async fn wait_for_sync(e: &Engine) {
    for _ in 0..100 {
        if e.sync_running() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("sync did not start again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_preview_pauses_sync_so_a_peer_change_cannot_make_it_stale() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, laptop) = pair(pd.path(), ld.path()).await;
    phone.save_item(&login("Mail", "pw-1")).unwrap();
    sync(&laptop, &phone).await;
    let phone_addr = addr(&phone).parse().unwrap();
    let p = phone.recovery_preview(PW).await.unwrap();
    assert!(!phone.sync_running());
    // The peer's change cannot reach the phone while the preview is pending ...
    laptop.save_item(&login("From laptop", "pw")).unwrap();
    assert!(laptop.sync_with(phone_addr, false).await.is_err());
    // ... so the commit is not stale.
    let report = phone.recovery_commit(&p.token).await.unwrap();
    assert_eq!(report.new_generation, 1);
    wait_for_sync(&phone).await;
    let titles: Vec<String> = phone
        .list_items(&ItemQuery::default())
        .unwrap()
        .into_iter()
        .map(|i| i.title)
        .collect();
    assert!(titles.contains(&"Mail".to_string()));
    assert!(!titles.contains(&"From laptop".to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_commit_and_a_wrong_cancel_handle_the_pause() {
    let dir = tempfile::tempdir().unwrap();
    let e = single(dir.path());
    e.start_sync().await.unwrap();
    // A wrong token keeps the preview and the pause.
    let p = e.recovery_preview(PW).await.unwrap();
    assert!(e.recovery_cancel("ab").is_err());
    assert!(!e.sync_running());
    // A replacing preview keeps sync paused; the first token is gone.
    let second = e.recovery_preview(PW).await.unwrap();
    assert!(matches!(
        e.recovery_cancel(&p.token),
        Err(EngineError::StalePreview)
    ));
    assert!(!e.sync_running());
    // A stale commit (a local edit) resumes sync.
    e.save_item(&login("Edit", "pw")).unwrap();
    assert!(matches!(
        e.recovery_commit(&second.token).await,
        Err(EngineError::StalePreview)
    ));
    wait_for_sync(&e).await;
    // Sync stopped by the user stays off after a cancel.
    let p = e.recovery_preview(PW).await.unwrap();
    e.stop_sync();
    e.recovery_cancel(&p.token).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!e.sync_running());
    // Without sync: a preview and its commit work as before.
    let report = recover(&e).await;
    assert_eq!(report.new_generation, 1);
    assert!(!e.sync_running());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_the_vault_keeps_the_archives() {
    let dir = tempfile::tempdir().unwrap();
    let e = single(dir.path());
    recover(&e).await;
    e.leave_vault().unwrap();
    assert_eq!(e.status(), VaultStatus::NoVault);
    let state = generation::load(dir.path()).unwrap();
    assert_eq!((state.active, state.archives.len()), (1, 1));
    assert!(generation::db_path(dir.path(), 0).exists());
    // A new vault goes into the active generation; the archive stays.
    e.create_vault(PW, "Again").unwrap();
    assert_eq!(e.ctx().unwrap().generation, 1);
    drop(e);
    let e = open(dir.path(), CURRENT_VAULT_FORMAT);
    e.unlock(PW).unwrap();
    assert_eq!(e.recovery_status().unwrap().archives.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_being_replaced_refuses_every_write_sync_and_pairing() {
    let dir = tempfile::tempdir().unwrap();
    let e = single(dir.path());
    e.start_sync().await.unwrap();
    let id = e.list_items(&ItemQuery::default()).unwrap()[0].id.clone();
    let snapshot = e.snapshot().unwrap();
    let backup = e.export_backup("backup password").unwrap();
    // Stopped right after freezing: the engine stays as a running recovery has it.
    e.set_recovery_hooks(Hooks {
        ttl: None,
        at: Some((Step::BeforeStaging, Action::Crash)),
        ..Default::default()
    });
    let p = e.recovery_preview(PW).await.unwrap();
    assert!(e.recovery_commit(&p.token).await.is_err());
    assert!(!e.sync_running(), "sync stopped");
    let before = source_state(&e);
    let frozen =
        |r: Result<()>| assert!(matches!(r, Err(EngineError::RecoveryInProgress)), "{r:?}");
    frozen(e.save_item(&login("New", "pw")).map(|_| ()));
    frozen(e.trash_item(&id));
    frozen(e.save_folder(None, "F").map(|_| ()));
    frozen(e.rename_this_device("Other"));
    frozen(e.restore_snapshot(&snapshot).map(|_| ()));
    frozen(
        e.import_file(&backup, Some("backup password"), None, false)
            .map(|_| ()),
    );
    frozen(e.start_sync().await);
    frozen(e.invite_start().map(|_| ()));
    frozen(e.invite_respond(1, true));
    frozen(e.change_master_password(PW, "another master pw"));
    frozen(e.quick_unlock_enable(&Key32::random().unwrap()));
    frozen(e.recovery_preview(PW).await.map(|_| ()));
    frozen(e.leave_vault());
    assert!(e.recovery_status().unwrap().in_progress);
    // Reading still works.
    assert!(e.get_item(&id).is_ok());
    assert!(e.snapshot().is_ok());
    assert_eq!(source_state(&e), before);
    assert_eq!(e.device_name().as_deref(), Some("Phone"));
    // A restart (nothing was staged) brings the vault back as it was.
    drop(e);
    let e = open(dir.path(), CURRENT_VAULT_FORMAT);
    e.unlock(PW).unwrap();
    assert!(!e.recovery_status().unwrap().in_progress);
    e.save_item(&login("New", "pw")).unwrap();
}
