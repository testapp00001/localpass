//! Phase 9.2 task 3b: a surviving device of a recovered vault reviews and imports its changes,
//! against real engines (temp dirs, fast KDF, loopback sync with mDNS off).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use lp_core::model::RejoinRecord;
use lp_core::op::OpClass;
use lp_sync::SyncError;

use super::*;
use crate::generation;
use crate::recovery::{Action, Hooks, Step, fingerprint};
use crate::snapshot_tests::{PW, addr, conflicts, login, op_count, open, sync};

const LPW: &str = "laptop master pw";

/// A paired phone (creator) and laptop, both syncing.
async fn pair(pd: &Path, ld: &Path, current: u32) -> (Engine, Engine) {
    let phone = open(pd, current);
    phone.create_vault(PW, "Phone").unwrap();
    phone.start_sync().await.unwrap();
    let laptop = open(ld, current);
    laptop
        .join(
            &phone.invite_start().unwrap().code,
            &[addr(&phone)],
            LPW,
            "Laptop",
        )
        .await
        .unwrap();
    laptop.start_sync().await.unwrap();
    (phone, laptop)
}

/// Sets a text field the way the app edits one (base = the current value).
fn set_text(e: &Engine, id: &str, key: &str, value: &str) {
    let id = ItemId::parse(id).unwrap();
    e.with_session(|s, ctx| {
        let base = s.state.items[&id].winner(key).map(|w| w.stamp.op_ref());
        let hlc = s.tick()?;
        Engine::write_data(
            s,
            ctx,
            DataOp::ItemSet {
                item: id,
                hlc,
                fields: vec![FieldSet {
                    key: key.into(),
                    value: FieldValue::Text(value.into()),
                    base,
                }],
            },
        )
    })
    .unwrap();
    e.after_local_write();
}

/// What must not change when a survivor join does not happen.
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

/// Generation 0 active, nothing pending, no file of `g` left.
fn nothing_staged(dir: &Path, g: u64) {
    let state = generation::load(dir).unwrap();
    assert_eq!(state.active, 0);
    assert!(state.pending.is_none(), "{state:?}");
    for f in generation::files(dir, g) {
        assert!(!f.exists(), "{f:?} left behind");
    }
}

fn change<'a>(p: &'a SurvivorPreview, id: &str) -> &'a SurvivorChange {
    p.changes
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("{id} not offered: {:?}", ids(p)))
}

fn ids(p: &SurvivorPreview) -> Vec<String> {
    let mut v: Vec<String> = p.changes.iter().map(|c| c.id.clone()).collect();
    v.sort();
    v
}

fn statuses(e: &Engine) -> BTreeMap<String, String> {
    e.recovery_status()
        .unwrap()
        .outstanding_devices
        .into_iter()
        .map(|d| (d.name, d.status))
        .collect()
}

type NoisePub = lp_core::ids::NoisePublicKey;

fn proof_of(e: &Engine) -> (NoisePub, Vec<SignedOp>) {
    let ctx = e.ctx().unwrap();
    let noise = ctx.net.lock().unwrap().clone().unwrap().1.public();
    (noise, ctx.replica.membership_proof().unwrap())
}

/// Stops sync and waits until no session is left, so later local edits stay on this device.
async fn offline(e: &Engine) {
    e.inner.sync_wanted.store(false, Ordering::SeqCst);
    assert!(e.shut_down_service_and_wait(Duration::from_secs(10)).await);
}

async fn invite(e: &Engine) -> String {
    e.invite_start().unwrap().code
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_survivor_reviews_and_imports_its_changes_into_the_recovered_vault() {
    let (pd, ld, td) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (phone, laptop) = pair(pd.path(), ld.path(), CURRENT_VAULT_FORMAT).await;
    let tablet = open(td.path(), CURRENT_VAULT_FORMAT);
    tablet
        .join(
            &invite(&phone).await,
            &[addr(&phone)],
            "tablet master pw",
            "Tablet",
        )
        .await
        .unwrap();

    // Shared history before the laptop goes offline.
    let work = phone.save_folder(None, "Work").unwrap();
    let mail = phone.save_item(&login("Mail", "mail-1")).unwrap();
    phone.update_login_password(&mail, "mail-2").unwrap();
    let bank = phone.save_item(&login("Bank", "bank-1")).unwrap();
    let keep = phone.save_item(&login("Keep", "keep-1")).unwrap();
    let trash_me = phone.save_item(&login("Trash me", "trash-1")).unwrap();
    let same = phone.save_item(&login("Same", "same-1")).unwrap();
    sync(&laptop, &phone).await;
    laptop.catch_up().unwrap();
    assert_eq!(laptop.get_item(&same).unwrap().title, "Same");
    let laptop_old = laptop.ctx().unwrap();
    let laptop_old_vk = laptop.with_session(|s, _| Ok(s.vk.clone())).unwrap();
    let laptop_old_proof = proof_of(&laptop);

    // The laptop goes offline and keeps working.
    offline(&laptop).await;
    let laptop_only = laptop
        .save_item(&login("Laptop only", "laptop-secret-pw"))
        .unwrap();
    set_text(&laptop, &mail, "username", "bob");
    set_text(&laptop, &bank, "password", "bank-laptop");
    laptop.trash_item(&trash_me).unwrap();
    laptop.purge_item(&keep).unwrap();
    laptop.save_folder(Some(&work), "Work (laptop)").unwrap();
    set_text(&laptop, &same, "title", "Same 2");

    // The phone replaces the vault, edits and invites.
    recover(&phone).await;
    assert!(phone.sync_running());
    set_text(&phone, &bank, "password", "bank-phone");
    set_text(&phone, &same, "title", "Same 2");
    let phone_new = phone
        .save_item(&login("Phone new", "phone-new-pw"))
        .unwrap();
    let v2 = phone.ctx().unwrap();

    let before = source_state(&laptop);
    let review = laptop
        .survivor_join(&invite(&phone).await, &[addr(&phone)], LPW, "Laptop")
        .await
        .unwrap();
    assert_eq!(
        source_state(&laptop),
        before,
        "the review writes nothing here"
    );
    assert!(laptop.recovery_status().unwrap().in_progress);
    assert!(matches!(
        laptop.save_item(&login("Blocked", "x")),
        Err(EngineError::RecoveryInProgress)
    ));
    assert_eq!(
        review.new_vault.fingerprint,
        fingerprint(v2.vault_id.as_bytes())
    );
    assert!(review.new_vault.recovered && review.new_vault.baseline_applies);
    assert_eq!(
        review.new_vault.source_fingerprint.as_deref(),
        Some(fingerprint(laptop_old.vault_id.as_bytes()).as_str())
    );
    assert_eq!(review.this_vault.format, LOGICAL_VAULT_FORMAT);
    let item = |id: &str| format!("item:{id}");
    let field = |id: &str, k: &str| format!("field:{id}:{k}");
    let mut expected = vec![
        item(&laptop_only),
        field(&mail, "username"),
        field(&bank, "password"),
        field(&trash_me, "trashed"),
        format!("purge:{keep}"),
        format!("folder:{work}"),
    ];
    expected.sort();
    assert_eq!(ids(&review), expected, "{:#?}", review.changes);
    assert_eq!(
        review.skipped,
        SurvivorSkipped {
            identical: 1,
            ..Default::default()
        }
    );
    let username = change(&review, &field(&mail, "username"));
    assert!(!username.conflict && !username.secret);
    assert_eq!(username.this_value.as_deref(), Some("bob"));
    assert_eq!(username.new_vault_value.as_deref(), Some("alice"));
    assert_eq!(username.item_title.as_deref(), Some("Mail"));
    let pw = change(&review, &field(&bank, "password"));
    assert!(pw.conflict && pw.secret);
    assert!(pw.this_value.is_none() && pw.new_vault_value.is_none());
    let trashed = change(&review, &field(&trash_me, "trashed"));
    assert_eq!(trashed.field_label.as_deref(), Some("Moved to trash"));
    assert_eq!(
        change(&review, &format!("purge:{keep}")).kind,
        "deletedForGood"
    );
    let folder = change(&review, &format!("folder:{work}"));
    assert_eq!(folder.this_value.as_deref(), Some("Work (laptop)"));
    assert_eq!(folder.new_vault_value.as_deref(), Some("Work"));
    assert_eq!(change(&review, &item(&laptop_only)).kind, "newItem");
    let json = serde_json::to_string(&review).unwrap();
    for secret in [
        "laptop-secret-pw",
        "bank-laptop",
        "bank-phone",
        "bank-1",
        "mail-2",
    ] {
        assert!(!json.contains(secret), "{secret} in the review");
    }

    // Import a subset: the new item, the plain change, the both-changed password, the purge.
    let report = laptop
        .survivor_commit(
            &review.token,
            &[
                item(&laptop_only),
                field(&mail, "username"),
                field(&bank, "password"),
                format!("purge:{keep}"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(
        (report.imported, report.skipped, report.conflicts),
        (4, 2, 1)
    );
    assert_eq!((report.new_generation, report.archived_generation), (1, 0));
    assert!(
        laptop
            .survivor_commit(&review.token, &[])
            .await
            .is_err_and(|e| matches!(e, EngineError::StalePreview)),
        "single use"
    );
    assert_eq!(laptop.status(), VaultStatus::Unlocked);
    assert_eq!(laptop.ctx().unwrap().vault_id, v2.vault_id);
    assert_eq!(laptop.format_state(), Some(FormatState::Current));
    laptop.start_sync().await.unwrap();
    sync(&laptop, &phone).await;
    phone.catch_up().unwrap();
    laptop.catch_up().unwrap();

    for e in [&phone, &laptop] {
        assert_eq!(
            e.get_item(&laptop_only).unwrap().password,
            "laptop-secret-pw"
        );
        assert_eq!(e.get_item(&mail).unwrap().username, "bob");
        assert_eq!(e.get_item(&mail).unwrap().password, "mail-2");
        assert_eq!(e.get_item(&phone_new).unwrap().title, "Phone new");
        // Both values of the password are there; the phone's is not lost.
        let c = conflicts(e);
        let bank_c = c
            .iter()
            .find(|(id, f, _, _)| *id == bank && f == "password")
            .unwrap_or_else(|| panic!("no conflict listed: {c:?}"));
        assert_eq!(
            bank_c.2,
            format!("{:?}", FieldValue::Text("bank-laptop".into()))
        );
        assert_eq!(
            bank_c.3,
            vec![format!("{:?}", FieldValue::Text("bank-phone".into()))]
        );
        // Unselected changes are absent; the purge became a trash.
        assert!(!e.get_item(&trash_me).unwrap().trashed);
        assert!(e.get_item(&keep).unwrap().trashed);
        let folders = e.folders().unwrap();
        assert_eq!(folders.iter().find(|f| f.id == work).unwrap().name, "Work");
        assert_eq!(e.get_item(&same).unwrap().title, "Same 2");
    }

    // The old generation is an inert archive; the old keys are useless against the new vault.
    let state = generation::load(ld.path()).unwrap();
    assert_eq!((state.active, state.archives.len()), (1, 1));
    assert_eq!(state.archives[0].generation, 0);
    let archive = Store::open(&generation::db_path(ld.path(), 0)).unwrap();
    assert!(archive.meta_get(meta::KEYS_NET).unwrap().is_none());
    assert!(archive.meta_get(meta::KEYS_QUICK).unwrap().is_none());
    drop(archive);
    assert_eq!(laptop_old.phase.load(Ordering::SeqCst), PHASE_RETIRED);
    for e in [&phone, &laptop] {
        let ctx = e.ctx().unwrap();
        assert!(matches!(
            ctx.replica
                .verify_peer(&laptop_old_proof.0, &laptop_old_proof.1),
            Err(SyncError::NotMember)
        ));
        let store = ctx.replica.store();
        for (author, max) in store.version_vector().unwrap() {
            for op in store.ops_after(&author, 0, max as usize).unwrap() {
                if op.class() == OpClass::Data {
                    assert!(op.decode_data(&laptop_old_vk).is_err());
                }
            }
        }
    }
    let new_me = laptop.ctx().unwrap().me;
    assert_ne!(new_me, laptop_old.me);
    // No roster op by the laptop's new identity; it is a member through the phone's add.
    let ctx = phone.ctx().unwrap();
    assert!(ctx.replica.view().is_active(&new_me));
    assert!(
        ctx.replica
            .store()
            .ops_by_class(OpClass::Roster)
            .unwrap()
            .iter()
            .all(|op| op.author() != new_me)
    );

    // Outstanding steps: the laptop rejoined, the tablet did not.
    let expect = BTreeMap::from([
        ("Laptop".to_string(), "rejoined".to_string()),
        ("Tablet".to_string(), "outstanding".to_string()),
    ]);
    assert_eq!(statuses(&phone), expect);
    let laptop_status = laptop.recovery_status().unwrap();
    assert_eq!(laptop_status.archives.len(), 1);
    assert!(!laptop_status.in_progress);

    // No file of the data directory holds an imported secret in plain text.
    for entry in std::fs::read_dir(ld.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        for secret in ["laptop-secret-pw", "bank-laptop"] {
            assert!(
                !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "{secret} on disk"
            );
        }
    }

    // After a restart it is still the new vault, with the same password.
    drop(laptop);
    let laptop = open(ld.path(), CURRENT_VAULT_FORMAT);
    assert_eq!(laptop.status(), VaultStatus::Locked);
    laptop.unlock(LPW).unwrap();
    assert_eq!(laptop.get_item(&mail).unwrap().username, "bob");
    drop(tablet);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_legacy_survivor_of_a_legacy_vault_imports_into_format_2() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (bank, gone);
    {
        let (phone, laptop) = pair(pd.path(), ld.path(), LEGACY_VAULT_FORMAT).await;
        bank = phone.save_item(&login("Bank", "bank-1")).unwrap();
        gone = phone.save_item(&login("Gone", "gone-1")).unwrap();
        sync(&laptop, &phone).await;
        laptop.catch_up().unwrap();
        offline(&laptop).await;
        offline(&phone).await;
        set_text(&laptop, &bank, "username", "legacy-bob");
        laptop
            .save_item(&login("Legacy only", "legacy-pw"))
            .unwrap();
        // The phone deletes one for good before the recovery: never brought back.
        phone.purge_item(&gone).unwrap();
        set_text(&laptop, &gone, "title", "Gone but edited");
    }
    let phone = open(pd.path(), CURRENT_VAULT_FORMAT);
    phone.unlock(PW).unwrap();
    recover(&phone).await;
    phone.start_sync().await.unwrap();

    let laptop = open(ld.path(), CURRENT_VAULT_FORMAT);
    assert!(matches!(
        laptop.format_state(),
        Some(FormatState::MigrationRequired { .. })
    ));
    laptop.unlock(LPW).unwrap();
    let review = laptop
        .survivor_join(&invite(&phone).await, &[addr(&phone)], LPW, "Laptop")
        .await
        .unwrap();
    assert_eq!(review.this_vault.format, LEGACY_VAULT_FORMAT);
    assert!(review.new_vault.baseline_applies);
    assert_eq!(review.changes.len(), 2, "{:#?}", review.changes);
    let username = change(&review, &format!("field:{bank}:username"));
    assert!(!username.conflict);
    assert_eq!(review.skipped.purged_in_new_vault, 1);
    let all: Vec<String> = review.changes.iter().map(|c| c.id.clone()).collect();
    let report = laptop.survivor_commit(&review.token, &all).await.unwrap();
    assert_eq!(report.imported, 2);
    assert_eq!(laptop.format_state(), Some(FormatState::Current));
    assert_eq!(laptop.op_version(), Some(OpVersion::V2));
    laptop.start_sync().await.unwrap();
    sync(&laptop, &phone).await;
    phone.catch_up().unwrap();
    assert_eq!(phone.get_item(&bank).unwrap().username, "legacy-bob");
    assert!(phone.get_item(&gone).is_err(), "a purge is never undone");
    assert!(
        phone
            .list_items(&ItemQuery::default())
            .unwrap()
            .iter()
            .any(|i| i.title == "Legacy only")
    );
    assert_eq!(
        statuses(&phone),
        BTreeMap::from([("Laptop".to_string(), "rejoined".to_string())])
    );
    // The archive keeps the legacy vault.
    let state = generation::load(ld.path()).unwrap();
    assert_eq!(state.archives[0].format, LEGACY_VAULT_FORMAT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_survivor_of_an_unrelated_vault_has_no_baseline_and_identical_values_are_filtered() {
    let (ad, bd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let b = open(bd.path(), CURRENT_VAULT_FORMAT);
    b.create_vault(LPW, "Laptop").unwrap();
    let x = b.save_item(&login("X", "x-pw")).unwrap();
    let y = b.save_item(&login("Y", "y-pw")).unwrap();
    // A separate vault that restored the same items (same ids), not a recovery of b's vault.
    let a = open(ad.path(), CURRENT_VAULT_FORMAT);
    a.create_vault(PW, "Phone").unwrap();
    a.restore_snapshot(&b.snapshot().unwrap()).unwrap();
    a.start_sync().await.unwrap();
    set_text(&a, &x, "username", "carol");
    set_text(&b, &y, "title", "Y2");
    let z = b.save_item(&login("Z", "z-pw")).unwrap();

    let review = b
        .survivor_join(&invite(&a).await, &[addr(&a)], LPW, "Laptop")
        .await
        .unwrap();
    assert!(!review.new_vault.recovered && !review.new_vault.baseline_applies);
    assert!(review.new_vault.source_fingerprint.is_none());
    let mut expected = vec![
        format!("field:{x}:username"),
        format!("field:{y}:title"),
        format!("item:{z}"),
    ];
    expected.sort();
    assert_eq!(ids(&review), expected, "{:#?}", review.changes);
    // Without a baseline every value the other vault changed counts as changed on both sides.
    assert!(change(&review, &format!("field:{x}:username")).conflict);
    assert!(change(&review, &format!("field:{y}:title")).conflict);
    // kind, title, username, password and urls of x and y, less the two that differ.
    assert!(review.skipped.identical >= 8, "{:?}", review.skipped);
    let report = b
        .survivor_commit(&review.token, &[format!("item:{z}")])
        .await
        .unwrap();
    assert_eq!((report.imported, report.skipped), (1, 2));
    assert!(report.warnings.iter().any(|w| w.contains("not recovered")));
    b.start_sync().await.unwrap();
    sync(&b, &a).await;
    a.catch_up().unwrap();
    assert_eq!(a.get_item(&z).unwrap().password, "z-pw");
    assert_eq!(a.get_item(&x).unwrap().username, "carol");
    assert_eq!(a.get_item(&y).unwrap().title, "Y");
    // No recovery record, no rejoin record.
    let st = a.recovery_status().unwrap();
    assert!(st.recovered_from.is_none() && st.outstanding_devices.is_empty());
    assert!(
        a.with_session(|s, _| Ok(s.state.rejoins.is_empty()))
            .unwrap()
    );
}

/// A recovered phone and an offline laptop with one change; the phone is syncing.
async fn recovered_pair(pd: &Path, ld: &Path) -> (Engine, Engine, String) {
    let (phone, laptop) = pair(pd, ld, CURRENT_VAULT_FORMAT).await;
    let id = phone.save_item(&login("Mail", "mail-1")).unwrap();
    sync(&laptop, &phone).await;
    laptop.catch_up().unwrap();
    offline(&laptop).await;
    set_text(&laptop, &id, "username", "bob");
    recover(&phone).await;
    (phone, laptop, id)
}

/// Recovers `e`. A sync session the other device started just before can still land between
/// preview and commit (the commit then answers `StalePreview`); take a new preview then.
async fn recover(e: &Engine) {
    for _ in 0..10 {
        let p = e.recovery_preview(PW).await.unwrap();
        match e.recovery_commit(&p.token).await {
            Ok(_) => return,
            Err(EngineError::StalePreview) => tokio::time::sleep(Duration::from_millis(50)).await,
            Err(other) => panic!("{other}"),
        }
    }
    panic!("the vault kept changing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_expiry_and_lock_leave_the_old_vault_as_it_was() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, laptop, id) = recovered_pair(pd.path(), ld.path()).await;
    laptop.start_sync().await.unwrap();
    let before = source_state(&laptop);

    // Cancel.
    let review = laptop
        .survivor_join(&invite(&phone).await, &[addr(&phone)], LPW, "Laptop")
        .await
        .unwrap();
    assert!(generation::db_path(ld.path(), 1).exists());
    assert!(
        !laptop.sync_running(),
        "frozen: sync is off during the review"
    );
    laptop.survivor_cancel(&review.token).unwrap();
    nothing_staged(ld.path(), 1);
    assert_eq!(source_state(&laptop), before);
    assert!(laptop.survivor_cancel(&review.token).is_err());
    // Sync comes back (it was on), writes work.
    for _ in 0..50 {
        if laptop.sync_running() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(laptop.sync_running());
    laptop.stop_sync();
    let before = source_state(&laptop);

    // Expiry.
    laptop.set_recovery_hooks(Hooks {
        ttl: Some(Duration::from_millis(1)),
        ..Default::default()
    });
    let review = laptop
        .survivor_join(&invite(&phone).await, &[addr(&phone)], LPW, "Laptop")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(matches!(
        laptop.survivor_commit(&review.token, &[]).await,
        Err(EngineError::StalePreview)
    ));
    nothing_staged(ld.path(), 2);
    assert_eq!(source_state(&laptop), before);
    laptop.set_recovery_hooks(Hooks::default());

    // An unknown id keeps the review; lock rolls it back.
    let review = laptop
        .survivor_join(&invite(&phone).await, &[addr(&phone)], LPW, "Laptop")
        .await
        .unwrap();
    assert!(matches!(
        laptop
            .survivor_commit(&review.token, &["field:nope".into()])
            .await,
        Err(EngineError::Invalid(_))
    ));
    assert!(generation::db_path(ld.path(), 3).exists(), "still open");
    laptop.lock();
    nothing_staged(ld.path(), 3);
    assert_eq!(source_state(&laptop), before);
    laptop.unlock(LPW).unwrap();
    assert_eq!(laptop.get_item(&id).unwrap().username, "bob");
    laptop.save_item(&login("Writable", "again")).unwrap();
    assert_eq!(op_count(&laptop), before.0 + 1);

    // A wrong password refuses before anything is frozen or paired.
    assert!(matches!(
        laptop
            .survivor_join(
                &invite(&phone).await,
                &[addr(&phone)],
                "wrong password",
                "L"
            )
            .await,
        Err(EngineError::WrongPassword)
    ));
    nothing_staged(ld.path(), 4);
    // And a later join still works (numbers are never reused).
    let review = laptop
        .survivor_join(&invite(&phone).await, &[addr(&phone)], LPW, "Laptop")
        .await
        .unwrap();
    let report = laptop.survivor_commit(&review.token, &[]).await.unwrap();
    assert_eq!(report.new_generation, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_during_the_review_or_after_prepared_resolves_on_restart() {
    // During the review (Staging): rolled back.
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, laptop, id) = recovered_pair(pd.path(), ld.path()).await;
    let before = source_state(&laptop);
    laptop
        .survivor_join(&invite(&phone).await, &[addr(&phone)], LPW, "Laptop")
        .await
        .unwrap();
    laptop.crash_survivor_review();
    assert!(generation::db_path(ld.path(), 1).exists());
    assert!(generation::load(ld.path()).unwrap().pending.is_some());
    drop(laptop);
    let laptop = open(ld.path(), CURRENT_VAULT_FORMAT);
    nothing_staged(ld.path(), 1);
    assert_eq!(source_state(&laptop), before);
    laptop.unlock(LPW).unwrap();
    laptop.save_item(&login("After", "pw")).unwrap();

    // After Prepared: completed.
    laptop.set_recovery_hooks(Hooks {
        at: Some((Step::AfterPrepared, Action::Crash)),
        ..Default::default()
    });
    let review = laptop
        .survivor_join(&invite(&phone).await, &[addr(&phone)], LPW, "Laptop")
        .await
        .unwrap();
    let all: Vec<String> = review.changes.iter().map(|c| c.id.clone()).collect();
    assert!(laptop.survivor_commit(&review.token, &all).await.is_err());
    drop(laptop);
    let laptop = open(ld.path(), CURRENT_VAULT_FORMAT);
    let state = generation::load(ld.path()).unwrap();
    assert!(state.pending.is_none());
    assert_eq!((state.active, state.archives.len()), (2, 1));
    assert_eq!(
        laptop.ctx().unwrap().vault_id,
        phone.ctx().unwrap().vault_id
    );
    assert_eq!(laptop.status(), VaultStatus::Locked);
    laptop.unlock(LPW).unwrap();
    assert_eq!(laptop.get_item(&id).unwrap().username, "bob");
    let archive = Store::open(&generation::db_path(ld.path(), 0)).unwrap();
    assert!(archive.meta_get(meta::KEYS_NET).unwrap().is_none());
    drop(archive);
    laptop.start_sync().await.unwrap();
    sync(&laptop, &phone).await;
    phone.catch_up().unwrap();
    assert_eq!(phone.get_item(&id).unwrap().username, "bob");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_import_changes_nothing_here() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, laptop, id) = recovered_pair(pd.path(), ld.path()).await;
    let before = source_state(&laptop);
    laptop.set_recovery_hooks(Hooks {
        at: Some((Step::BeforeVerify, Action::Fail)),
        ..Default::default()
    });
    let review = laptop
        .survivor_join(&invite(&phone).await, &[addr(&phone)], LPW, "Laptop")
        .await
        .unwrap();
    let all: Vec<String> = review.changes.iter().map(|c| c.id.clone()).collect();
    assert!(laptop.survivor_commit(&review.token, &all).await.is_err());
    nothing_staged(ld.path(), 1);
    assert_eq!(source_state(&laptop), before);
    assert_eq!(laptop.get_item(&id).unwrap().username, "bob");
    laptop.save_item(&login("Writable", "again")).unwrap();
}

/// Test-only: `e` writes a rejoin record of its own.
fn write_rejoin(e: &Engine, rejoin: RejoinRecord) {
    e.with_session(|s, ctx| {
        let hlc = s.tick()?;
        Engine::write_data(s, ctx, DataOp::DeviceRejoined { hlc, rejoin })
    })
    .unwrap();
    e.after_local_write();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_rejoin_record_is_not_counted() {
    let (pd, ld) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (phone, laptop) = pair(pd.path(), ld.path(), CURRENT_VAULT_FORMAT).await;
    let source = laptop.ctx().unwrap().vault_id;
    let laptop_old_sk = laptop
        .with_session(|s, _| Ok(SigningKey::from_bytes(&s.sk.to_bytes())))
        .unwrap();
    recover(&phone).await;
    let ctx = phone.ctx().unwrap();
    let outstanding = BTreeMap::from([("Laptop".to_string(), "outstanding".to_string())]);
    assert_eq!(statuses(&phone), outstanding);

    // Claims the laptop's old device, signed by another key.
    let stranger = SigningKey::generate().unwrap();
    let mut claimed = RejoinRecord::sign(&stranger, &ctx.vault_id, ctx.me, source.as_bytes());
    claimed.old_device = lp_core::snapshot::ArchivedDevice::of(&laptop_old_sk.device_id());
    write_rejoin(&phone, claimed);
    // Signed by the laptop's old key, but for another vault.
    let other_vault = VaultId::random().unwrap();
    write_rejoin(
        &phone,
        RejoinRecord::sign(&laptop_old_sk, &other_vault, ctx.me, source.as_bytes()),
    );
    // Signed by the laptop's old key, but naming a device that is not a member.
    let nobody = SigningKey::generate().unwrap().device_id();
    write_rejoin(
        &phone,
        RejoinRecord::sign(&laptop_old_sk, &ctx.vault_id, nobody, source.as_bytes()),
    );
    // Valid, but about another source vault.
    write_rejoin(
        &phone,
        RejoinRecord::sign(&laptop_old_sk, &ctx.vault_id, ctx.me, &[3; 16]),
    );
    assert_eq!(
        phone
            .with_session(|s, _| Ok(s.state.rejoins.len()))
            .unwrap(),
        4
    );
    assert_eq!(statuses(&phone), outstanding);
    assert_eq!(
        phone.devices().unwrap().len(),
        1,
        "records never add a device"
    );

    // The real record (the old key, this vault, a member writing about itself) counts.
    write_rejoin(
        &phone,
        RejoinRecord::sign(&laptop_old_sk, &ctx.vault_id, ctx.me, source.as_bytes()),
    );
    assert_eq!(
        statuses(&phone),
        BTreeMap::from([("Laptop".to_string(), "rejoined".to_string())])
    );
    drop(laptop);
}
