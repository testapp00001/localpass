//! Phase 9.2 task 2: lossless snapshots, version 2 backups and their replay, against real
//! engines (temp dirs, fast KDF, loopback sync with mDNS off).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use lp_core::crypto::{KdfParams, sha256};
use lp_core::op::OpClass;
use lp_core::passkey::{PasskeyAssertRequest, PasskeyCreateRequest, PasskeyPublic};
use lp_core::snapshot::{SnapEntry, VaultSnapshot};
use lp_sync::SyncError;
use lp_sync::service::SyncConfig;

use super::*;
use crate::import_export::OLD_BACKUP_NOTE;
use crate::items::{CardFields, CustomFieldData};
use crate::snapshot::PROVENANCE_ARCHIVE;

pub(crate) const PW: &str = "phone master pw";
const BACKUP_PW: &str = "backup password";

pub(crate) fn config(dir: &Path, current: u32) -> EngineConfig {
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

pub(crate) fn open(dir: &Path, current: u32) -> Engine {
    Engine::open(
        config(dir, current),
        Arc::new(FileSecretStore::new(dir.join("device.key"))),
    )
    .unwrap()
}

/// A new, unlocked format 2 vault.
pub(crate) fn fresh(dir: &Path) -> Engine {
    let e = open(dir, CURRENT_VAULT_FORMAT);
    e.create_vault("fresh master pw", "Fresh").unwrap();
    e
}

pub(crate) fn addr(e: &Engine) -> String {
    format!("127.0.0.1:{}", e.sync_status().port.expect("sync running"))
}

pub(crate) async fn sync(from: &Engine, to: &Engine) {
    from.sync_with(addr(to).parse().unwrap(), false)
        .await
        .unwrap();
}

pub(crate) fn login(title: &str, password: &str) -> ItemInput {
    ItemInput {
        title: title.into(),
        username: "alice".into(),
        password: password.into(),
        urls: vec!["https://example.com".into()],
        ..Default::default()
    }
}

pub(crate) fn passkey_request() -> PasskeyCreateRequest {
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

/// Position of the value a base names within the same field: `Some(Some(i))`, or `Some(None)`
/// when it names nothing in this field.
pub(crate) type Base = Option<Option<usize>>;
pub(crate) type NormItem = Vec<(String, Vec<(FieldValue, bool, Base)>)>;

/// A snapshot without anything a replay renews (stamps, authors, op refs, source, provenance):
/// ids, every value in order with its current flag and base position, folders and purges.
pub(crate) fn normal(s: &VaultSnapshot) -> (Vec<(ItemId, NormItem)>, Vec<String>) {
    let items = s
        .items
        .iter()
        .map(|it| {
            let fields = it
                .fields
                .iter()
                .map(|f| {
                    let pos = |e: &SnapEntry| -> Base {
                        e.base.as_ref().map(|b| {
                            f.entries
                                .iter()
                                .position(|x| x.stamp.author == b.author && x.stamp.seq == b.seq)
                        })
                    };
                    let values = f
                        .entries
                        .iter()
                        .map(|e| (e.value.clone(), e.current, pos(e)))
                        .collect();
                    (f.key.clone(), values)
                })
                .collect();
            (it.id, fields)
        })
        .collect();
    let mut rest: Vec<String> = s
        .folders
        .iter()
        .map(|f| format!("folder {} {:?}", f.id, f.name))
        .collect();
    rest.extend(s.purged.iter().map(|p| format!("purged {}", p.id)));
    (items, rest)
}

/// Each item's conflicts as the UI sees them: field, current value and alternatives.
pub(crate) fn conflicts(e: &Engine) -> Vec<(String, String, String, Vec<String>)> {
    let mut out = Vec::new();
    e.with_session(|s, _| {
        for item in s.state.items.values() {
            for field in item.conflicted_fields() {
                let text = |v: &FieldValue| format!("{v:?}");
                out.push((
                    item.id.to_string(),
                    field.to_string(),
                    text(item.get(field).unwrap_or(&FieldValue::Null)),
                    item.conflicts(field)
                        .into_iter()
                        .map(|c| text(&c.value))
                        .collect(),
                ));
            }
        }
        Ok(())
    })
    .unwrap();
    out
}

pub(crate) fn op_count(e: &Engine) -> u64 {
    e.ctx().unwrap().replica.store().op_count().unwrap()
}

/// A paired phone and laptop (format 2) whose phone holds history, a concurrent-edit
/// conflict, trash, a purge, folders (one deleted), custom fields, a note, a card and a passkey.
/// Returns (phone, laptop, shared item id, passkey created).
pub(crate) async fn rich_pair(pd: &Path, ld: &Path) -> (Engine, Engine, String, PasskeyCreated) {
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

    let work = phone.save_folder(None, "Work").unwrap();
    let temp = phone.save_folder(None, "Temp").unwrap();
    phone.delete_folder(&temp).unwrap();
    let shared = phone
        .save_item(&ItemInput {
            folder: Some(work.clone()),
            custom: vec![CustomFieldData {
                id: None,
                label: "PIN".into(),
                value: "1234".into(),
                hidden: true,
            }],
            totp: "JBSWY3DPEHPK3PXP".into(),
            ..login("Mail", "pw-1")
        })
        .unwrap();
    for pw in ["pw-2", "pw-3"] {
        phone.update_login_password(&shared, pw).unwrap();
    }
    phone
        .save_item(&ItemInput {
            kind: "note".into(),
            title: "Note".into(),
            notes: "a secret note".into(),
            ..Default::default()
        })
        .unwrap();
    phone
        .save_item(&ItemInput {
            kind: "card".into(),
            title: "Card".into(),
            card: Some(CardFields {
                holder: "Alice".into(),
                brand: "Visa".into(),
                number: "4111111111111111".into(),
                exp_month: "12".into(),
                exp_year: "2030".into(),
                cvv: "123".into(),
            }),
            ..Default::default()
        })
        .unwrap();
    let trashed = phone.save_item(&login("Old", "old-pw")).unwrap();
    phone.trash_item(&trashed).unwrap();
    let purged = phone.save_item(&login("Gone", "gone-pw")).unwrap();
    phone.purge_item(&purged).unwrap();
    let created = phone.passkey_create(&passkey_request()).unwrap();

    // Concurrent edits of the same password on both devices: same base.
    sync(&phone, &laptop).await;
    laptop.catch_up().unwrap();
    phone
        .update_login_password(&shared, "phone-concurrent")
        .unwrap();
    laptop
        .update_login_password(&shared, "laptop-concurrent")
        .unwrap();
    sync(&laptop, &phone).await;
    sync(&phone, &laptop).await;
    phone.catch_up().unwrap();
    assert_eq!(
        phone.get_item(&shared).unwrap().conflicts.len(),
        1,
        "the fixture has a conflict"
    );
    (phone, laptop, shared, created)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_v2_backup_restores_everything_losslessly() {
    let (pd, ld, fd) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (phone, laptop, shared, _) = rich_pair(pd.path(), ld.path()).await;
    let source = phone.snapshot().unwrap();
    assert_eq!(source.source.format, LOGICAL_VAULT_FORMAT);
    assert!(
        source
            .items
            .iter()
            .any(|i| i.fields.iter().any(|f| f.key == "trashed"))
    );
    assert_eq!(source.purged.len(), 1);
    assert_eq!(
        source.folders.iter().filter(|f| f.name.is_none()).count(),
        1
    );
    let pw_values = |s: &VaultSnapshot| -> Vec<FieldValue> {
        let item = s.items.iter().find(|i| i.id.to_string() == shared).unwrap();
        let f = item.fields.iter().find(|f| f.key == "password").unwrap();
        f.entries.iter().map(|e| e.value.clone()).collect()
    };
    assert_eq!(
        pw_values(&source).len(),
        5,
        "pw-1..3 and both concurrent values"
    );

    // Encoding is deterministic and decodes to the same snapshot.
    let bytes = source.encode().unwrap();
    assert_eq!(VaultSnapshot::decode(&bytes).unwrap(), source);

    let backup = phone.export_backup(BACKUP_PW).unwrap();
    assert_eq!(backup[8], backup::VERSION_SNAPSHOT);
    let restored = fresh(fd.path());
    let report = restored
        .import_file(&backup, Some(BACKUP_PW), None, false)
        .unwrap();
    assert_eq!(report.imported, source.items.len(), "{report:?}");
    assert_eq!(report.duplicates, 0);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);

    let again = restored.snapshot().unwrap();
    assert_eq!(normal(&again), normal(&source));
    assert_eq!(pw_values(&again), pw_values(&source));
    assert_eq!(conflicts(&restored), conflicts(&phone));
    assert_eq!(
        restored.get_item(&shared).unwrap().password,
        phone.get_item(&shared).unwrap().password
    );
    assert_eq!(
        restored.list_items(&ItemQuery::default()).unwrap().len(),
        phone.list_items(&ItemQuery::default()).unwrap().len()
    );
    assert_eq!(restored.folders().unwrap().len(), 1);
    // Restored values are this device's format 2 ops; nothing of the source's authors remains.
    let me = restored.device_id().unwrap();
    for item in &again.items {
        for f in &item.fields {
            for e in &f.entries {
                assert_eq!(e.stamp.author.to_hex(), me);
                assert_eq!(e.stamp.time.format(), 2);
            }
        }
    }
    // Restoring changed no device record: only this device is in the roster and device list.
    assert_eq!(restored.devices().unwrap().len(), 1);
    // The source's devices are kept as provenance only.
    let archive = restored.provenance_archive().unwrap();
    assert_eq!(archive.len(), 1);
    let names: Vec<_> = archive[0]
        .provenance
        .devices
        .iter()
        .map(|d| d.name.as_str())
        .collect();
    assert!(
        names.contains(&"Phone") && names.contains(&"Laptop"),
        "{names:?}"
    );
    assert_eq!(archive[0].provenance.members.len(), 2);
    assert_eq!(archive[0].source.revision, source.source.revision);
    drop(laptop);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn source_devices_are_provenance_and_never_members() {
    let (pd, ld, fd) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (phone, laptop, _, _) = rich_pair(pd.path(), ld.path()).await;
    let restored = fresh(fd.path());
    restored
        .import_file(
            &phone.export_backup(BACKUP_PW).unwrap(),
            Some(BACKUP_PW),
            None,
            false,
        )
        .unwrap();
    let rctx = restored.ctx().unwrap();
    // The roster is this device's genesis only; no roster op came from the restore.
    let roster_ops = rctx.replica.store().ops_by_class(OpClass::Roster).unwrap();
    assert_eq!(roster_ops.len(), 1);
    assert_eq!(roster_ops[0].author(), rctx.me);
    let view = rctx.replica.view();
    assert_eq!(view.devices().count(), 1);
    // No data op from anyone else either: everything restored is signed by this device.
    for (author, _) in rctx.replica.version_vector().unwrap() {
        assert_eq!(author, rctx.me);
    }
    // A source device presenting its own (valid, source-vault) membership proof is not a member.
    for source in [&phone, &laptop] {
        let sctx = source.ctx().unwrap();
        let noise = sctx.net.lock().unwrap().clone().unwrap().1.public();
        let proof = sctx.replica.membership_proof().unwrap();
        assert!(matches!(
            rctx.replica.verify_peer(&noise, &proof),
            Err(SyncError::NotMember)
        ));
        assert!(!view.is_known(&sctx.me));
    }
    // And it cannot sync with the restored vault over the network.
    restored.start_sync().await.unwrap();
    let target: std::net::SocketAddr = addr(&restored).parse().unwrap();
    assert!(laptop.sync_with(target, false).await.is_err());
    assert!(phone.sync_with(target, false).await.is_err());
    assert_eq!(restored.devices().unwrap().len(), 1);
}

#[test]
fn a_legacy_vault_snapshot_keeps_a_future_dated_selected_value() {
    let (ld, fd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let item;
    let now = now_ms();
    {
        let legacy = open(ld.path(), LEGACY_VAULT_FORMAT);
        legacy.create_vault(PW, "Old phone").unwrap();
        item = legacy.save_item(&login("Bank", "bank-1")).unwrap();
        let id = ItemId::parse(&item).unwrap();
        // A device with a clock ten days ahead, then a later edit from a device with a correct
        // clock: legacy ordering keeps the far-future value selected (audit B-1).
        legacy
            .with_session(|s, ctx| {
                let base = s.state.items[&id]
                    .winner("password")
                    .map(|w| w.stamp.op_ref());
                let future = Hlc {
                    wall_ms: now + 10 * 24 * 3_600_000,
                    counter: 0,
                };
                Engine::write_data(
                    s,
                    ctx,
                    DataOp::ItemSet {
                        item: id,
                        hlc: OpTime::Legacy(future),
                        fields: vec![FieldSet {
                            key: "password".into(),
                            value: FieldValue::Text("from-the-future".into()),
                            base,
                        }],
                    },
                )?;
                let base = s.state.items[&id]
                    .winner("password")
                    .map(|w| w.stamp.op_ref());
                Engine::write_data(
                    s,
                    ctx,
                    DataOp::ItemSet {
                        item: id,
                        hlc: OpTime::Legacy(Hlc {
                            wall_ms: now + 1,
                            counter: 0,
                        }),
                        fields: vec![FieldSet {
                            key: "password".into(),
                            value: FieldValue::Text("later-edit".into()),
                            base,
                        }],
                    },
                )
            })
            .unwrap();
        assert_eq!(legacy.get_item(&item).unwrap().password, "from-the-future");
    }
    let legacy = open(ld.path(), CURRENT_VAULT_FORMAT);
    assert!(matches!(
        legacy.format_state(),
        Some(FormatState::MigrationRequired { .. })
    ));
    legacy.unlock(PW).unwrap();
    let before = op_count(&legacy);
    let source = legacy.snapshot().unwrap();
    assert_eq!(source.source.format, LEGACY_VAULT_FORMAT);
    assert_eq!(source.review.future_dated.len(), 1);
    assert!(source.review.future_dated[0].current);
    assert_eq!(source.review.future_dated[0].field, "password");
    let backup = legacy.export_backup(BACKUP_PW).unwrap();
    assert_eq!(
        op_count(&legacy),
        before,
        "taking a snapshot writes nothing"
    );

    let restored = fresh(fd.path());
    let report = restored
        .import_file(&backup, Some(BACKUP_PW), None, false)
        .unwrap();
    assert!(
        report.warnings.iter().any(|w| w.contains("future")),
        "{:?}",
        report.warnings
    );
    let view = restored.get_item(&item).unwrap();
    assert_eq!(
        view.password, "from-the-future",
        "the selected value stays selected"
    );
    let again = restored.snapshot().unwrap();
    assert_eq!(normal(&again), normal(&source));
    assert!(
        again.review.future_dated.is_empty(),
        "format 2 has no legacy dates"
    );
    let archive = restored.provenance_archive().unwrap();
    assert_eq!(archive[0].review.future_dated.len(), 1, "kept for review");
}

#[test]
fn a_restored_passkey_signs_for_the_original_public_key() {
    let (pd, fd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let phone = fresh(pd.path());
    let created = phone.passkey_create(&passkey_request()).unwrap();
    let public = PasskeyPublic::from_cose(&created.public_key).unwrap();
    let restored = fresh(fd.path());
    restored
        .import_file(
            &phone.export_backup(BACKUP_PW).unwrap(),
            Some(BACKUP_PW),
            None,
            false,
        )
        .unwrap();
    let candidates = restored
        .passkey_candidates("https://example.com", "example.com", &[])
        .unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].item_id, created.item_id, "same item id");
    assert_eq!(candidates[0].credential_id, created.credential_id);
    assert_eq!(candidates[0].user_handle, b"user-1");
    let client_data = br#"{"type":"webauthn.get","challenge":"cmVzdG9yZWQ"}"#;
    let got = restored
        .passkey_assert(&PasskeyAssertRequest {
            origin: "https://example.com".into(),
            rp_id: "example.com".into(),
            item_id: candidates[0].item_id.clone(),
            client_data_hash: sha256(client_data).to_vec(),
            user_verified: true,
        })
        .unwrap();
    assert_eq!(got.credential_id, created.credential_id);
    let mut signed = got.auth_data.clone();
    signed.extend_from_slice(&sha256(client_data));
    public
        .verify(&signed, &got.signature)
        .expect("the restored passkey signs with the original key");
    // Every passkey field, the private key included, is byte for byte the source's.
    let fields = |e: &Engine| -> Vec<(String, FieldValue)> {
        let s = e.snapshot().unwrap();
        let item = s
            .items
            .iter()
            .find(|i| i.id.to_string() == created.item_id)
            .unwrap();
        item.fields
            .iter()
            .filter(|f| f.key.starts_with("passkey."))
            .map(|f| (f.key.clone(), f.entries.last().unwrap().value.clone()))
            .collect()
    };
    let (a, b) = (fields(&phone), fields(&restored));
    assert!(a.iter().any(|(k, _)| k == "passkey.private_key"));
    assert_eq!(a, b);
}

#[test]
fn restoring_again_skips_existing_ids_and_never_brings_back_purged_items() {
    let (pd, fd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let phone = fresh(pd.path());
    let a = phone.save_item(&login("A", "a-pw")).unwrap();
    let b = phone.save_item(&login("B", "b-pw")).unwrap();
    let folder = phone.save_folder(None, "Work").unwrap();
    let first = phone.export_backup(BACKUP_PW).unwrap();

    let restored = fresh(fd.path());
    restored
        .import_file(&first, Some(BACKUP_PW), None, true)
        .unwrap();
    restored.purge_item(&a).unwrap();
    restored
        .save_item(&ItemInput {
            id: Some(b.clone()),
            ..login("B edited here", "b-pw")
        })
        .unwrap();
    restored.save_folder(Some(&folder), "Renamed").unwrap();
    let ops = op_count(&restored);

    // The same backup again: nothing overwritten, the purged item stays purged.
    let report = restored
        .import_file(&first, Some(BACKUP_PW), None, true)
        .unwrap();
    assert_eq!((report.imported, report.duplicates), (0, 1), "{report:?}");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("already in this vault"))
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("deleted for good"))
    );
    assert_eq!(op_count(&restored), ops, "nothing to write");
    assert!(restored.get_item(&a).is_err());
    assert_eq!(restored.get_item(&b).unwrap().title, "B edited here");
    assert_eq!(restored.folders().unwrap()[0].name, "Renamed");

    // A newer backup with one more item: only that one is added.
    let c = phone.save_item(&login("C", "c-pw")).unwrap();
    let report = restored
        .import_file(
            &phone.export_backup(BACKUP_PW).unwrap(),
            Some(BACKUP_PW),
            None,
            true,
        )
        .unwrap();
    assert_eq!((report.imported, report.duplicates), (1, 1), "{report:?}");
    assert_eq!(restored.get_item(&c).unwrap().title, "C");
    assert!(restored.get_item(&a).is_err());
    assert_eq!(restored.provenance_archive().unwrap().len(), 2);
}

#[test]
fn a_failed_restore_writes_nothing() {
    let (pd, fd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let phone = fresh(pd.path());
    for i in 0..4 {
        let id = phone
            .save_item(&login(&format!("Item {i}"), "pw-1"))
            .unwrap();
        phone.update_login_password(&id, "pw-2").unwrap();
    }
    let snapshot = phone.snapshot().unwrap();
    let restored = fresh(fd.path());
    let state = |e: &Engine| {
        let ctx = e.ctx().unwrap();
        let store = ctx.replica.store();
        (
            store.op_count().unwrap(),
            format!("{:?}", store.version_vector().unwrap()),
            store.meta_get(meta::CLOCK_LAMPORT).unwrap(),
            store.meta_get(PROVENANCE_ARCHIVE).unwrap(),
        )
    };
    let before = state(&restored);
    // Signing fails at the fifth op, after four were signed.
    assert!(
        restored
            .restore_snapshot_inner(&snapshot, Some(4), None)
            .is_err()
    );
    assert_eq!(state(&restored), before);
    assert!(
        restored
            .list_items(&ItemQuery::default())
            .unwrap()
            .is_empty()
    );
    // Reopened from disk, still nothing.
    drop(restored);
    let restored = open(fd.path(), CURRENT_VAULT_FORMAT);
    restored.unlock("fresh master pw").unwrap();
    assert_eq!(state(&restored), before);
    assert!(
        restored
            .list_items(&ItemQuery::default())
            .unwrap()
            .is_empty()
    );
    // The same restore then succeeds in full, and the clock keeps going after it.
    let report = restored.restore_snapshot(&snapshot).unwrap();
    assert_eq!(report.items, 4);
    assert_eq!(restored.list_items(&ItemQuery::default()).unwrap().len(), 4);
    let last = u64::from_be_bytes(state(&restored).2.unwrap().try_into().unwrap());
    let next = restored.save_item(&login("After", "pw")).unwrap();
    let id = ItemId::parse(&next).unwrap();
    let lamport = restored
        .with_session(|s, _| match s.state.items[&id].created.time {
            OpTime::Logical(l) => Ok(l.lamport),
            other => panic!("{other:?}"),
        })
        .unwrap();
    assert!(lamport > last);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_is_refused_where_the_vault_takes_no_changes() {
    let (ld, pd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let phone = fresh(pd.path());
    phone.save_item(&login("A", "a-pw")).unwrap();
    let backup = phone.export_backup(BACKUP_PW).unwrap();
    let snapshot = phone.snapshot().unwrap();
    {
        let legacy = open(ld.path(), LEGACY_VAULT_FORMAT);
        legacy.create_vault(PW, "Old phone").unwrap();
        // A legacy vault that is still current (test fixture) cannot take a snapshot replay.
        assert!(matches!(
            legacy.restore_snapshot(&snapshot),
            Err(EngineError::Unsupported(_))
        ));
    }
    let legacy = open(ld.path(), CURRENT_VAULT_FORMAT);
    legacy.unlock(PW).unwrap();
    let before = op_count(&legacy);
    assert!(matches!(
        legacy.import_file(&backup, Some(BACKUP_PW), None, false),
        Err(EngineError::MigrationRequired)
    ));
    assert!(matches!(
        legacy.restore_snapshot(&snapshot),
        Err(EngineError::MigrationRequired)
    ));
    assert_eq!(op_count(&legacy), before);
    // Locked: no snapshot, no restore.
    phone.lock();
    assert!(matches!(phone.snapshot(), Err(EngineError::Locked)));
    assert!(matches!(
        phone.restore_snapshot(&snapshot),
        Err(EngineError::Locked)
    ));
}

#[test]
fn version_1_backups_still_restore_and_say_what_they_lack() {
    let (pd, fd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let phone = fresh(pd.path());
    let id = phone.save_item(&login("Mail", "pw-1")).unwrap();
    phone.update_login_password(&id, "pw-2").unwrap();
    let created = phone.passkey_create(&passkey_request()).unwrap();
    // What a 0.3.0 backup holds: the Bitwarden-compatible JSON of the live items.
    let json = lp_import::bitwarden::to_json(&phone.export_items(true).unwrap());
    let old = backup::seal(&json, BACKUP_PW, KdfParams::insecure_for_tests()).unwrap();
    assert_eq!(old[8], backup::VERSION_JSON);

    let restored = fresh(fd.path());
    let report = restored
        .import_file(&old, Some(BACKUP_PW), None, true)
        .unwrap();
    assert_eq!(report.imported, 2, "{report:?}");
    assert_eq!(
        report.warnings.first().map(String::as_str),
        Some(OLD_BACKUP_NOTE)
    );
    let all = restored.passkey_list_all().unwrap();
    assert_eq!(all[0].credential_id, created.credential_id);
    // Current values only: a new id and no history.
    let mail = restored
        .list_items(&ItemQuery::default())
        .unwrap()
        .into_iter()
        .find(|i| i.title == "Mail")
        .unwrap();
    assert_ne!(mail.id, id);
    assert_eq!(restored.get_item(&mail.id).unwrap().password, "pw-2");
    let s = restored.snapshot().unwrap();
    let item = s
        .items
        .iter()
        .find(|i| i.id.to_string() == mail.id)
        .unwrap();
    let pw = item.fields.iter().find(|f| f.key == "password").unwrap();
    assert_eq!(pw.entries.len(), 1);
}

#[test]
fn a_damaged_or_foreign_v2_backup_is_refused_before_anything_is_written() {
    let fd = tempfile::tempdir().unwrap();
    let restored = fresh(fd.path());
    let before = op_count(&restored);
    let kdf = KdfParams::insecure_for_tests();
    // A valid envelope around something that is not a snapshot.
    for plain in [
        &b"not cbor at all"[..],
        &lp_core::cbor::to_vec(&"text").unwrap(),
    ] {
        let blob = backup::seal_snapshot(plain, BACKUP_PW, kdf).unwrap();
        assert!(
            restored
                .import_file(&blob, Some(BACKUP_PW), None, false)
                .is_err()
        );
    }
    // A snapshot that breaks a bound is refused as a whole.
    let pd = tempfile::tempdir().unwrap();
    let phone = fresh(pd.path());
    phone.save_item(&login("A", "a-pw")).unwrap();
    let mut snap = phone.snapshot().unwrap();
    snap.items[0].fields[0].entries[0].current = true;
    let copy = snap.items[0].fields[0].entries[0].clone();
    snap.items[0].fields[0].entries.push(copy);
    let blob =
        backup::seal_snapshot(&lp_core::cbor::to_vec(&snap).unwrap(), BACKUP_PW, kdf).unwrap();
    assert!(
        restored
            .import_file(&blob, Some(BACKUP_PW), None, false)
            .is_err()
    );
    assert!(restored.restore_snapshot(&snap).is_err());
    assert_eq!(op_count(&restored), before);
}
