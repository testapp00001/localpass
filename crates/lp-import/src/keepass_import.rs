//! KeePass / KeePassXC databases (.kdbx 3 and 4).

use keepass::db::{GroupRef, fields};
use keepass::error::{DatabaseKeyError, DatabaseOpenError};
use keepass::{Database, DatabaseKey};

use crate::{ImportError, ImportField, ImportItem, Parsed, Result};

/// KeePass 2.47+ stores TOTP in these fields (KeePassXC uses `otp`).
const TIMEOTP_PREFIX: &str = "TimeOtp-";
const PASSKEY_PREFIX: &str = "KPEX_PASSKEY_";

pub fn parse(bytes: &[u8], password: Option<&str>, keyfile: Option<&[u8]>) -> Result<Parsed> {
    crate::check_input(bytes)?;
    let mut key = DatabaseKey::new();
    if let Some(pw) = password {
        key = key.with_password(pw);
    }
    if let Some(kf) = keyfile {
        if kf.len() > crate::MAX_INPUT_BYTES {
            return Err(ImportError::Limit("KeePass key file exceeds 64 MiB"));
        }
        key = key
            .with_keyfile(&mut std::io::Cursor::new(kf))
            .map_err(|e| ImportError::Keepass(format!("key file: {e}")))?;
    }
    let db = Database::parse(bytes, key).map_err(|e| match e {
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) => ImportError::WrongKey,
        DatabaseOpenError::Key(DatabaseKeyError::KeyfileDepthLimit) => {
            ImportError::Limit("KeePass key file XML nesting exceeds 64 levels")
        }
        DatabaseOpenError::Limit(reason) => ImportError::Limit(reason),
        other => ImportError::Keepass(other.to_string()),
    })?;
    let recycle_bin = db.meta.recyclebin_uuid;
    let mut import = KeePassImport {
        parsed: Parsed::default(),
        folder_bytes: crate::MAX_FOLDER_BYTES,
        has_passkeys: false,
        has_attachments: db.num_attachments() != 0,
        has_history: false,
        has_tags: false,
        has_expiry: false,
    };
    import.walk(db.root(), &mut String::new(), recycle_bin)?;
    for (present, field) in [
        (import.has_passkeys, "passkeys"),
        (import.has_history, "password history"),
        (import.has_attachments, "attachments"),
        (import.has_tags, "tags"),
        (import.has_expiry, "expiry settings"),
    ] {
        if present {
            import
                .parsed
                .warnings
                .push(format!("KeePass {field} could not be imported."));
        }
    }
    Ok(import.parsed)
}

struct KeePassImport {
    parsed: Parsed,
    folder_bytes: usize,
    has_passkeys: bool,
    has_attachments: bool,
    has_history: bool,
    has_tags: bool,
    has_expiry: bool,
}

impl KeePassImport {
    fn walk(
        &mut self,
        group: GroupRef<'_>,
        path: &mut String,
        recycle_bin: Option<uuid::Uuid>,
    ) -> Result<()> {
        self.has_tags |= !group.tags.is_empty();
        self.has_expiry |= group.times.expires == Some(true);
        for entry in group.entries() {
            crate::account_folder(&mut self.folder_bytes, path.len())?;
            self.has_passkeys |= entry
                .fields
                .keys()
                .any(|field| field.starts_with(PASSKEY_PREFIX));
            self.has_history |= entry
                .history
                .as_ref()
                .is_some_and(|h| !h.get_entries().is_empty());
            self.has_tags |= !entry.tags.is_empty();
            self.has_expiry |= entry.times.expires == Some(true);
            let get = |k: &str| entry.get(k).unwrap_or("").to_string();
            let mut item = ImportItem {
                kind: "login".into(),
                title: get(fields::TITLE),
                username: get(fields::USERNAME),
                password: get(fields::PASSWORD),
                urls: Some(get(fields::URL))
                    .filter(|u| !u.trim().is_empty())
                    .into_iter()
                    .collect(),
                notes: get(fields::NOTES),
                totp: totp_of(&entry),
                folder: (!path.is_empty()).then(|| path.clone()),
                ..Default::default()
            };
            let mut extra: Vec<(&String, &keepass::db::Value<String>)> = entry
                .fields
                .iter()
                .filter(|(k, _)| {
                    !fields::KNOWN_FIELDS.contains(&k.as_str())
                        && k.as_str() != fields::OTP
                        && !k.starts_with(TIMEOTP_PREFIX)
                        && !k.starts_with("KPRPC")
                        && !k.starts_with(PASSKEY_PREFIX)
                })
                .collect();
            extra.sort_by_key(|(k, _)| k.as_str());
            for (k, v) in extra {
                item.custom.push(ImportField {
                    label: k.clone(),
                    value: v.get().clone(),
                    hidden: v.is_protected(),
                });
            }
            if item.title.trim().is_empty() {
                item.title = item
                    .urls
                    .first()
                    .and_then(|u| crate::host_of(u))
                    .unwrap_or_else(|| "Untitled".into());
            }
            if item.username.is_empty() && item.password.is_empty() && item.urls.is_empty() {
                item.kind = "note".into();
            }
            self.parsed.items.push(item);
        }
        for child in group.groups() {
            if recycle_bin.is_some_and(|rb| child.id().uuid() == rb) {
                continue;
            }
            let len = path.len();
            if group.parent().is_some() {
                path.push('/');
            }
            path.push_str(&child.name);
            self.walk(child, path, recycle_bin)?;
            path.truncate(len);
        }
        Ok(())
    }
}

fn totp_of(entry: &keepass::db::EntryRef<'_>) -> String {
    if let Some(otp) = entry.get(fields::OTP).filter(|v| !v.trim().is_empty()) {
        return otp.to_string();
    }
    let Some(secret) = entry
        .get("TimeOtp-Secret-Base32")
        .filter(|v| !v.trim().is_empty())
    else {
        return String::new();
    };
    let algorithm = match entry.get("TimeOtp-Algorithm").unwrap_or("") {
        "HMAC-SHA-256" => "SHA256",
        "HMAC-SHA-512" => "SHA512",
        _ => "SHA1",
    };
    let digits = entry.get("TimeOtp-Length").unwrap_or("6");
    let period = entry.get("TimeOtp-Period").unwrap_or("30");
    format!(
        "otpauth://totp/KeePass?secret={}&algorithm={algorithm}&digits={digits}&period={period}",
        secret.replace(' ', "")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::EntryMut;

    fn database_at_cost(iterations: u64) -> Database {
        let mut db = Database::new();
        match &mut db.config.kdf_config {
            keepass::config::KdfConfig::Argon2 {
                iterations: count, ..
            }
            | keepass::config::KdfConfig::Argon2id {
                iterations: count, ..
            } => *count = iterations,
            _ => panic!("expected the default KeePass Argon2 configuration"),
        }
        db
    }

    fn sample_db(password: &str) -> Vec<u8> {
        let mut db = database_at_cost(10);
        let mut root = db.root_mut();
        root.add_entry().edit(|e: &mut EntryMut<'_>| {
            e.set_unprotected(fields::TITLE, "Router");
            e.set_unprotected(fields::USERNAME, "admin");
            e.set_protected(fields::PASSWORD, "router-pw");
            e.set_unprotected(fields::URL, "http://192.168.1.1");
            e.set_protected("PIN", "9999");
            e.set_unprotected(fields::OTP, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
        });
        let mut work = root.add_group();
        work.name = "Work".into();
        work.add_entry().edit(|e: &mut EntryMut<'_>| {
            e.set_unprotected(fields::TITLE, "Jira");
            e.set_unprotected(fields::USERNAME, "me");
            e.set_protected(fields::PASSWORD, "jira-pw");
            e.set_unprotected("TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP");
            e.set_unprotected("TimeOtp-Algorithm", "HMAC-SHA-256");
        });
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password(password))
            .unwrap();
        out
    }

    #[test]
    fn reads_entries_groups_custom_fields_and_totp() {
        let bytes = sample_db("kp-pass");
        assert_eq!(crate::detect(&bytes), Some(crate::Format::Keepass));
        let p = parse(&bytes, Some("kp-pass"), None).unwrap();
        assert_eq!(p.items.len(), 2);
        let router = p.items.iter().find(|i| i.title == "Router").unwrap();
        assert_eq!(router.password, "router-pw");
        assert_eq!(router.urls, vec!["http://192.168.1.1"]);
        assert_eq!(
            router.custom,
            vec![ImportField {
                label: "PIN".into(),
                value: "9999".into(),
                hidden: true
            }]
        );
        assert!(router.totp.starts_with("otpauth://"));
        assert!(router.folder.is_none());
        let jira = p.items.iter().find(|i| i.title == "Jira").unwrap();
        assert_eq!(jira.folder.as_deref(), Some("Work"));
        assert!(jira.totp.contains("algorithm=SHA256"));
        assert!(jira.custom.is_empty());
    }

    #[test]
    fn reports_data_the_import_cannot_keep() {
        let mut db = database_at_cost(2);
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_protected(fields::PASSWORD, "old");
        entry.edit_tracking(|e| {
            e.set_protected(fields::PASSWORD, "new");
            e.set_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM", "dummy key");
            e.tags.push("work".into());
            e.times.expires = Some(true);
            e.add_attachment(
                "example.txt",
                keepass::db::Value::unprotected(b"example".to_vec()),
            );
        });
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password("kp-pass"))
            .unwrap();
        let parsed = parse(&out, Some("kp-pass"), None).unwrap();
        assert!(parsed.items[0].custom.is_empty());
        assert_eq!(
            parsed.warnings,
            [
                "KeePass passkeys could not be imported.",
                "KeePass password history could not be imported.",
                "KeePass attachments could not be imported.",
                "KeePass tags could not be imported.",
                "KeePass expiry settings could not be imported.",
            ]
        );
    }

    #[test]
    fn wrong_password_is_reported() {
        let bytes = sample_db("kp-pass");
        assert!(matches!(
            parse(&bytes, Some("nope"), None),
            Err(ImportError::WrongKey)
        ));
    }

    #[test]
    fn excessive_argon2_cost_is_reported_before_checking_credentials() {
        let db = database_at_cost(11);
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password("kp-pass"))
            .unwrap();
        assert!(matches!(
            parse(&out, Some("wrong password"), None),
            Err(ImportError::Limit("Argon2 iterations exceed 10"))
        ));
    }

    #[test]
    fn deeply_nested_xml_key_files_are_refused() {
        let bytes = sample_db("kp-pass");
        let keyfile = format!(
            "<KeyFile>{}{}</KeyFile>",
            "<Test>".repeat(64),
            "</Test>".repeat(64)
        );
        assert!(matches!(
            parse(&bytes, Some("kp-pass"), Some(keyfile.as_bytes())),
            Err(ImportError::Limit(
                "KeePass key file XML nesting exceeds 64 levels"
            ))
        ));
    }
}
