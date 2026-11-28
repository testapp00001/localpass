//! Item DTOs exchanged with UIs, and conversion to/from field registers.

use std::collections::BTreeMap;

use lp_core::ids::{DeviceId, FolderId, ItemId, OpRef};
use lp_core::materialize::{FieldEntry, ItemState, VaultState};
use lp_core::model::{CustomField, FieldSet, FieldValue, keys, kinds};
use lp_core::totp::TotpSpec;
use serde::{Deserialize, Serialize};

use crate::{EngineError, Result};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ItemQuery {
    pub search: Option<String>,
    pub folder: Option<String>,
    pub trash: bool,
    pub favorites: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemSummary {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub url: Option<String>,
    pub favorite: bool,
    pub folder: Option<String>,
    pub has_password: bool,
    pub has_totp: bool,
    pub trashed: bool,
    pub updated_ms: u64,
    pub conflicted: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CardFields {
    pub holder: String,
    pub brand: String,
    pub number: String,
    pub exp_month: String,
    pub exp_year: String,
    pub cvv: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CustomFieldData {
    /// Stable id; `None` when creating a new field.
    pub id: Option<String>,
    pub label: String,
    pub value: String,
    pub hidden: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ItemInput {
    /// `None` creates a new item.
    pub id: Option<String>,
    pub kind: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub notes: String,
    /// `otpauth://` URI or base32 secret; empty for none.
    pub totp: String,
    pub folder: Option<String>,
    pub favorite: bool,
    pub card: Option<CardFields>,
    pub custom: Vec<CustomFieldData>,
}

/// An omitted field leaves the current register alone, including concurrent changes.
#[derive(Default, Deserialize)]
#[serde(
    tag = "action",
    content = "value",
    rename_all = "camelCase",
    deny_unknown_fields
)]
pub enum FieldPatch<T> {
    #[default]
    Unchanged,
    Set(T),
    Clear,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ItemPatch {
    pub title: FieldPatch<String>,
    pub username: FieldPatch<String>,
    pub password: FieldPatch<String>,
    pub urls: FieldPatch<Vec<String>>,
    pub notes: FieldPatch<String>,
    pub totp: FieldPatch<String>,
    pub folder: FieldPatch<String>,
    pub favorite: FieldPatch<bool>,
    pub card: CardPatch,
    pub custom: Vec<CustomFieldPatch>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct CardPatch {
    pub holder: FieldPatch<String>,
    pub brand: FieldPatch<String>,
    pub number: FieldPatch<String>,
    pub exp_month: FieldPatch<String>,
    pub exp_year: FieldPatch<String>,
    pub cvv: FieldPatch<String>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
pub enum CustomFieldPatch {
    Upsert {
        id: Option<String>,
        #[serde(default)]
        label: FieldPatch<String>,
        #[serde(default)]
        value: FieldPatch<String>,
        #[serde(default)]
        hidden: FieldPatch<bool>,
    },
    Remove {
        id: String,
    },
}

/// The webview's ordinary item response. Secret values have a separate command.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemDetail {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub username: String,
    pub urls: Vec<String>,
    pub folder: Option<String>,
    pub favorite: bool,
    pub trashed: bool,
    pub has_password: bool,
    pub has_notes: bool,
    pub has_totp: bool,
    pub card: Option<CardDetail>,
    pub passkey: Option<PasskeyView>,
    pub custom: Vec<CustomFieldDetail>,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub updated_by: String,
    pub password_history: Vec<ValueVersion>,
    pub conflicts: Vec<ConflictDetail>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CardDetail {
    pub holder: String,
    pub brand: String,
    pub exp_month: String,
    pub exp_year: String,
    pub has_number: bool,
    pub has_cvv: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomFieldDetail {
    pub id: String,
    pub label: String,
    pub hidden: bool,
    pub has_value: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictDetail {
    pub field: String,
    pub current: ValueVersion,
    pub alternatives: Vec<ValueVersion>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValueVersion {
    pub op: String,
    pub set_ms: u64,
    pub device: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum ItemSecret {
    Password,
    Notes,
    Totp,
    CardNumber,
    CardCvv,
    Custom { id: String },
    PasswordHistory { op: String },
    Conflict { field: String, op: String },
}

/// The visible side of a passkey (never the private key).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyView {
    pub rp_id: String,
    pub rp_name: String,
    pub user_name: String,
    pub user_display_name: String,
    pub created_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemView {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub notes: String,
    pub totp: String,
    pub folder: Option<String>,
    pub favorite: bool,
    pub trashed: bool,
    pub card: Option<CardFields>,
    pub passkey: Option<PasskeyView>,
    pub custom: Vec<CustomFieldData>,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub updated_by: String,
    pub password_history: Vec<HistoryEntry>,
    pub conflicts: Vec<ConflictView>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub value: String,
    pub set_ms: u64,
    pub device: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictView {
    pub field: String,
    pub current: ConflictValue,
    pub alternatives: Vec<ConflictValue>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictValue {
    /// Opaque id to pass to `resolve_conflict`.
    pub op: String,
    pub value: String,
    pub set_ms: u64,
    pub device: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderView {
    pub id: String,
    pub name: String,
    pub items: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining: u64,
}

pub fn encode_op_ref(r: &OpRef) -> String {
    format!("{}:{}", r.author.to_hex(), r.seq)
}

pub fn decode_op_ref(s: &str) -> Result<OpRef> {
    let (a, seq) = s
        .split_once(':')
        .ok_or_else(|| EngineError::Invalid("bad op reference".into()))?;
    Ok(OpRef {
        author: DeviceId::from_hex(a)?,
        seq: seq
            .parse()
            .map_err(|_| EngineError::Invalid("bad op reference".into()))?,
    })
}

pub(crate) fn device_label(state: &VaultState, id: &DeviceId) -> String {
    state
        .devices
        .get(id)
        .map(|d| d.name.clone())
        .unwrap_or_else(|| format!("Device {}", &id.fingerprint()[..4]))
}

fn text(s: &str) -> FieldValue {
    let t = s.trim();
    if t.is_empty() {
        FieldValue::Null
    } else {
        FieldValue::Text(s.to_string())
    }
}

fn title_field(title: &str) -> Result<FieldValue> {
    match text(title.trim()) {
        FieldValue::Null => Err(EngineError::Invalid("title is required".into())),
        title => Ok(title),
    }
}

fn urls_field(urls: &[String]) -> FieldValue {
    let urls: Vec<_> = urls
        .iter()
        .map(|url| url.trim())
        .filter(|url| !url.is_empty())
        .map(str::to_owned)
        .collect();
    if urls.is_empty() {
        FieldValue::Null
    } else {
        FieldValue::List(urls)
    }
}

fn totp_field(totp: &str) -> Result<FieldValue> {
    let totp = totp.trim();
    if totp.is_empty() {
        return Ok(FieldValue::Null);
    }
    let spec =
        TotpSpec::parse(totp).map_err(|e| EngineError::Invalid(format!("2FA secret: {e}")))?;
    Ok(FieldValue::Text(spec.to_uri()))
}

fn folder_field(folder: &str) -> Result<FieldValue> {
    let folder = folder.trim();
    if folder.is_empty() {
        return Ok(FieldValue::Null);
    }
    Ok(FieldValue::Text(FolderId::parse(folder)?.to_string()))
}

fn card_number_field(number: &str) -> FieldValue {
    text(&number.replace([' ', '-'], ""))
}

/// Field values described by `input`. Empty strings clear fields.
pub(crate) fn input_fields(input: &ItemInput) -> Result<BTreeMap<String, FieldValue>> {
    let title = title_field(&input.title)?;
    let kind = if input.kind.trim().is_empty() {
        kinds::LOGIN
    } else {
        input.kind.trim()
    };
    if kind == "file" {
        return Err(EngineError::Invalid(
            "this item type is no longer supported".into(),
        ));
    }
    let mut m = BTreeMap::new();
    m.insert(keys::KIND.to_string(), FieldValue::Text(kind.to_string()));
    m.insert(keys::TITLE.to_string(), title);
    m.insert(keys::USERNAME.to_string(), text(&input.username));
    m.insert(keys::PASSWORD.to_string(), text(&input.password));
    m.insert(keys::NOTES.to_string(), text(&input.notes));
    m.insert(keys::URLS.to_string(), urls_field(&input.urls));
    m.insert(keys::TOTP.to_string(), totp_field(&input.totp)?);
    m.insert(
        keys::FOLDER.to_string(),
        folder_field(input.folder.as_deref().unwrap_or(""))?,
    );
    m.insert(keys::FAVORITE.to_string(), FieldValue::Bool(input.favorite));
    if let Some(card) = &input.card {
        m.insert(keys::CARD_HOLDER.to_string(), text(&card.holder));
        m.insert(keys::CARD_BRAND.to_string(), text(&card.brand));
        m.insert(
            keys::CARD_NUMBER.to_string(),
            card_number_field(&card.number),
        );
        m.insert(keys::CARD_EXP_MONTH.to_string(), text(&card.exp_month));
        m.insert(keys::CARD_EXP_YEAR.to_string(), text(&card.exp_year));
        m.insert(keys::CARD_CVV.to_string(), text(&card.cvv));
    }
    for c in &input.custom {
        if c.label.trim().is_empty() && c.value.is_empty() {
            continue;
        }
        let id = match &c.id {
            Some(id) if !id.is_empty() => id.clone(),
            _ => ItemId::random()?.to_string(),
        };
        m.insert(
            format!("{}{id}", keys::CUSTOM_PREFIX),
            FieldValue::Custom(CustomField {
                label: c.label.trim().to_string(),
                value: c.value.clone(),
                hidden: c.hidden,
            }),
        );
    }
    Ok(m)
}

impl<T> FieldPatch<T> {
    fn add(
        &self,
        desired: &mut BTreeMap<String, FieldValue>,
        key: &str,
        convert: impl FnOnce(&T) -> Result<FieldValue>,
    ) -> Result<()> {
        let value = match self {
            Self::Unchanged => return Ok(()),
            Self::Set(value) => convert(value)?,
            Self::Clear => FieldValue::Null,
        };
        desired.insert(key.to_string(), value);
        Ok(())
    }

    fn apply(&self, current: &mut T, clear: T)
    where
        T: Clone,
    {
        match self {
            Self::Unchanged => {}
            Self::Set(value) => current.clone_from(value),
            Self::Clear => *current = clear,
        }
    }
}

pub(crate) fn patch_fields(item: &ItemState, patch: &ItemPatch) -> Result<Vec<FieldSet>> {
    let mut desired = BTreeMap::new();
    if matches!(patch.title, FieldPatch::Clear) {
        return Err(EngineError::Invalid("title is required".into()));
    }
    patch
        .title
        .add(&mut desired, keys::TITLE, |value| title_field(value))?;
    patch
        .urls
        .add(&mut desired, keys::URLS, |value| Ok(urls_field(value)))?;
    patch
        .totp
        .add(&mut desired, keys::TOTP, |value| totp_field(value))?;
    patch
        .folder
        .add(&mut desired, keys::FOLDER, |value| folder_field(value))?;
    patch.favorite.add(&mut desired, keys::FAVORITE, |value| {
        Ok(FieldValue::Bool(*value))
    })?;
    patch
        .card
        .number
        .add(&mut desired, keys::CARD_NUMBER, |value| {
            Ok(card_number_field(value))
        })?;
    for (field, key) in [
        (&patch.username, keys::USERNAME),
        (&patch.password, keys::PASSWORD),
        (&patch.notes, keys::NOTES),
        (&patch.card.holder, keys::CARD_HOLDER),
        (&patch.card.brand, keys::CARD_BRAND),
        (&patch.card.exp_month, keys::CARD_EXP_MONTH),
        (&patch.card.exp_year, keys::CARD_EXP_YEAR),
        (&patch.card.cvv, keys::CARD_CVV),
    ] {
        field.add(&mut desired, key, |value| Ok(text(value)))?;
    }
    for change in &patch.custom {
        let (key, value) = match change {
            CustomFieldPatch::Remove { id } => {
                (format!("{}{id}", keys::CUSTOM_PREFIX), FieldValue::Null)
            }
            CustomFieldPatch::Upsert {
                id,
                label,
                value,
                hidden,
            } => {
                let (key, mut field) = match id {
                    Some(id) => {
                        let key = format!("{}{id}", keys::CUSTOM_PREFIX);
                        let Some(FieldValue::Custom(field)) = item.get(&key) else {
                            return Err(EngineError::NotFound("custom field".into()));
                        };
                        (key, field.clone())
                    }
                    None => (
                        format!("{}{}", keys::CUSTOM_PREFIX, ItemId::random()?),
                        CustomField {
                            label: String::new(),
                            value: String::new(),
                            hidden: false,
                        },
                    ),
                };
                if let FieldPatch::Set(label) = label {
                    field.label = label.trim().to_owned();
                } else if matches!(label, FieldPatch::Clear) {
                    field.label.clear();
                }
                value.apply(&mut field.value, String::new());
                hidden.apply(&mut field.hidden, false);
                let value = if field.label.is_empty() && field.value.is_empty() {
                    FieldValue::Null
                } else {
                    FieldValue::Custom(field)
                };
                (key, value)
            }
        };
        if desired.insert(key, value).is_some() {
            return Err(EngineError::Invalid("duplicate custom field change".into()));
        }
    }
    Ok(diff_fields(item, desired))
}

/// Field sets that turn `current` into `desired` (custom fields missing from
/// `desired` are cleared). Each set records the value it replaces as its base.
pub(crate) fn diff(current: &ItemState, desired: BTreeMap<String, FieldValue>) -> Vec<FieldSet> {
    let mut sets = Vec::new();
    for (key, entries) in &current.fields {
        let is_live = entries.last().is_some_and(|e| !e.value.is_null());
        if key.starts_with(keys::CUSTOM_PREFIX) && is_live && !desired.contains_key(key) {
            sets.push(FieldSet {
                key: key.clone(),
                value: FieldValue::Null,
                base: entries.last().map(|e| e.stamp.op_ref()),
            });
        }
    }
    sets.extend(diff_fields(current, desired));
    sets
}

fn diff_fields(current: &ItemState, desired: BTreeMap<String, FieldValue>) -> Vec<FieldSet> {
    let mut sets = Vec::new();
    for (key, value) in desired {
        let winner = current.winner(&key);
        let unchanged = match winner {
            Some(w) => w.value == value,
            None => value.is_null(),
        };
        if !unchanged {
            sets.push(FieldSet {
                key,
                value,
                base: winner.map(|w| w.stamp.op_ref()),
            });
        }
    }
    sets
}

pub(crate) fn summary(item: &ItemState) -> ItemSummary {
    let kind = item.text(keys::KIND).unwrap_or(kinds::LOGIN).to_string();
    let subtitle = if kind == kinds::CARD {
        let brand = item.text(keys::CARD_BRAND).unwrap_or("Card");
        let last4: String = item
            .text(keys::CARD_NUMBER)
            .map(|n| {
                n.chars()
                    .rev()
                    .take(4)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect()
            })
            .unwrap_or_default();
        if last4.is_empty() {
            brand.to_string()
        } else {
            format!("{brand} •••• {last4}")
        }
    } else {
        item.text(keys::USERNAME).unwrap_or("").to_string()
    };
    ItemSummary {
        id: item.id.to_string(),
        kind,
        title: item.text(keys::TITLE).unwrap_or("(untitled)").to_string(),
        subtitle,
        url: item
            .get(keys::URLS)
            .and_then(FieldValue::as_list)
            .and_then(|l| l.first().cloned()),
        favorite: item.flag(keys::FAVORITE),
        folder: item.text(keys::FOLDER).map(str::to_string),
        has_password: item.text(keys::PASSWORD).is_some(),
        has_totp: item.text(keys::TOTP).is_some(),
        trashed: item.is_trashed(),
        updated_ms: item.updated.wall_ms(),
        conflicted: !item.conflicted_fields().is_empty(),
    }
}

fn value_text(v: &FieldValue) -> String {
    match v {
        FieldValue::Text(s) => s.clone(),
        FieldValue::Bool(b) => b.to_string(),
        FieldValue::List(l) => l.join("\n"),
        FieldValue::Custom(c) => c.value.clone(),
        FieldValue::Null => String::new(),
        FieldValue::Unknown => "(unsupported value)".into(),
    }
}

fn passkey_view(item: &ItemState, kind: &str) -> Option<PasskeyView> {
    let s = |key| item.text(key).unwrap_or("").to_string();
    (kind == kinds::PASSKEY).then(|| PasskeyView {
        rp_id: s(keys::PASSKEY_RP_ID),
        rp_name: s(keys::PASSKEY_RP_NAME),
        user_name: s(keys::PASSKEY_USER_NAME),
        user_display_name: s(keys::PASSKEY_USER_DISPLAY_NAME),
        created_ms: s(keys::PASSKEY_CREATED_MS).parse().unwrap_or(0),
    })
}

fn custom_fields(item: &ItemState) -> impl Iterator<Item = (&str, &CustomField)> {
    item.fields.keys().filter_map(|key| {
        let id = key.strip_prefix(keys::CUSTOM_PREFIX)?;
        match item.get(key)? {
            FieldValue::Custom(field) => Some((id, field)),
            _ => None,
        }
    })
}

fn password_history(item: &ItemState) -> impl Iterator<Item = (&FieldEntry, &str)> {
    item.history(keys::PASSWORD)
        .filter_map(|entry| entry.value.as_text().map(|value| (entry, value)))
        .take(20)
}

fn can_show_conflict(field: &str) -> bool {
    // A passkey is registered as one operation, and its fields must not be mixed or revealed.
    !field.starts_with("passkey.") && !field.starts_with("file.")
}

fn card_present(item: &ItemState, kind: &str) -> bool {
    kind == kinds::CARD || item.fields.keys().any(|key| key.starts_with("card."))
}

fn urls(item: &ItemState) -> Vec<String> {
    item.get(keys::URLS)
        .and_then(FieldValue::as_list)
        .map(<[String]>::to_vec)
        .unwrap_or_default()
}

pub(crate) fn detail(state: &VaultState, item: &ItemState) -> ItemDetail {
    let s = |key| item.text(key).unwrap_or("").to_string();
    let kind = item.text(keys::KIND).unwrap_or(kinds::LOGIN).to_string();
    let version = |entry: &FieldEntry| ValueVersion {
        op: encode_op_ref(&entry.stamp.op_ref()),
        set_ms: entry.stamp.wall_ms(),
        device: device_label(state, &entry.stamp.author),
    };
    let card = card_present(item, &kind).then(|| CardDetail {
        holder: s(keys::CARD_HOLDER),
        brand: s(keys::CARD_BRAND),
        exp_month: s(keys::CARD_EXP_MONTH),
        exp_year: s(keys::CARD_EXP_YEAR),
        has_number: item.text(keys::CARD_NUMBER).is_some(),
        has_cvv: item.text(keys::CARD_CVV).is_some(),
    });
    let passkey = passkey_view(item, &kind);
    ItemDetail {
        id: item.id.to_string(),
        kind,
        title: s(keys::TITLE),
        username: s(keys::USERNAME),
        urls: urls(item),
        folder: item.text(keys::FOLDER).map(str::to_string),
        favorite: item.flag(keys::FAVORITE),
        trashed: item.is_trashed(),
        has_password: item.text(keys::PASSWORD).is_some(),
        has_notes: item.text(keys::NOTES).is_some(),
        has_totp: item.text(keys::TOTP).is_some(),
        card,
        passkey,
        custom: custom_fields(item)
            .map(|(id, field)| CustomFieldDetail {
                id: id.to_string(),
                label: field.label.clone(),
                hidden: field.hidden,
                has_value: !field.value.is_empty(),
                value: (!field.hidden).then(|| field.value.clone()),
            })
            .collect(),
        created_ms: item.created.wall_ms(),
        updated_ms: item.updated.wall_ms(),
        updated_by: device_label(state, &item.updated.author),
        password_history: password_history(item)
            .map(|(entry, _)| version(entry))
            .collect(),
        conflicts: item
            .conflicted_fields()
            .into_iter()
            .filter(|field| can_show_conflict(field))
            .filter_map(|field| {
                Some(ConflictDetail {
                    field: field.to_string(),
                    current: version(item.winner(field)?),
                    alternatives: item.conflicts(field).into_iter().map(version).collect(),
                })
            })
            .collect(),
    }
}

pub(crate) fn reveal(item: &ItemState, secret: &ItemSecret) -> Result<String> {
    let field = match secret {
        ItemSecret::Password => keys::PASSWORD,
        ItemSecret::Notes => keys::NOTES,
        ItemSecret::Totp => keys::TOTP,
        ItemSecret::CardNumber => keys::CARD_NUMBER,
        ItemSecret::CardCvv => keys::CARD_CVV,
        ItemSecret::Custom { id } => {
            let key = format!("{}{id}", keys::CUSTOM_PREFIX);
            return match item.get(&key) {
                Some(FieldValue::Custom(field)) => Ok(field.value.clone()),
                _ => Err(EngineError::NotFound("custom field".into())),
            };
        }
        ItemSecret::PasswordHistory { op } => {
            let op = decode_op_ref(op)?;
            return password_history(item)
                .find(|(entry, _)| entry.stamp.op_ref() == op)
                .map(|(_, value)| value.to_string())
                .ok_or_else(|| EngineError::NotFound("history value".into()));
        }
        ItemSecret::Conflict { field, op } => {
            let op = decode_op_ref(op)?;
            if can_show_conflict(field) {
                let alternatives = item.conflicts(field);
                if !alternatives.is_empty() {
                    return alternatives
                        .into_iter()
                        .chain(item.winner(field))
                        .find(|entry| entry.stamp.op_ref() == op)
                        .map(|entry| value_text(&entry.value))
                        .ok_or_else(|| EngineError::NotFound("conflict value".into()));
                }
            }
            return Err(EngineError::NotFound("conflict value".into()));
        }
    };
    item.text(field)
        .map(str::to_string)
        .ok_or_else(|| EngineError::NotFound("field".into()))
}

pub(crate) fn view(state: &VaultState, item: &ItemState) -> ItemView {
    let s = |k: &str| item.text(k).unwrap_or("").to_string();
    let kind = item.text(keys::KIND).unwrap_or(kinds::LOGIN).to_string();
    let card = card_present(item, &kind).then(|| CardFields {
        holder: s(keys::CARD_HOLDER),
        brand: s(keys::CARD_BRAND),
        number: s(keys::CARD_NUMBER),
        exp_month: s(keys::CARD_EXP_MONTH),
        exp_year: s(keys::CARD_EXP_YEAR),
        cvv: s(keys::CARD_CVV),
    });
    let passkey = passkey_view(item, &kind);
    let custom = custom_fields(item)
        .map(|(id, c)| CustomFieldData {
            id: Some(id.to_string()),
            label: c.label.clone(),
            value: c.value.clone(),
            hidden: c.hidden,
        })
        .collect();
    let password_history = password_history(item)
        .map(|(e, value)| HistoryEntry {
            value: value.to_string(),
            set_ms: e.stamp.wall_ms(),
            device: device_label(state, &e.stamp.author),
        })
        .collect();
    let conflicts = item
        .conflicted_fields()
        .into_iter()
        .filter(|field| can_show_conflict(field))
        .filter_map(|field| {
            let winner = item.winner(field)?;
            let to_value = |e: &lp_core::materialize::FieldEntry| ConflictValue {
                op: encode_op_ref(&e.stamp.op_ref()),
                value: value_text(&e.value),
                set_ms: e.stamp.wall_ms(),
                device: device_label(state, &e.stamp.author),
            };
            Some(ConflictView {
                field: field.to_string(),
                current: to_value(winner),
                alternatives: item.conflicts(field).into_iter().map(to_value).collect(),
            })
        })
        .collect();
    ItemView {
        id: item.id.to_string(),
        kind,
        title: s(keys::TITLE),
        username: s(keys::USERNAME),
        password: s(keys::PASSWORD),
        urls: urls(item),
        notes: s(keys::NOTES),
        totp: s(keys::TOTP),
        folder: item.text(keys::FOLDER).map(str::to_string),
        favorite: item.flag(keys::FAVORITE),
        trashed: item.is_trashed(),
        card,
        passkey,
        custom,
        created_ms: item.created.wall_ms(),
        updated_ms: item.updated.wall_ms(),
        updated_by: device_label(state, &item.updated.author),
        password_history,
        conflicts,
    }
}

pub(crate) fn matches(item: &ItemState, q: &ItemQuery) -> bool {
    // Keep records from the removed development feature on disk, outside the supported UI.
    if item.text(keys::KIND) == Some("file") {
        return false;
    }
    if item.is_trashed() != q.trash {
        return false;
    }
    if q.favorites && !item.flag(keys::FAVORITE) {
        return false;
    }
    if let Some(folder) = q.folder.as_deref().filter(|f| !f.is_empty())
        && item.text(keys::FOLDER) != Some(folder)
    {
        return false;
    }
    match q.search.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(needle) => {
            let needle = needle.to_lowercase();
            let hit = |k: &str| {
                item.text(k)
                    .is_some_and(|v| v.to_lowercase().contains(&needle))
            };
            hit(keys::TITLE)
                || hit(keys::USERNAME)
                || hit(keys::NOTES)
                || item
                    .get(keys::URLS)
                    .and_then(FieldValue::as_list)
                    .is_some_and(|l| l.iter().any(|u| u.to_lowercase().contains(&needle)))
        }
    }
}
