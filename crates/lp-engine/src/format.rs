//! The vault's storage format and what this build may do with it (Phase 9.1 containment).
//!
//! Every vault records its format in the store's `meta` table under [`META_VAULT_FORMAT`]; a
//! vault without the entry is [`LEGACY_VAULT_FORMAT`]. A vault older than the build's current
//! format is *migration-required*: it can still be opened, unlocked, read, filled from and
//! exported, but it takes no new ops and no network sync or pairing runs for it, so legacy
//! synchronization cannot expose data while the migration is pending. A vault newer than the
//! build (written by a later LocalPass) is *unsupported*: this build neither unlocks, changes
//! nor syncs it (downgrade protection).
//!
//! Phase 9.2 introduced format 2 ([`LOGICAL_VAULT_FORMAT`]): version 2 ops, Lamport ordering
//! and membership without revocation (see `lp_core::op`, `lp_core::clock`, `lp_core::roster`).
//! It is [`CURRENT_VAULT_FORMAT`], so every legacy vault (no marker) is now migration-required;
//! the migration itself is a later task. A new or joined vault is format 2 and stores its
//! marker together with its keys. Tests can still make a legacy vault (or pretend a newer
//! format is current) with `EngineConfig::with_current_vault_format` (only with `cfg(test)` or
//! the `test-utils` feature).

use lp_core::op::OpVersion;
use serde::Serialize;

use crate::error::{EngineError, Result};

/// The format of every vault made before Phase 9.2 (no marker in `meta`): version 1 ops, HLC
/// ordering, revocation by roster op.
pub const LEGACY_VAULT_FORMAT: u32 = 1;

/// Format 2 (Phase 9.2): version 2 ops, Lamport ordering, removal by vault replacement.
pub const LOGICAL_VAULT_FORMAT: u32 = 2;

/// The format this build creates and syncs.
pub const CURRENT_VAULT_FORMAT: u32 = LOGICAL_VAULT_FORMAT;

/// `meta` key of the stored format: a big-endian `u32`, written by format 2 and later vaults
/// in the same transaction as their keys; absent means legacy.
pub const META_VAULT_FORMAT: &str = "vault.format";

/// The op version a vault format stores, or `None` for a format this build does not know.
pub fn op_version(format: u32) -> Option<OpVersion> {
    match format {
        LEGACY_VAULT_FORMAT => Some(OpVersion::V1),
        LOGICAL_VAULT_FORMAT => Some(OpVersion::V2),
        _ => None,
    }
}

/// What this build may do with a vault of a given format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "state")]
pub enum FormatState {
    /// The build's own format: everything works.
    Current,
    /// Older than the build: local inspection and recovery only, no writes, no sync.
    MigrationRequired { found: u32, current: u32 },
    /// Newer than the build (or an unreadable marker): not unlocked, changed or synced.
    Unsupported { found: u32, supported: u32 },
}

impl FormatState {
    pub fn is_current(self) -> bool {
        self == FormatState::Current
    }

    /// `Ok` when ops may be appended and sync may run.
    pub fn check_writable(self) -> Result<()> {
        match self {
            FormatState::Current => Ok(()),
            FormatState::MigrationRequired { .. } => Err(EngineError::MigrationRequired),
            FormatState::Unsupported { found, supported } => {
                Err(EngineError::UnsupportedVaultFormat { found, supported })
            }
        }
    }

    /// `Ok` when the vault may be unlocked and read (current or migration-required).
    pub fn check_readable(self) -> Result<()> {
        match self {
            FormatState::Unsupported { found, supported } => {
                Err(EngineError::UnsupportedVaultFormat { found, supported })
            }
            _ => Ok(()),
        }
    }
}

/// Reads a stored marker. A missing marker is legacy; a malformed one is treated as an unknown
/// newer format (`u32::MAX`), so it is never written to or synced.
pub fn decode(stored: Option<&[u8]>) -> u32 {
    match stored {
        None => LEGACY_VAULT_FORMAT,
        Some(bytes) => <[u8; 4]>::try_from(bytes)
            .map(u32::from_be_bytes)
            .unwrap_or(u32::MAX),
    }
}

/// The encoding [`decode`] reads (used by tests to mark a vault).
pub fn encode(format: u32) -> [u8; 4] {
    format.to_be_bytes()
}

/// Classifies a stored format against the build's current one.
pub fn classify(found: u32, current: u32) -> FormatState {
    match found.cmp(&current) {
        std::cmp::Ordering::Equal => FormatState::Current,
        std::cmp::Ordering::Less => FormatState::MigrationRequired { found, current },
        std::cmp::Ordering::Greater => FormatState::Unsupported {
            found,
            supported: current,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifier_orders_formats_against_the_current_one() {
        assert_eq!(CURRENT_VAULT_FORMAT, LOGICAL_VAULT_FORMAT);
        // Every legacy vault (no marker) now needs the migration.
        assert_eq!(
            classify(decode(None), CURRENT_VAULT_FORMAT),
            FormatState::MigrationRequired {
                found: LEGACY_VAULT_FORMAT,
                current: CURRENT_VAULT_FORMAT
            }
        );
        assert_eq!(
            classify(
                decode(Some(&encode(CURRENT_VAULT_FORMAT))),
                CURRENT_VAULT_FORMAT
            ),
            FormatState::Current
        );
        assert_eq!(op_version(LEGACY_VAULT_FORMAT), Some(OpVersion::V1));
        assert_eq!(op_version(LOGICAL_VAULT_FORMAT), Some(OpVersion::V2));
        assert_eq!(op_version(3), None);
        assert_eq!(op_version(u32::MAX), None);
        assert_eq!(classify(1, 1), FormatState::Current);
        assert_eq!(classify(2, 2), FormatState::Current);
        assert_eq!(
            classify(1, 2),
            FormatState::MigrationRequired {
                found: 1,
                current: 2
            }
        );
        assert_eq!(
            classify(3, 2),
            FormatState::Unsupported {
                found: 3,
                supported: 2
            }
        );
        assert_eq!(decode(Some(&encode(7))), 7);
        assert_eq!(decode(Some(b"x")), u32::MAX);
        assert_eq!(decode(Some(&[0, 0, 0, 0, 1])), u32::MAX);
        assert!(matches!(
            classify(decode(Some(b"junk")), 2),
            FormatState::Unsupported { .. }
        ));
    }

    #[test]
    fn gates_return_structured_errors() {
        assert!(FormatState::Current.check_writable().is_ok());
        assert!(FormatState::Current.check_readable().is_ok());
        let old = classify(1, 2);
        assert!(matches!(
            old.check_writable(),
            Err(EngineError::MigrationRequired)
        ));
        assert!(old.check_readable().is_ok());
        let new = classify(5, 2);
        assert!(matches!(
            new.check_writable(),
            Err(EngineError::UnsupportedVaultFormat {
                found: 5,
                supported: 2
            })
        ));
        assert!(new.check_readable().is_err());
    }
}
