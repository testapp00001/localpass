//! Vault generations on disk (Phase 9.2, task 3a).
//!
//! A recovery replaces the vault with a new one built next to it, so the data directory can
//! hold several vault databases ("generations"):
//!
//! * generation 0 is `vault.db` (every install before recovery existed; nothing to migrate),
//! * generation N >= 1 is `vault-g<N>.db` (plus SQLite's `-wal`, `-shm`, `-journal` files).
//!
//! Numbers only grow and are never reused (`last` remembers the highest one handed out).
//!
//! The state file [`STATE_FILE`] (JSON, nothing secret in it) says which generation is active,
//! which one a recovery is building (`pending`) and which old ones are kept as recovery
//! archives. Absent means generation 0 is active, nothing is pending and there are no archives.
//! It is replaced atomically ([`save`]): written to a temporary file in the same directory,
//! flushed to disk, then renamed over the old file. On Unix the rename is followed by a flush of
//! the directory, so the new name is on disk when [`save`] returns. On Windows the standard
//! library cannot open a directory to flush it, so the rename is
//! `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`, which returns only after
//! the move is on disk. Either way a power cut after [`save`] returned never brings back the
//! old state (which matters for the activation write: falling back to `Staging` would roll back
//! a vault already in use), and one during it leaves the old or the new file, never a mix.
//! An unreadable state file or one of another version stops the engine from opening: it never
//! guesses which generation holds the vault.
//!
//! Recovery's steps against this file (see `recovery.rs`): pending `Staging` (target being
//! built) -> pending `Prepared` (target built and verified) -> one write that makes the target
//! active, adds the source to `archives` and clears `pending` (the activation point). [`resume`]
//! finishes an interrupted transition when the engine opens: `Staging` is rolled back (the
//! target's files are deleted, the source stays active and unchanged), `Prepared` is completed.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use lp_store::Store;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::error::{EngineError, Result};
use crate::keys::meta;

/// The state file's name in the data directory.
pub const STATE_FILE: &str = "generations";
const TEMP_FILE: &str = "generations.tmp";
const STATE_VERSION: u32 = 1;

/// How far a pending recovery got.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    /// The target is being built; it may be incomplete.
    Staging,
    /// The target is complete and verified; only the activation write is left.
    Prepared,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pending {
    pub target: u64,
    pub source: u64,
    pub stage: Stage,
    /// The source vault's id (hex) and format, for its archive entry.
    pub source_vault: String,
    pub source_format: u32,
    /// The source snapshot's revision (hex) the target was built from.
    pub revision: String,
    pub started_ms: u64,
}

/// An earlier generation kept after a recovery replaced it. Inert: it holds no quick-unlock or
/// network keys, never syncs, and only its own master password opens it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArchiveEntry {
    pub generation: u64,
    /// Hex.
    pub vault_id: String,
    pub format: u32,
    pub archived_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GenerationState {
    pub v: u32,
    pub active: u64,
    /// The highest generation number ever handed out.
    pub last: u64,
    pub pending: Option<Pending>,
    pub archives: Vec<ArchiveEntry>,
}

impl Default for GenerationState {
    fn default() -> Self {
        Self {
            v: STATE_VERSION,
            active: 0,
            last: 0,
            pending: None,
            archives: Vec::new(),
        }
    }
}

impl GenerationState {
    /// The number for a new generation: above every one used so far.
    pub fn next_generation(&self) -> Result<u64> {
        let used = self
            .archives
            .iter()
            .map(|a| a.generation)
            .chain(self.pending.as_ref().map(|p| p.target))
            .chain([self.active, self.last])
            .max()
            .unwrap_or(0);
        used.checked_add(1)
            .ok_or_else(|| EngineError::Invalid("no vault generation number is left".into()))
    }

    /// The activation step: the pending target becomes active, its source an archive, nothing
    /// is pending. The same for a running recovery and for [`resume`].
    pub fn activate(&mut self, archived_ms: u64) -> Result<()> {
        let p = self
            .pending
            .take()
            .ok_or_else(|| EngineError::Invalid("no recovery to activate".into()))?;
        self.active = p.target;
        self.last = self.last.max(p.target);
        if !self.archives.iter().any(|a| a.generation == p.source) {
            self.archives.push(ArchiveEntry {
                generation: p.source,
                vault_id: p.source_vault,
                format: p.source_format,
                archived_ms,
            });
        }
        Ok(())
    }

    fn check(&self) -> Result<()> {
        let bad = |what: &str| {
            EngineError::Invalid(format!(
                "the vault generation file ({STATE_FILE}) is damaged: {what}; LocalPass does not \
                 guess which vault to open"
            ))
        };
        if self.archives.iter().any(|a| a.generation == self.active) {
            return Err(bad("the active vault is also listed as an archive"));
        }
        if let Some(p) = &self.pending
            && (p.target == self.active
                || p.target == p.source
                || self.archives.iter().any(|a| a.generation == p.target))
        {
            return Err(bad("the pending recovery names a vault already in use"));
        }
        Ok(())
    }
}

/// The database file of `generation`.
pub fn db_path(dir: &Path, generation: u64) -> PathBuf {
    if generation == 0 {
        dir.join("vault.db")
    } else {
        dir.join(format!("vault-g{generation}.db"))
    }
}

/// Every file SQLite may keep for `generation`.
pub fn files(dir: &Path, generation: u64) -> Vec<PathBuf> {
    let db = db_path(dir, generation);
    let mut out = vec![db.clone()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = db.clone().into_os_string();
        name.push(suffix);
        out.push(PathBuf::from(name));
    }
    out
}

/// Deletes `generation`'s files; missing ones are fine.
pub fn delete_files(dir: &Path, generation: u64) -> Result<()> {
    for f in files(dir, generation) {
        match fs::remove_file(&f) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Reads the state file; absent means the default (generation 0, nothing else).
pub fn load(dir: &Path) -> Result<GenerationState> {
    let bytes = match fs::read(dir.join(STATE_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(GenerationState::default());
        }
        Err(e) => return Err(e.into()),
    };
    #[derive(Deserialize)]
    struct Probe {
        v: u32,
    }
    let damaged = |e: serde_json::Error| {
        EngineError::Invalid(format!(
            "the vault generation file ({STATE_FILE}) cannot be read ({e}); LocalPass does not \
             guess which vault to open"
        ))
    };
    let probe: Probe = serde_json::from_slice(&bytes).map_err(damaged)?;
    if probe.v != STATE_VERSION {
        return Err(EngineError::Invalid(format!(
            "the vault generation file ({STATE_FILE}) has version {}, this LocalPass reads only \
             version {STATE_VERSION}; LocalPass does not guess which vault to open",
            probe.v
        )));
    }
    let state: GenerationState = serde_json::from_slice(&bytes).map_err(damaged)?;
    state.check()?;
    Ok(state)
}

/// Replaces the state file atomically (see the module notes).
pub fn save(dir: &Path, state: &GenerationState) -> Result<()> {
    state.check()?;
    let bytes =
        serde_json::to_vec_pretty(state).map_err(|e| EngineError::Invalid(e.to_string()))?;
    let tmp = dir.join(TEMP_FILE);
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    replace_durably(&tmp, &dir.join(STATE_FILE))
}

/// Renames `tmp` over `dst` and returns once the rename is on disk.
#[cfg(windows)]
fn replace_durably(tmp: &Path, dst: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let wide = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain([0]).collect() };
    let (from, to) = (wide(tmp), wide(dst));
    // SAFETY: both are NUL-terminated UTF-16 strings that live across the call.
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Renames `tmp` over `dst` and returns once the rename is on disk.
#[cfg(not(windows))]
fn replace_durably(tmp: &Path, dst: &Path) -> Result<()> {
    fs::rename(tmp, dst)?;
    #[cfg(unix)]
    fs::File::open(dst.parent().unwrap_or(Path::new(".")))?.sync_all()?;
    Ok(())
}

/// Finishes or rolls back a transition a crash interrupted, then tidies the archives. Returns
/// the state to open with. Called by `Engine::open` before any store is opened.
pub fn resume(dir: &Path) -> Result<GenerationState> {
    let mut state = load(dir)?;
    if let Some(p) = state.pending.clone() {
        match p.stage {
            Stage::Staging => {
                // Possibly incomplete: never selected. The source is active and unchanged.
                delete_files(dir, p.target)?;
                state.pending = None;
                save(dir, &state)?;
                info!(target = p.target, "an interrupted recovery was rolled back");
            }
            Stage::Prepared => {
                if !db_path(dir, p.target).exists() {
                    return Err(EngineError::Invalid(format!(
                        "the recovered vault (generation {}) is missing; LocalPass does not \
                         guess which vault to open",
                        p.target
                    )));
                }
                state.activate(lp_core::hlc::now_ms())?;
                save(dir, &state)?;
                info!(
                    active = state.active,
                    "an interrupted recovery was completed"
                );
            }
        }
    }
    if state.active != 0 && !db_path(dir, state.active).exists() {
        return Err(EngineError::Invalid(format!(
            "the active vault (generation {}) is missing",
            state.active
        )));
    }
    remove_orphans(dir, &state);
    tidy_archives(dir, &mut state)?;
    Ok(state)
}

/// Deletes the files of generations that are neither active, pending nor archived (a rolled
/// back recovery whose files could not be deleted at the time). Best effort.
fn remove_orphans(dir: &Path, state: &GenerationState) {
    for g in 1..=state.last {
        let used = g == state.active
            || state.pending.as_ref().is_some_and(|p| p.target == g)
            || state.archives.iter().any(|a| a.generation == g);
        if !used
            && files(dir, g).iter().any(|f| f.exists())
            && let Err(e) = delete_files(dir, g)
        {
            warn!(generation = g, error = %e, "could not remove a left-over vault generation");
        }
    }
}

/// Archive hygiene, idempotent: every archive loses its quick-unlock and network keys (only its
/// master password opens it, and it never syncs); an entry whose files are gone is dropped.
pub fn tidy_archives(dir: &Path, state: &mut GenerationState) -> Result<()> {
    let before = state.archives.len();
    state
        .archives
        .retain(|a| db_path(dir, a.generation).exists());
    for a in &state.archives {
        if let Err(e) = strip_archive(&db_path(dir, a.generation)) {
            warn!(generation = a.generation, error = %e, "could not tidy a recovery archive");
        }
    }
    if state.archives.len() != before {
        save(dir, state)?;
    }
    Ok(())
}

/// Removes the keys that would let an archive unlock without its password or sync.
pub fn strip_archive(path: &Path) -> Result<()> {
    let store = Store::open(path)?;
    strip_store(&store)
}

/// [`strip_archive`] on an open store.
pub fn strip_store(store: &Store) -> Result<()> {
    store.meta_delete(meta::KEYS_QUICK)?;
    store.meta_delete(meta::KEYS_NET)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(stage: Stage) -> Pending {
        Pending {
            target: 1,
            source: 0,
            stage,
            source_vault: "00".into(),
            source_format: 2,
            revision: "ab".into(),
            started_ms: 5,
        }
    }

    #[test]
    fn the_state_file_round_trips_and_refuses_what_it_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(dir.path()).unwrap(), GenerationState::default());
        let mut st = GenerationState {
            pending: Some(pending(Stage::Staging)),
            ..Default::default()
        };
        save(dir.path(), &st).unwrap();
        assert_eq!(load(dir.path()).unwrap(), st);
        assert!(!dir.path().join(TEMP_FILE).exists());
        st.activate(9).unwrap();
        assert_eq!((st.active, st.archives.len()), (1, 1));
        assert_eq!(st.next_generation().unwrap(), 2);

        let path = dir.path().join(STATE_FILE);
        fs::write(&path, b"{ not json").unwrap();
        assert!(matches!(load(dir.path()), Err(EngineError::Invalid(_))));
        fs::write(&path, br#"{"v": 2, "active": 0}"#).unwrap();
        assert!(
            matches!(load(dir.path()), Err(EngineError::Invalid(m)) if m.contains("version 2"))
        );
        // An active generation that is also an archive is refused, not guessed around.
        fs::write(
            &path,
            br#"{"v":1,"active":1,"last":1,"pending":null,"archives":[{"generation":1,"vaultId":"00","format":2,"archivedMs":0}]}"#,
        )
        .unwrap();
        assert!(load(dir.path()).is_err());
    }

    #[test]
    fn resume_rolls_back_staging_and_completes_prepared() {
        let dir = tempfile::tempdir().unwrap();
        for f in files(dir.path(), 1) {
            fs::write(f, b"partial").unwrap();
        }
        save(
            dir.path(),
            &GenerationState {
                pending: Some(pending(Stage::Staging)),
                last: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let st = resume(dir.path()).unwrap();
        assert_eq!((st.active, st.pending.clone()), (0, None));
        assert!(files(dir.path(), 1).iter().all(|f| !f.exists()));
        // The number is not handed out again.
        assert_eq!(st.next_generation().unwrap(), 2);

        // Prepared: completed (the target must exist).
        Store::open(&db_path(dir.path(), 2)).unwrap();
        Store::open(&db_path(dir.path(), 0)).unwrap();
        let mut p = pending(Stage::Prepared);
        p.target = 2;
        save(
            dir.path(),
            &GenerationState {
                pending: Some(p),
                last: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let st = resume(dir.path()).unwrap();
        assert_eq!(st.active, 2);
        assert_eq!(st.archives[0].generation, 0);
        assert_eq!(load(dir.path()).unwrap(), st);
        // Left-over files of a rolled-back generation are removed.
        fs::write(db_path(dir.path(), 1), b"left over").unwrap();
        resume(dir.path()).unwrap();
        assert!(!db_path(dir.path(), 1).exists());
        // An archive whose files are gone is dropped.
        delete_files(dir.path(), 0).unwrap();
        let st = resume(dir.path()).unwrap();
        assert!(st.archives.is_empty());
    }
}
