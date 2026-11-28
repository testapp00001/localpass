//! Private file creation and atomic publication on local filesystems.

use std::io;
use std::path::Path;

#[cfg_attr(unix, path = "unix.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod platform;

/// Writes a private file, atomically replacing an existing regular file.
pub fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    platform::write(path, bytes, true)
}

/// Publishes a complete private file only if the destination does not exist.
pub fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    platform::write(path, bytes, false)
}

/// Reads a regular secret file without following links. On Unix, tightens the permissions
/// of older files owned by the current user before reading their contents.
pub fn read_secret(path: &Path) -> io::Result<Vec<u8>> {
    platform::read_secret(path)
}

fn temporary_name() -> io::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(format!(".localpass-{:032x}", u128::from_ne_bytes(bytes)))
}

fn invalid_destination() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected a regular file without links",
    )
}

fn permissions_unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "could not enforce private permissions on this filesystem",
    )
}

#[cfg(test)]
mod tests;
