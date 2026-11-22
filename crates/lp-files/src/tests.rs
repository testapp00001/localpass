use std::fs;
use std::io::ErrorKind;

use super::*;

fn temp_dir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

#[test]
fn replacements_are_complete_and_do_not_change_hard_link_targets() {
    let dir = temp_dir();
    let path = dir.path().join("export.json");
    let other = dir.path().join("other.json");
    fs::write(&other, b"old").unwrap();
    fs::hard_link(&other, &path).unwrap();
    write(&path, b"new").unwrap();
    assert_eq!(fs::read(&other).unwrap(), b"old");
    assert_eq!(fs::read(&path).unwrap(), b"new");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn concurrent_writers_create_only_one_complete_secret() {
    let dir = temp_dir();
    let path = dir.path().join("device.key");
    std::thread::scope(|scope| {
        let one = scope.spawn(|| write_new(&path, b"first"));
        let two = scope.spawn(|| write_new(&path, b"second"));
        let (content, err) = match (one.join().unwrap(), two.join().unwrap()) {
            (Ok(()), Err(err)) => (b"first".as_slice(), err),
            (Err(err), Ok(())) => (b"second".as_slice(), err),
            outcomes => panic!("expected one successful creation, got {outcomes:?}"),
        };
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(read_secret(&path).unwrap(), content);
    });
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn refuses_linked_parent_directories() {
    let dir = temp_dir();
    let child = dir.path().join("linked");
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path(), &child).unwrap();
    #[cfg(windows)]
    if let Err(err) = std::os::windows::fs::symlink_dir(dir.path(), &child) {
        if err.raw_os_error() == Some(1314) {
            return;
        }
        panic!("could not create link fixture: {err}");
    }
    assert!(write(&child.join("export.json"), b"secret").is_err());
    assert!(!dir.path().join("export.json").exists());
}

#[test]
fn refuses_even_a_dangling_destination_symlink() {
    let dir = temp_dir();
    let path = dir.path().join("export.json");
    let missing = dir.path().join("missing.json");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&missing, &path).unwrap();
    #[cfg(windows)]
    if let Err(err) = std::os::windows::fs::symlink_file(&missing, &path) {
        if err.raw_os_error() == Some(1314) {
            return;
        }
        panic!("could not create link fixture: {err}");
    }
    assert!(write(&path, b"secret").is_err());
    assert!(read_secret(&path).is_err());
    assert_eq!(fs::read_link(&path).unwrap(), missing);
    assert!(!missing.exists());
}

#[cfg(unix)]
#[test]
fn creates_private_files_and_repairs_older_secret_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir();
    let path = dir.path().join("device.key");
    write_new(&path, b"original key").unwrap();
    let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(), 0o600);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(read_secret(&path).unwrap(), b"original key");
    assert_eq!(mode(), 0o600);
}

#[cfg(windows)]
#[test]
fn failed_replacement_preserves_the_old_file_and_cleans_the_temporary_file() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = temp_dir();
    let path = dir.path().join("backup.lpbackup");
    write(&path, b"old backup").unwrap();
    let old = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&path)
        .unwrap();
    assert!(write(&path, b"new backup").is_err());
    drop(old);
    assert_eq!(fs::read(&path).unwrap(), b"old backup");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    write(&path, b"new backup").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new backup");
}
