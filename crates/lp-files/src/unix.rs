use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Component, Path};

use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, fchmod, fstat, linkat, mkdirat, open, openat, renameat,
    statat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::{invalid_destination, permissions_unavailable, temporary_name};

const PRIVATE_FILE: Mode = Mode::from_bits_truncate(0o600);
const PRIVATE_DIR: Mode = Mode::from_bits_truncate(0o700);
const DIR: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
#[cfg(any(target_os = "linux", target_os = "android"))]
const OPEN_DIR: OFlags = DIR.union(OFlags::PATH);
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const OPEN_DIR: OFlags = DIR.union(OFlags::RDONLY);

fn parent(path: &Path) -> io::Result<(OwnedFd, &OsStr)> {
    let name = path.file_name().ok_or_else(invalid_destination)?;
    let absolute = std::path::absolute(path)?;
    let dir = absolute.parent().ok_or_else(invalid_destination)?;
    // Resolve each ancestor relative to its already opened parent. Subsequent operations
    // use the resulting descriptor even if a directory is renamed while we write.
    let mut fd = open("/", OPEN_DIR, Mode::empty())?;
    for part in dir.components() {
        if matches!(part, Component::Normal(_) | Component::ParentDir) {
            fd = openat(&fd, part.as_os_str(), OPEN_DIR, Mode::empty())?;
        }
    }
    Ok((fd, name))
}

pub fn read_secret(path: &Path) -> io::Result<Vec<u8>> {
    let (parent, name) = parent(path)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = openat(&parent, name, flags, Mode::empty())?;
    let st = fstat(&fd)?;
    if !FileType::from_raw_mode(st.st_mode).is_file() || st.st_uid != geteuid().as_raw() {
        return Err(invalid_destination());
    }
    if Mode::from_raw_mode(st.st_mode).intersects(Mode::RWXG | Mode::RWXO) {
        if st.st_nlink != 1 {
            return Err(invalid_destination());
        }
        fchmod(&fd, PRIVATE_FILE)?;
        check_private(&fd)?;
    }
    let mut bytes = Vec::new();
    File::from(fd).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn check_private(fd: &OwnedFd) -> io::Result<()> {
    let st = fstat(fd)?;
    let mode = Mode::from_raw_mode(st.st_mode);
    if st.st_uid != geteuid().as_raw() || mode.intersects(Mode::RWXG | Mode::RWXO) {
        return Err(permissions_unavailable());
    }
    Ok(())
}

pub fn write(path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
    let (parent, name) = parent(path)?;
    check_destination(&parent, name, replace)?;

    // A private staging directory prevents another user from swapping the source file in
    // a shared destination directory. Even if they rename the staging directory itself,
    // its descriptor still identifies the directory we created.
    let temporary = temporary_name()?;
    mkdirat(&parent, temporary.as_str(), PRIVATE_DIR)?;
    let result = (|| {
        let stage = openat(
            &parent,
            temporary.as_str(),
            DIR | OFlags::RDONLY,
            Mode::empty(),
        )?;
        check_private(&stage)?;
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let fd = openat(&stage, "data", flags, PRIVATE_FILE)?;
        let result = (|| {
            check_private(&fd)?;
            let mut file = File::from(fd);
            file.write_all(bytes)?;
            file.sync_all()?;
            check_destination(&parent, name, replace)?;
            if replace {
                renameat(&stage, "data", &parent, name)?;
            } else {
                linkat(&stage, "data", &parent, name, AtFlags::empty())?;
            }
            Ok(())
        })();
        let _ = unlinkat(&stage, "data", AtFlags::empty());
        result
    })();
    let _ = unlinkat(&parent, temporary.as_str(), AtFlags::REMOVEDIR);
    // The rename has already committed. Flush the directory where the filesystem allows it.
    if result.is_ok()
        && let Ok(dir) = openat(&parent, ".", DIR | OFlags::RDONLY, Mode::empty())
    {
        let _ = File::from(dir).sync_all();
    }
    result
}

fn check_destination(parent: &OwnedFd, name: &OsStr, replace: bool) -> io::Result<()> {
    match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if !FileType::from_raw_mode(st.st_mode).is_file() => Err(invalid_destination()),
        Ok(_) if !replace => Err(io::ErrorKind::AlreadyExists.into()),
        Ok(_) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
