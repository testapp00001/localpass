use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::{offset_of, size_of};
use std::os::windows::{
    ffi::OsStrExt,
    fs::OpenOptionsExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION,
    FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation, NtCreateFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    HANDLE, LocalFree, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError,
    UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FileAttributeTagInfo,
    FileDispositionInfo, GetFileInformationByHandleEx, GetVolumeInformationByHandleW, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::{invalid_destination, permissions_unavailable, temporary_name};

const ALL_SHARES: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const NO_DELETE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
const READ_DIR: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES;

fn checked_path(path: &Path) -> io::Result<(Vec<u16>, Vec<File>)> {
    let absolute = std::path::absolute(path)?;
    let mut parts = absolute.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(invalid_destination());
    };
    let mut root = match prefix.kind() {
        Prefix::Disk(_)
        | Prefix::UNC(_, _)
        | Prefix::VerbatimDisk(_)
        | Prefix::VerbatimUNC(_, _) => PathBuf::from(prefix.as_os_str()),
        _ => return Err(invalid_destination()),
    };
    if parts.next() != Some(Component::RootDir) {
        return Err(invalid_destination());
    }
    root.as_mut_os_string().push("\\");
    let mut dir = OpenOptions::new()
        .access_mode(READ_DIR)
        .share_mode(NO_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)?;

    let mut parents = Vec::new();
    let mut parts = parts.peekable();
    loop {
        let attrs = attributes(&dir)?;
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(invalid_destination());
        }
        let Some(Component::Normal(part)) = parts.next() else {
            return Err(invalid_destination());
        };
        let name = component_name(part)?;
        parents.push(dir);
        if parts.peek().is_none() {
            return Ok((name, parents));
        }
        let parent = parents.last().expect("just opened a parent directory");
        dir = open_relative(parent, &name, READ_DIR, NO_DELETE, null_mut())?;
    }
}

fn component_name(name: &OsStr) -> io::Result<Vec<u16>> {
    const INVALID: [u16; 4] = [0, b'/' as u16, b':' as u16, b'\\' as u16];
    let wide: Vec<_> = name.encode_wide().collect();
    if name == "."
        || name == ".."
        || wide.len() > usize::from(u16::MAX) / size_of::<u16>()
        || wide.iter().any(|c| INVALID.contains(c))
    {
        return Err(invalid_destination());
    }
    Ok(wide)
}

fn open_relative(
    parent: &File,
    name: &[u16],
    access: u32,
    shares: u32,
    descriptor: PSECURITY_DESCRIPTOR,
) -> io::Result<File> {
    let len = std::mem::size_of_val(name) as u16;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor.cast(),
        ..Default::default()
    };
    let disposition = if descriptor.is_null() {
        FILE_OPEN
    } else {
        FILE_CREATE
    };
    let mut handle = null_mut();
    let mut ios = IO_STATUS_BLOCK::default();
    // SAFETY: the parent, component and optional security descriptor outlive this synchronous
    // call. Every open resolves a single component relative to a checked directory handle.
    unsafe {
        nt_result(NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attrs,
            &mut ios,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            shares,
            disposition,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        ))?;
        Ok(File::from_raw_handle(handle))
    }
}

fn attributes(file: &File) -> io::Result<u32> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: info has the size and alignment required for FileAttributeTagInfo.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    win_result(ok)?;
    Ok(info.FileAttributes)
}

fn check_regular(file: &File) -> io::Result<()> {
    if attributes(file)? & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(invalid_destination());
    }
    Ok(())
}

pub fn read_secret(path: &Path) -> io::Result<Vec<u8>> {
    let (name, parents) = checked_path(path)?;
    let parent = parents.last().expect("checked path has a parent");
    let mut file = open_relative(parent, &name, FILE_GENERIC_READ, ALL_SHARES, null_mut())?;
    check_regular(&file)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub fn write(path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
    let (name, parents) = checked_path(path)?;
    let parent = parents.last().expect("checked path has a parent");
    // FILE_PERSISTENT_ACLS. FAT and exFAT ignore a file's DACL at creation.
    const PERSISTENT_ACLS: u32 = 0x0000_0008;
    let mut flags = 0;
    // SAFETY: flags is the only requested output.
    win_result(unsafe {
        GetVolumeInformationByHandleW(
            parent.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        )
    })?;
    if flags & PERSISTENT_ACLS == 0 {
        return Err(permissions_unavailable());
    }

    check_destination(parent, &name, replace)?;
    let temp: Vec<_> = temporary_name()?.encode_utf16().collect();
    let mut file = create_private(parent, &temp)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        check_destination(parent, &name, replace)?;
        rename(&file, parent, &name, replace)
    })();
    if result.is_err() {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: info has the layout expected by FileDispositionInfo. The file is still our
        // open scratch file and the handle was opened with DELETE access.
        unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&info as *const FILE_DISPOSITION_INFO).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            );
        }
    }
    result
}

fn check_destination(parent: &File, name: &[u16], replace: bool) -> io::Result<()> {
    match open_relative(parent, name, FILE_READ_ATTRIBUTES, ALL_SHARES, null_mut()) {
        Ok(file) => {
            check_regular(&file)?;
            if !replace {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn rename(file: &File, parent: &File, name: &[u16], replace: bool) -> io::Result<()> {
    let bytes = std::mem::size_of_val(name);
    let size = (offset_of!(FILE_RENAME_INFORMATION, FileName) + bytes)
        .max(size_of::<FILE_RENAME_INFORMATION>());
    let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    let mut ios = IO_STATUS_BLOCK::default();
    // SAFETY: buffer is aligned for FILE_RENAME_INFORMATION and includes space for the name.
    // Rename the opened file by handle so a path can never substitute a different source file.
    nt_result(unsafe {
        (*info).Anonymous.ReplaceIfExists = replace;
        (*info).RootDirectory = parent.as_raw_handle();
        (*info).FileNameLength = bytes as u32;
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast(),
            name.len(),
        );
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut ios,
            info.cast(),
            size as u32,
            FileRenameInformation,
        )
    })
}

fn create_private(parent: &File, name: &[u16]) -> io::Result<File> {
    let sid = current_user_sid()?;
    let sddl: Vec<u16> = format!("O:{sid}D:P(A;;FA;;;{sid})")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = null_mut();
    // SAFETY: SDDL is terminated, and Windows allocates the descriptor on success.
    win_result(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    })?;
    let result = open_relative(
        parent,
        name,
        FILE_GENERIC_WRITE | DELETE,
        FILE_SHARE_READ,
        descriptor,
    );
    // SAFETY: the descriptor was returned by the conversion function above.
    unsafe { LocalFree(descriptor) };
    result
}

fn current_user_sid() -> io::Result<String> {
    // SAFETY: token and count are out parameters. The aligned buffer remains live until the
    // SID is converted to a NUL-terminated string owned by LocalAlloc.
    unsafe {
        let mut token: HANDLE = null_mut();
        win_result(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut token,
        ))?;
        let token = OwnedHandle::from_raw_handle(token);
        let mut count = 0;
        GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut count);
        if count == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut user = vec![0usize; (count as usize).div_ceil(size_of::<usize>())];
        win_result(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            count,
            &mut count,
        ))?;
        let user = &*user.as_ptr().cast::<TOKEN_USER>();
        let mut sid = null_mut();
        win_result(ConvertSidToStringSidW(user.User.Sid, &mut sid))?;
        let len = (0..)
            .find(|&i| *sid.add(i) == 0)
            .expect("NUL-terminated SID string");
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid, len));
        LocalFree(sid.cast());
        Ok(text)
    }
}

fn nt_result(status: NTSTATUS) -> io::Result<()> {
    if status < 0 {
        // SAFETY: translating an NT status takes no pointers.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    Ok(())
}

fn win_result(ok: i32) -> io::Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn checked_ancestors_cannot_be_renamed_until_released() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("parent");
    let moved = temp.path().join("moved");
    std::fs::create_dir(&dir).unwrap();
    let (_, parents) = checked_path(&dir.join("export.json")).unwrap();
    assert!(std::fs::rename(&dir, &moved).is_err());
    drop(parents);
    std::fs::rename(&dir, &moved).unwrap();
}

#[cfg(test)]
#[test]
fn replacement_keeps_only_the_current_users_access() {
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("export.json");
    // The existing file inherits the directory's ACL. Replacing it must install our own ACL.
    std::fs::write(&path, b"old").unwrap();
    crate::write(&path, b"secret").unwrap();
    let file = File::open(path).unwrap();
    let sid = current_user_sid().unwrap();
    let expected_sddl: Vec<u16> = format!("D:P(A;;FA;;;{sid})")
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: the expected SDDL is NUL-terminated. Both APIs allocate the descriptors,
    // and the string conversion allocates a NUL-terminated buffer whose length it returns.
    let [actual, expected] = unsafe {
        let mut actual_descriptor = null_mut();
        assert_eq!(
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut actual_descriptor
            ),
            0,
        );
        let mut expected_descriptor = null_mut();
        win_result(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            expected_sddl.as_ptr(),
            1,
            &mut expected_descriptor,
            null_mut(),
        ))
        .unwrap();

        // Windows can abbreviate a SID when formatting SDDL, for example as LA for the
        // built-in local Administrator. Format the actual and expected descriptors alike.
        [actual_descriptor, expected_descriptor].map(|descriptor| {
            let mut text = null_mut();
            let mut len = 0;
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut len,
            );
            LocalFree(descriptor);
            win_result(ok).unwrap();
            let sddl = String::from_utf16_lossy(std::slice::from_raw_parts(text, len as usize - 1));
            LocalFree(text.cast());
            sddl
        })
    };
    assert!(actual.starts_with("D:P"));
    assert_eq!(
        &actual[actual.find('(').unwrap()..],
        &expected[expected.find('(').unwrap()..]
    );
}
