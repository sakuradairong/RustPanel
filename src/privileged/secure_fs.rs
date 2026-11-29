//! Open component by component, pinning each directory; never follow symlinks.
use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Component, Path},
};

pub(crate) fn open(path: &Path, flags: i32, mode: u32) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(io::Error::other("absolute path required"));
    }
    let parts: Vec<_> = path.components().collect();
    if parts
        .iter()
        .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(io::Error::other("non-normal path component"));
    }
    let mut directory = File::open("/")?;
    for (index, component) in parts.iter().enumerate().skip(1) {
        let Component::Normal(name) = component else {
            unreachable!()
        };
        use std::os::unix::ffi::OsStrExt;
        let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
        let last = index == parts.len() - 1;
        let options = if last {
            flags
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY
        };
        // SAFETY: CString is NUL-terminated and dirfd stays alive throughout openat.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                options | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new, owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        let uid = unsafe { libc::geteuid() };
        let sticky_parent =
            !last && meta.is_dir() && meta.mode() & libc::S_ISVTX != 0 && meta.uid() == 0;
        if (meta.uid() != 0 && meta.uid() != uid) || (meta.mode() & 0o022 != 0 && !sticky_parent) {
            return Err(io::Error::other(
                "path must be server-owned and not writable by group/others",
            ));
        }
        directory = file;
    }
    Ok(directory)
}
