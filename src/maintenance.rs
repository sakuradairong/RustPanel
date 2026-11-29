//! One persistent flock inode beside the control database. Never unlink it.
//! Panel/Changes lifetimes and hot backups take shared locks; restore takes exclusive.
use crate::local_fs::Directory;
use std::{
    fs::File,
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
};

pub struct MaintenanceLock(File);
impl MaintenanceLock {
    pub fn shared(db: &Path) -> io::Result<Self> {
        Self::acquire(db, false)
    }
    pub fn exclusive(db: &Path) -> io::Result<Self> {
        Self::acquire(db, true)
    }
    fn acquire(db: &Path, exclusive: bool) -> io::Result<Self> {
        let (parent, db_name) = Directory::parent(db)?;
        let name = std::ffi::OsStr::new("maintenance.lock");
        if db_name == name {
            return Err(io::Error::other("database must not be maintenance.lock"));
        }
        let file = match parent.open_file(name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, 0o600)
        {
            Ok(file) => {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                // A root maintenance invocation must not strand the non-root panel.
                let owner = if parent.exists(&db_name)? {
                    parent.regular(&db_name)?.metadata()?
                } else {
                    parent.file.metadata()?
                };
                if unsafe { libc::geteuid() } == 0
                    && unsafe { libc::fchown(file.as_raw_fd(), owner.uid(), owner.gid()) } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                file.sync_all()?;
                parent.sync()?;
                file
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                parent.open_file(name, libc::O_RDWR, 0)?
            }
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600 {
            return Err(io::Error::other(
                "unsafe maintenance.lock; expected regular 0600 single-link file",
            ));
        }
        lock(
            &file,
            if exclusive {
                libc::LOCK_EX
            } else {
                libc::LOCK_SH
            },
        )?;
        Ok(Self(file))
    }
    /// Read-only probe. Missing means unlocked; never creates a lock or opens SQLite.
    pub fn status(db: &Path) -> io::Result<&'static str> {
        let (parent, _) = Directory::parent(db)?;
        let file = match parent.regular(std::ffi::OsStr::new("maintenance.lock")) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok("unlocked"),
            Err(e) => return Err(e),
        };
        if lock(&file, libc::LOCK_EX).is_ok() {
            unlock(&file);
            Ok("unlocked")
        } else if lock(&file, libc::LOCK_SH).is_ok() {
            unlock(&file);
            Ok("online_shared")
        } else {
            Ok("maintenance_exclusive")
        }
    }
}
fn lock(file: &File, kind: i32) -> io::Result<()> {
    // SAFETY: flock only borrows the live file descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), kind | libc::LOCK_NB) } != 0 {
        return Err(io::Error::other(
            "maintenance.lock busy; stop panel/workers or wait for maintenance to finish",
        ));
    }
    Ok(())
}
fn unlock(file: &File) {
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
}
impl Drop for MaintenanceLock {
    fn drop(&mut self) {
        unlock(&self.0);
    }
}
