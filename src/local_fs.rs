//! Linux local maintenance paths: pinned directories, no symlink components.
use std::{
    ffi::{CString, OsStr},
    fs::{self, File},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
};

pub(crate) fn absolute(path: &Path) -> io::Result<PathBuf> {
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut result = PathBuf::new();
    for part in path.components() {
        match part {
            Component::RootDir | Component::Normal(_) => result.push(part),
            Component::CurDir => (),
            _ => return Err(io::Error::other("parent traversal is forbidden")),
        }
    }
    Ok(result)
}

fn component(name: &OsStr) -> io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.as_bytes().contains(&b'/') {
        return Err(io::Error::other("invalid path component"));
    }
    CString::new(name.as_bytes()).map_err(io::Error::other)
}

pub(crate) struct Directory {
    pub file: File,
    pub path: PathBuf,
}
impl Directory {
    pub fn open(path: &Path) -> io::Result<Self> {
        let path = absolute(path)?;
        let mut dir = Self {
            file: File::open("/")?,
            path: PathBuf::from("/"),
        };
        for part in path.components().skip(1) {
            dir = dir.child(part.as_os_str())?;
        }
        Ok(dir)
    }
    pub fn parent(path: &Path) -> io::Result<(Self, std::ffi::OsString)> {
        let path = absolute(path)?;
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("missing file name"))?
            .to_owned();
        Ok((Self::open(path.parent().unwrap())?, name))
    }
    pub fn child(&self, name: &OsStr) -> io::Result<Self> {
        let file = self.open_file(name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let meta = file.metadata()?;
        // Shared /tmp is safe only through its sticky bit; final outputs are private.
        if meta.mode() & 0o022 != 0 && !(meta.uid() == 0 && meta.mode() & libc::S_ISVTX != 0) {
            return Err(io::Error::other("directory writable by group/others"));
        }
        Ok(Self {
            file,
            path: self.path.join(name),
        })
    }
    pub fn open_file(&self, name: &OsStr, flags: i32, mode: u32) -> io::Result<File> {
        let name = component(name)?;
        // SAFETY: live dirfd and NUL terminated single component, new owned FD.
        let fd = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                mode,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }
    pub fn regular(&self, name: &OsStr) -> io::Result<File> {
        let file = self.open_file(name, libc::O_RDONLY, 0)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(io::Error::other("expected a regular file with one link"));
        }
        Ok(file)
    }
    pub fn exists(&self, name: &OsStr) -> io::Result<bool> {
        match fs::symlink_metadata(self.fd_path().join(name)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    /// Only for APIs without dirfd support, under a directory already pinned by us.
    pub fn fd_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }
    pub fn rename(&self, from: &OsStr, to_dir: &Self, to: &OsStr, flags: u32) -> io::Result<()> {
        let (from, to) = (component(from)?, component(to)?);
        // SAFETY: both directory descriptors and C strings remain live.
        if unsafe {
            libc::renameat2(
                self.file.as_raw_fd(),
                from.as_ptr(),
                to_dir.file.as_raw_fd(),
                to.as_ptr(),
                flags,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }
}
