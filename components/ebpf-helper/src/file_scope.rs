//! Directory selection only: no collector activation or subtree-membership proof.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use thiserror::Error;

const MAX_PATH_BYTES: usize = 4095;

/// Userspace descriptor metadata, NOT the kernel-superblock file-identity key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectoryMetadata {
    pub dev_major: u32,
    pub dev_minor: u32,
    pub inode: u64,
    pub mount_id: u64,
}

#[derive(Debug, Error)]
pub enum DirectoryScopeError {
    #[error("a clean absolute directory path of at most 4095 bytes is required")]
    InvalidPath,
    #[error("filesystem root cannot be selected")]
    RootForbidden,
    #[error("directory metadata is incomplete or unsupported")]
    UnsupportedMetadata,
    #[error("selected directory location changed")]
    LocationChanged,
    #[error("directory selection failed: {0}")]
    Io(#[from] io::Error),
}

/// Holds the opened object; it never follows a later pathname replacement.
/// No raw descriptor or pathname is exported as telemetry or authorization.
pub struct PinnedDirectory {
    directory: File,
    original_path: PathBuf,
    initial: DirectoryMetadata,
}

impl PinnedDirectory {
    pub fn open(path: &Path) -> Result<Self, DirectoryScopeError> {
        let bytes = path.as_os_str().as_bytes();
        if bytes == b"/" {
            return Err(DirectoryScopeError::RootForbidden);
        }
        if bytes.len() < 2
            || bytes.len() > MAX_PATH_BYTES
            || bytes[0] != b'/'
            || bytes.contains(&0)
            || bytes[1..]
                .split(|byte| *byte == b'/')
                .any(|component| component.is_empty() || component == b"." || component == b"..")
        {
            return Err(DirectoryScopeError::InvalidPath);
        }
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open("/")?;
        let suffix = CString::new(&bytes[1..]).map_err(|_| DirectoryScopeError::InvalidPath)?;
        // SAFETY: open_how contains integer fields only. Zero-fill extensions.
        let mut how = unsafe { std::mem::zeroed::<libc::open_how>() };
        how.flags = (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
        how.resolve =
            libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
        // SAFETY: all pointers refer to live initialized buffers for the syscall;
        // root stays owned until after resolution. No create or write flags.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root.as_raw_fd(),
                suffix.as_ptr(),
                &how as *const libc::open_how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: openat2 returned a fresh, nonnegative descriptor, owned here.
        let directory = unsafe { File::from_raw_fd(fd as i32) };
        let initial = directory_metadata(&directory)?;
        let root_metadata = directory_metadata(&root)?;
        if initial.dev_major == root_metadata.dev_major
            && initial.dev_minor == root_metadata.dev_minor
            && initial.inode == root_metadata.inode
        {
            return Err(DirectoryScopeError::RootForbidden);
        }
        Ok(Self {
            directory,
            original_path: path.to_owned(),
            initial,
        })
    }

    pub fn metadata(&self) -> Result<DirectoryMetadata, DirectoryScopeError> {
        directory_metadata(&self.directory)
    }

    /// Point-in-time observation only; not a lock against future rename/mounts.
    pub fn verify_location(&self) -> Result<(), DirectoryScopeError> {
        let current = Self::open(&self.original_path)?;
        if current.initial != self.initial || self.metadata()? != self.initial {
            return Err(DirectoryScopeError::LocationChanged);
        }
        Ok(())
    }
}

fn directory_metadata(file: &File) -> Result<DirectoryMetadata, DirectoryScopeError> {
    let mut value = std::mem::MaybeUninit::<libc::statx>::zeroed();
    let required = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_MNT_ID;
    // SAFETY: file is live; the empty C string selects its descriptor, not a
    // second pathname lookup. statx writes the correctly sized output buffer.
    let returned = unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_NO_AUTOMOUNT,
            required,
            value.as_mut_ptr(),
        )
    };
    if returned != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: the zero-initialized output buffer was passed to successful statx.
    let value = unsafe { value.assume_init() };
    checked_metadata(&value)
}

fn checked_metadata(value: &libc::statx) -> Result<DirectoryMetadata, DirectoryScopeError> {
    let required = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_MNT_ID;
    if value.stx_mask & required != required
        || u32::from(value.stx_mode) & libc::S_IFMT != libc::S_IFDIR
        || value.stx_ino == 0
        || value.stx_mnt_id == 0
    {
        return Err(DirectoryScopeError::UnsupportedMetadata);
    }
    Ok(DirectoryMetadata {
        dev_major: value.stx_dev_major,
        dev_minor: value.stx_dev_minor,
        inode: value.stx_ino,
        mount_id: value.stx_mnt_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_statx_fields_never_become_available_directory_metadata() {
        // SAFETY: all-zero integer fields are valid statx storage.
        let mut value = unsafe { std::mem::zeroed::<libc::statx>() };
        value.stx_mask = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_MNT_ID;
        value.stx_mode = libc::S_IFDIR as u16;
        value.stx_ino = 42;
        value.stx_mnt_id = 7;
        assert_eq!(checked_metadata(&value).unwrap().inode, 42);
        for missing in [libc::STATX_TYPE, libc::STATX_INO, libc::STATX_MNT_ID] {
            let mut incomplete = value;
            incomplete.stx_mask &= !missing;
            assert!(matches!(
                checked_metadata(&incomplete),
                Err(DirectoryScopeError::UnsupportedMetadata)
            ));
        }
        for (index, mut malformed) in [value; 3].into_iter().enumerate() {
            match index {
                0 => malformed.stx_mode = libc::S_IFREG as u16,
                1 => malformed.stx_ino = 0,
                _ => malformed.stx_mnt_id = 0,
            }
            assert!(checked_metadata(&malformed).is_err());
        }
    }

    #[test]
    fn selected_descriptor_has_no_read_write_access_and_is_close_on_exec() {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let path = base.join(format!("aegisx-fd-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        // Cleanup unlinks this exact empty fixture, even if an assertion panics.
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                std::fs::remove_dir(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(path.clone());
        let selected = PinnedDirectory::open(&path).unwrap();
        let fd = selected.directory.as_raw_fd();
        // SAFETY: fcntl queries a live owned descriptor, with no pointer args.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::O_PATH, 0);
        // SAFETY: same live descriptor, descriptor-flags query only.
        let descriptor_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(descriptor_flags >= 0);
        assert_ne!(descriptor_flags & libc::FD_CLOEXEC, 0);
        drop(selected);
        // Other library unit tests do not allocate descriptors in this interval.
        // SAFETY: fcntl on a closed fd returns EBADF; it cannot dereference it.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
    }
}
