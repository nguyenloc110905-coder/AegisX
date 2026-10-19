//! No-content source pinning for the fixed privileged bootstrap boundary.
//! These are primitives, not a complete sandbox. The caller must establish a
//! private mount namespace, reject nested source mounts, revalidate before
//! handoff, and close all host descriptors before serving a request.
use std::{
    ffi::CStr,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SourceFailure {
    Missing,
    Unsafe,
    Changed,
    Unsupported,
    Unreadable,
}

#[derive(Clone, Copy, Debug)]
pub enum FixedSource {
    Systemd,
    Crontab,
    CronDirectory,
}

#[derive(Debug)]
pub struct PinnedSource {
    fd: OwnedFd,
    identity: SourceIdentity,
    source: FixedSource,
}

#[derive(Debug)]
pub struct ReadonlySourceMount {
    fd: OwnedFd,
    source: FixedSource,
}

impl PinnedSource {
    pub fn clone_readonly_mount(&self) -> Result<ReadonlySourceMount, SourceFailure> {
        crate::mount_topology::reject_nested(self.fd.as_fd())?;
        let raw = unsafe {
            libc::syscall(
                libc::SYS_open_tree,
                self.fd.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH as u32 | libc::O_CLOEXEC as u32 | 1_u32,
            )
        };
        if raw < 0 {
            return Err(open_failure(std::io::Error::last_os_error()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        // mount_setattr(AT_EMPTY_PATH): all attributes are set while detached.
        #[repr(C)]
        struct MountAttributes {
            set: u64,
            clear: u64,
            propagation: u64,
            userns: u64,
        }
        let attributes = MountAttributes {
            set: 1 | 2 | 4 | 8,
            clear: 0,
            propagation: 0,
            userns: 0,
        };
        if unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                fd.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                &attributes,
                std::mem::size_of::<MountAttributes>(),
            )
        } != 0
        {
            return Err(open_failure(std::io::Error::last_os_error()));
        }
        let mounted = identity(fd.as_fd())?;
        if mounted.device != self.identity.device
            || mounted.inode != self.identity.inode
            || mounted.kind != self.identity.kind
        {
            return Err(SourceFailure::Changed);
        }
        let mut flags = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(fd.as_raw_fd(), flags.as_mut_ptr()) } != 0 {
            return Err(SourceFailure::Unreadable);
        }
        let required = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
        if unsafe { flags.assume_init() }.f_flag & required != required {
            return Err(SourceFailure::Unsafe);
        }
        crate::mount_topology::reject_nested(self.fd.as_fd())?;
        Ok(ReadonlySourceMount {
            fd,
            source: self.source,
        })
    }
}

impl ReadonlySourceMount {
    /// Caller supplies a freshly provisioned private view. A tmpfs filesystem
    /// check does not itself prove namespace privacy or directory ownership.
    pub fn attach(self, private_tmpfs_root: BorrowedFd<'_>) -> Result<(), SourceFailure> {
        let mut details = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(private_tmpfs_root.as_raw_fd(), details.as_mut_ptr()) } != 0 {
            return Err(SourceFailure::Unreadable);
        }
        if unsafe { details.assume_init() }.f_type != libc::TMPFS_MAGIC {
            return Err(SourceFailure::Unsafe);
        }
        let target = pin_one(private_tmpfs_root, self.source)?;
        // Both source and target are descriptor identities; never re-resolve
        // a source pathname or a /proc/self/fd magic-link mount source.
        if unsafe {
            libc::syscall(
                libc::SYS_move_mount,
                self.fd.as_raw_fd(),
                c"".as_ptr(),
                target.fd.as_raw_fd(),
                c"".as_ptr(),
                0x04_u32 | 0x40_u32,
            )
        } != 0
        {
            return Err(open_failure(std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq)]
struct SourceIdentity {
    device: (u32, u32),
    inode: u64,
    mount: u64,
    kind: u16,
}

impl AsFd for PinnedSource {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl FixedSource {
    fn relative_path(self) -> &'static CStr {
        match self {
            Self::Systemd => c"etc/systemd/system",
            Self::Crontab => c"etc/crontab",
            Self::CronDirectory => c"etc/cron.d",
        }
    }

    fn kind(self) -> u16 {
        match self {
            Self::Crontab => libc::S_IFREG as u16,
            _ => libc::S_IFDIR as u16,
        }
    }
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn open_failure(error: std::io::Error) -> SourceFailure {
    match error.raw_os_error() {
        Some(libc::ENOENT) => SourceFailure::Missing,
        Some(libc::ELOOP | libc::ENOTDIR | libc::EXDEV) => SourceFailure::Unsafe,
        Some(libc::ENOSYS | libc::EINVAL | libc::E2BIG) => SourceFailure::Unsupported,
        _ => SourceFailure::Unreadable,
    }
}

fn identity(fd: BorrowedFd<'_>) -> Result<SourceIdentity, SourceFailure> {
    let mask = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_MNT_ID;
    let mut details = std::mem::MaybeUninit::<libc::statx>::uninit();
    // Empty-path stat operates on the pinned object, never on a re-resolved path.
    if unsafe {
        libc::statx(
            fd.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            mask,
            details.as_mut_ptr(),
        )
    } != 0
    {
        return Err(open_failure(std::io::Error::last_os_error()));
    }
    let details = unsafe { details.assume_init() };
    if details.stx_mask & mask != mask {
        return Err(SourceFailure::Unsupported);
    }
    Ok(SourceIdentity {
        device: (details.stx_dev_major, details.stx_dev_minor),
        inode: details.stx_ino,
        mount: details.stx_mnt_id,
        kind: details.stx_mode & libc::S_IFMT as u16,
    })
}

fn pin_one(host_root: BorrowedFd<'_>, source: FixedSource) -> Result<PinnedSource, SourceFailure> {
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64,
        mode: 0,
        // RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS.
        resolve: 0x08 | 0x04 | 0x02,
    };
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            host_root.as_raw_fd(),
            source.relative_path().as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if raw < 0 {
        return Err(open_failure(std::io::Error::last_os_error()));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let identity = identity(fd.as_fd())?;
    // O_PATH|O_NOFOLLOW may return the final symlink itself. Never mount it.
    if identity.kind != source.kind() {
        return Err(SourceFailure::Unsafe);
    }
    Ok(PinnedSource {
        fd,
        identity,
        source,
    })
}

#[derive(Debug)]
pub struct SourcePins {
    host_root: OwnedFd,
    sources: [Result<PinnedSource, SourceFailure>; 3],
}

impl SourcePins {
    /// Production has no arbitrary source-path/fixture-root argument.
    pub fn pin_fixed_sources() -> Result<Self, SourceFailure> {
        let raw = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        if raw < 0 {
            return Err(open_failure(std::io::Error::last_os_error()));
        }
        Self::pin_from_host(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    pub(crate) fn pin_from_host(host_root: OwnedFd) -> Result<Self, SourceFailure> {
        if identity(host_root.as_fd())?.kind != libc::S_IFDIR as u16 {
            return Err(SourceFailure::Unsafe);
        }
        let sources = [
            FixedSource::Systemd,
            FixedSource::Crontab,
            FixedSource::CronDirectory,
        ]
        .map(|source| pin_one(host_root.as_fd(), source));
        Ok(Self { host_root, sources })
    }

    pub fn source(&self, source: FixedSource) -> Result<&PinnedSource, SourceFailure> {
        self.sources[source as usize].as_ref().map_err(|e| *e)
    }

    pub fn revalidate(&self, source: FixedSource) -> Result<(), SourceFailure> {
        let previous = self.source(source)?;
        let current = pin_one(self.host_root.as_fd(), source).map_err(|error| match error {
            SourceFailure::Missing | SourceFailure::Unsafe => SourceFailure::Changed,
            other => other,
        })?;
        if previous.identity != current.identity {
            return Err(SourceFailure::Changed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::{
            fd::FromRawFd,
            unix::fs::{PermissionsExt, symlink},
        },
    };

    fn fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
        fs::create_dir_all(root.path().join("etc/cron.d")).unwrap();
        fs::write(root.path().join("etc/crontab"), b"# benign fixture").unwrap();
        root
    }

    fn pin(root: &std::path::Path) -> SourcePins {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(root.as_os_str().as_bytes()).unwrap();
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC | libc::O_DIRECTORY,
            )
        };
        assert!(fd >= 0);
        SourcePins::pin_from_host(unsafe { OwnedFd::from_raw_fd(fd) }).unwrap()
    }

    #[test]
    fn descriptor_mount_is_readonly_and_next_namespace_view_sees_replacement() {
        if std::env::var_os("AEGISX_SOURCE_MOUNT_CHILD").is_some() {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let root = fixture();
            let pins = pin(root.path());
            let view = root.path().join("view");
            fs::create_dir(&view).unwrap();
            let target = CString::new(view.as_os_str().as_bytes()).unwrap();
            assert_eq!(
                unsafe {
                    libc::mount(
                        c"tmpfs".as_ptr(),
                        target.as_ptr(),
                        c"tmpfs".as_ptr(),
                        libc::MS_NODEV | libc::MS_NOSUID,
                        c"size=1m,mode=0700".as_ptr().cast(),
                    )
                },
                0
            );
            struct ViewMount(CString);
            impl Drop for ViewMount {
                fn drop(&mut self) {
                    unsafe {
                        libc::umount2(self.0.as_ptr(), libc::MNT_DETACH);
                    }
                }
            }
            // Unmount on both success and panic before TempDir removes fixtures.
            let _cleanup = ViewMount(target.clone());
            fs::create_dir_all(view.join("etc/systemd/system")).unwrap();
            fs::create_dir_all(view.join("etc/cron.d")).unwrap();
            fs::write(view.join("etc/crontab"), b"").unwrap();
            let raw = unsafe {
                libc::open(
                    target.as_ptr(),
                    libc::O_PATH | libc::O_CLOEXEC | libc::O_DIRECTORY,
                )
            };
            assert!(raw >= 0);
            let view_fd = unsafe { OwnedFd::from_raw_fd(raw) };
            for source in [
                FixedSource::Systemd,
                FixedSource::Crontab,
                FixedSource::CronDirectory,
            ] {
                pins.revalidate(source).unwrap();
                pins.source(source)
                    .unwrap()
                    .clone_readonly_mount()
                    .unwrap()
                    .attach(view_fd.as_fd())
                    .unwrap();
            }
            assert_eq!(
                fs::read(view.join("etc/crontab")).unwrap(),
                b"# benign fixture"
            );
            assert_eq!(
                fs::write(view.join("etc/crontab"), b"must fail")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EROFS)
            );
            assert_eq!(
                fs::write(view.join("etc/cron.d/new"), b"must fail")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EROFS)
            );
            assert!(!view.join("etc/shadow").exists());
            fs::write(root.path().join("etc/replacement"), b"# replacement").unwrap();
            fs::rename(
                root.path().join("etc/replacement"),
                root.path().join("etc/crontab"),
            )
            .unwrap();
            assert_eq!(
                pins.revalidate(FixedSource::Crontab),
                Err(SourceFailure::Changed)
            );
            // A second connection uses a NEW view, never a stale bound target.
            let fresh = pin(root.path());
            let second_view = root.path().join("next-view");
            fs::create_dir(&second_view).unwrap();
            let target = CString::new(second_view.as_os_str().as_bytes()).unwrap();
            assert_eq!(
                unsafe {
                    libc::mount(
                        c"tmpfs".as_ptr(),
                        target.as_ptr(),
                        c"tmpfs".as_ptr(),
                        libc::MS_NODEV | libc::MS_NOSUID,
                        c"size=1m,mode=0700".as_ptr().cast(),
                    )
                },
                0
            );
            let _second_cleanup = ViewMount(target.clone());
            fs::create_dir(second_view.join("etc")).unwrap();
            fs::write(second_view.join("etc/crontab"), b"").unwrap();
            let raw = unsafe {
                libc::open(
                    target.as_ptr(),
                    libc::O_PATH | libc::O_CLOEXEC | libc::O_DIRECTORY,
                )
            };
            assert!(raw >= 0);
            let next_fd = unsafe { OwnedFd::from_raw_fd(raw) };
            fresh
                .source(FixedSource::Crontab)
                .unwrap()
                .clone_readonly_mount()
                .unwrap()
                .attach(next_fd.as_fd())
                .unwrap();
            assert_eq!(
                fs::read(second_view.join("etc/crontab")).unwrap(),
                b"# replacement"
            );
            return;
        }
        let outcome = std::process::Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "--propagation", "private"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "sources::tests::descriptor_mount_is_readonly_and_next_namespace_view_sees_replacement", "--nocapture"])
            .env("AEGISX_SOURCE_MOUNT_CHILD", "1").output().unwrap();
        assert!(
            outcome.status.success(),
            "status={:?} stdout={} stderr={}",
            outcome.status,
            String::from_utf8_lossy(&outcome.stdout),
            String::from_utf8_lossy(&outcome.stderr)
        );
    }

    #[test]
    fn fixed_roots_are_pinned_without_readable_content_descriptors() {
        let root = fixture();
        fs::set_permissions(
            root.path().join("etc/crontab"),
            fs::Permissions::from_mode(0o0),
        )
        .unwrap();
        let pins = pin(root.path());
        for source in [
            FixedSource::Systemd,
            FixedSource::Crontab,
            FixedSource::CronDirectory,
        ] {
            let pinned = pins.source(source).unwrap();
            let flags = unsafe { libc::fcntl(pinned.fd.as_raw_fd(), libc::F_GETFL) };
            assert_ne!(flags & libc::O_PATH, 0);
            assert_eq!(pins.revalidate(source), Ok(()));
        }
    }

    #[test]
    fn final_symlink_is_not_accepted_as_a_pinned_file() {
        let root = fixture();
        fs::remove_file(root.path().join("etc/crontab")).unwrap();
        symlink("cron.d", root.path().join("etc/crontab")).unwrap();
        let pins = pin(root.path());
        assert_eq!(
            pins.source(FixedSource::Crontab).unwrap_err(),
            SourceFailure::Unsafe
        );
        assert!(pins.source(FixedSource::Systemd).is_ok());
    }

    #[test]
    fn directory_root_symlink_is_not_accepted() {
        let root = fixture();
        fs::remove_dir(root.path().join("etc/cron.d")).unwrap();
        symlink("systemd/system", root.path().join("etc/cron.d")).unwrap();
        assert_eq!(
            pin(root.path())
                .source(FixedSource::CronDirectory)
                .unwrap_err(),
            SourceFailure::Unsafe
        );
    }

    #[test]
    fn an_ancestor_symlink_cannot_redirect_the_bootstrap() {
        let root = fixture();
        fs::rename(root.path().join("etc"), root.path().join("other")).unwrap();
        symlink("other", root.path().join("etc")).unwrap();
        let pins = pin(root.path());
        for source in [
            FixedSource::Systemd,
            FixedSource::Crontab,
            FixedSource::CronDirectory,
        ] {
            assert_eq!(pins.source(source).unwrap_err(), SourceFailure::Unsafe);
        }
    }

    #[test]
    fn atomic_replacement_rejects_old_handoff_and_next_scan_pins_new_inode() {
        let root = fixture();
        let old = pin(root.path());
        fs::write(root.path().join("etc/new-crontab"), b"# new benign fixture").unwrap();
        fs::rename(
            root.path().join("etc/new-crontab"),
            root.path().join("etc/crontab"),
        )
        .unwrap();
        assert_eq!(
            old.revalidate(FixedSource::Crontab),
            Err(SourceFailure::Changed)
        );
        assert_eq!(pin(root.path()).revalidate(FixedSource::Crontab), Ok(()));
    }

    #[test]
    fn directory_replacement_and_removal_cannot_be_reported_as_complete() {
        let root = fixture();
        let pins = pin(root.path());
        fs::rename(
            root.path().join("etc/cron.d"),
            root.path().join("etc/old-cron.d"),
        )
        .unwrap();
        fs::create_dir(root.path().join("etc/cron.d")).unwrap();
        assert_eq!(
            pins.revalidate(FixedSource::CronDirectory),
            Err(SourceFailure::Changed)
        );
        fs::remove_file(root.path().join("etc/crontab")).unwrap();
        assert_eq!(
            pins.revalidate(FixedSource::Crontab),
            Err(SourceFailure::Changed)
        );
    }

    #[test]
    fn missing_scope_is_not_an_empty_complete_directory() {
        let root = fixture();
        fs::remove_dir(root.path().join("etc/cron.d")).unwrap();
        let pins = pin(root.path());
        assert_eq!(
            pins.source(FixedSource::CronDirectory).unwrap_err(),
            SourceFailure::Missing
        );
        assert!(pins.source(FixedSource::Crontab).is_ok());
        fs::create_dir(root.path().join("etc/cron.d")).unwrap();
        assert_eq!(
            pins.revalidate(FixedSource::CronDirectory),
            Err(SourceFailure::Missing)
        );
        assert!(pin(root.path()).source(FixedSource::CronDirectory).is_ok());
    }

    #[test]
    fn wrong_inode_types_are_rejected_without_reading_them() {
        use std::os::unix::ffi::OsStrExt;
        let root = fixture();
        fs::remove_file(root.path().join("etc/crontab")).unwrap();
        let name =
            std::ffi::CString::new(root.path().join("etc/crontab").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(
            pin(root.path()).source(FixedSource::Crontab).unwrap_err(),
            SourceFailure::Unsafe
        );
        fs::remove_dir(root.path().join("etc/cron.d")).unwrap();
        fs::write(root.path().join("etc/cron.d"), b"not a directory").unwrap();
        assert_eq!(
            pin(root.path())
                .source(FixedSource::CronDirectory)
                .unwrap_err(),
            SourceFailure::Unsafe
        );
    }
}
