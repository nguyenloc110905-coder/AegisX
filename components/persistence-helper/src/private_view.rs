//! Fresh, descriptor-only view for the one-shot worker, never a host root mount.
use crate::{
    sources::{FixedSource, SourceFailure, SourcePins},
    types::ScanFailure,
};
use std::{
    ffi::CStr,
    io::Write,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
};

#[derive(Debug)]
pub struct ViewFailure;

pub struct PrivateView {
    root: OwnedFd,
    pub(crate) failures: [Option<ScanFailure>; 3],
}

impl PrivateView {
    pub fn create(pins: &SourcePins, boot: uuid::Uuid) -> Result<Self, ViewFailure> {
        if unsafe { libc::getpid() } != 1 {
            return Err(ViewFailure);
        }
        let root = new_fs(c"tmpfs")?;
        for directory in [
            c"etc",
            c"etc/systemd",
            c"etc/systemd/system",
            c"etc/cron.d",
            c"proc",
            c"proc/1",
            c"proc/1/fd",
            c"proc/sys",
            c"proc/sys/kernel",
            c"proc/sys/kernel/random",
        ] {
            if unsafe { libc::mkdirat(root.as_raw_fd(), directory.as_ptr(), 0o700) } != 0 {
                return Err(ViewFailure);
            }
        }
        write_file(root.as_fd(), c"etc/crontab", b"")?;
        write_file(root.as_fd(), c"proc/1/status", b"")?;
        write_file(
            root.as_fd(),
            c"proc/sys/kernel/random/boot_id",
            format!("{boot}\n").as_bytes(),
        )?;
        if unsafe { libc::symlinkat(c"1".as_ptr(), root.as_raw_fd(), c"proc/self".as_ptr()) } != 0 {
            return Err(ViewFailure);
        }
        let mut failures = [None; 3];
        for (index, source) in [
            FixedSource::Systemd,
            FixedSource::Crontab,
            FixedSource::CronDirectory,
        ]
        .into_iter()
        .enumerate()
        {
            let result = pins.revalidate(source).and_then(|()| {
                pins.source(source)?
                    .clone_readonly_mount()?
                    .attach(root.as_fd())
            });
            failures[index] = result.err().map(|error| match error {
                SourceFailure::Missing => ScanFailure::MissingRoot,
                SourceFailure::Unsafe => ScanFailure::UnsafeEntry,
                SourceFailure::Changed => ScanFailure::ScanRace,
                _ => ScanFailure::Unreadable,
            });
        }
        // Instantiate proc in THIS worker's PID namespace. Only status/self-FDs
        // are attached; global proc data, root/cwd/environ and other PIDs stay out.
        let proc = new_fs(c"proc")?;
        for (source, target, directory) in [
            (c"1/status", c"proc/1/status", false),
            (c"1/fd", c"proc/1/fd", true),
        ] {
            let source = open_at(proc.as_fd(), source, directory)?;
            let target = open_at(root.as_fd(), target, directory)?;
            attach_readonly(source.as_fd(), target.as_fd())?;
        }
        for (index, source) in [
            FixedSource::Systemd,
            FixedSource::Crontab,
            FixedSource::CronDirectory,
        ]
        .into_iter()
        .enumerate()
        {
            // Never turn a failed pin into a complete placeholder scan.
            if failures[index].is_none() && pins.revalidate(source).is_err() {
                failures[index] = Some(ScanFailure::ScanRace);
            }
        }
        set_readonly(root.as_fd())?;
        Ok(Self { root, failures })
    }
    /// Caller must be in its private PID/mount namespace and discard all host
    /// descriptors, drop capabilities and install seccomp before serving.
    pub fn enter(self) -> Result<[Option<ScanFailure>; 3], ViewFailure> {
        if unsafe { libc::getpid() } != 1
            || unsafe { libc::fchdir(self.root.as_raw_fd()) } != 0
            || unsafe { libc::chroot(c".".as_ptr()) } != 0
            || unsafe { libc::chdir(c"/".as_ptr()) } != 0
        {
            return Err(ViewFailure);
        }
        Ok(self.failures)
    }
}

fn new_fs(kind: &CStr) -> Result<OwnedFd, ViewFailure> {
    let raw = unsafe { libc::syscall(libc::SYS_fsopen, kind.as_ptr(), 1_u32) };
    if raw < 0 {
        return Err(ViewFailure);
    }
    let context = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    if kind == c"tmpfs" {
        for (key, value) in [(c"size", c"2m"), (c"mode", c"0700")] {
            if unsafe {
                libc::syscall(
                    libc::SYS_fsconfig,
                    context.as_raw_fd(),
                    1_u32,
                    key.as_ptr(),
                    value.as_ptr(),
                    0,
                )
            } != 0
            {
                return Err(ViewFailure);
            }
        }
    } else if kind == c"proc" {
        if unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                context.as_raw_fd(),
                1_u32,
                c"subset".as_ptr(),
                c"pid".as_ptr(),
                0,
            )
        } != 0
        {
            return Err(ViewFailure);
        }
    } else {
        return Err(ViewFailure);
    }
    if unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            context.as_raw_fd(),
            6_u32,
            std::ptr::null::<libc::c_char>(),
            std::ptr::null::<libc::c_char>(),
            0,
        )
    } != 0
    {
        return Err(ViewFailure);
    }
    let raw = unsafe {
        libc::syscall(
            libc::SYS_fsmount,
            context.as_raw_fd(),
            1_u32,
            2_u32 | 4_u32 | 8_u32,
        )
    };
    if raw < 0 {
        return Err(ViewFailure);
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw as i32) })
}

fn open_at(root: BorrowedFd<'_>, path: &CStr, directory: bool) -> Result<OwnedFd, ViewFailure> {
    let flags = libc::O_PATH
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | if directory { libc::O_DIRECTORY } else { 0 };
    let raw = unsafe { libc::openat(root.as_raw_fd(), path.as_ptr(), flags) };
    if raw < 0 {
        return Err(ViewFailure);
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn write_file(root: BorrowedFd<'_>, path: &CStr, bytes: &[u8]) -> Result<(), ViewFailure> {
    let raw = unsafe {
        libc::openat(
            root.as_raw_fd(),
            path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if raw < 0 {
        return Err(ViewFailure);
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
    file.write_all(bytes).map_err(|_| ViewFailure)
}

fn set_readonly(fd: BorrowedFd<'_>) -> Result<(), ViewFailure> {
    #[repr(C)]
    struct Attributes {
        set: u64,
        clear: u64,
        propagation: u64,
        userns: u64,
    }
    let attributes = Attributes {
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
            std::mem::size_of::<Attributes>(),
        )
    } != 0
    {
        return Err(ViewFailure);
    }
    Ok(())
}

fn attach_readonly(source: BorrowedFd<'_>, target: BorrowedFd<'_>) -> Result<(), ViewFailure> {
    let raw = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            source.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH as u32 | libc::O_CLOEXEC as u32 | 1_u32,
        )
    };
    if raw < 0 {
        return Err(ViewFailure);
    }
    let mount = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    set_readonly(mount.as_fd())?;
    if unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            mount.as_raw_fd(),
            c"".as_ptr(),
            target.as_raw_fd(),
            c"".as_ptr(),
            0x04_u32 | 0x40_u32,
        )
    } != 0
    {
        return Err(ViewFailure);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    #[test]
    fn descriptor_view_allows_fixture_scan_but_hides_other_host_files() {
        if std::env::var_os("AEGISX_PRIVATE_VIEW_CHILD").is_some() {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
            std::fs::create_dir_all(root.path().join("etc/cron.d")).unwrap();
            std::fs::write(root.path().join("etc/crontab"), b"# harmless").unwrap();
            std::fs::write(
                root.path().join("etc/systemd/system/fixture.service"),
                b"# harmless",
            )
            .unwrap();
            std::fs::write(root.path().join("etc/shadow"), b"synthetic-not-a-secret").unwrap();
            let name = CString::new(root.path().as_os_str().as_bytes()).unwrap();
            let raw = unsafe {
                libc::open(
                    name.as_ptr(),
                    libc::O_PATH | libc::O_CLOEXEC | libc::O_DIRECTORY,
                )
            };
            assert!(raw >= 0);
            let pins = SourcePins::pin_from_host(unsafe { OwnedFd::from_raw_fd(raw) }).unwrap();
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWPID) }, 0);
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                let result = (|| -> Result<(), ViewFailure> {
                    let view = PrivateView::create(
                        &pins,
                        uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap(),
                    )?;
                    drop(pins);
                    let failures = view.enter()?;
                    if failures.iter().any(Option::is_some) {
                        return Err(ViewFailure);
                    }
                    if std::fs::read("/etc/crontab").map_err(|_| ViewFailure)? != b"# harmless" {
                        return Err(ViewFailure);
                    }
                    for hidden in [
                        "/etc/shadow",
                        "/etc/passwd",
                        "/home",
                        "/root",
                        "/proc/meminfo",
                        "/proc/2",
                        "/proc/1/root",
                        "/proc/1/environ",
                    ] {
                        if std::fs::symlink_metadata(hidden).is_ok() {
                            return Err(ViewFailure);
                        }
                    }
                    if unsafe { libc::getpid() } != 1
                        || std::fs::read_to_string("/proc/self/status").is_err()
                    {
                        return Err(ViewFailure);
                    }
                    if std::fs::write("/etc/crontab", b"no")
                        .unwrap_err()
                        .raw_os_error()
                        != Some(libc::EROFS)
                    {
                        return Err(ViewFailure);
                    }
                    if std::fs::write("/new", b"no").unwrap_err().raw_os_error()
                        != Some(libc::EROFS)
                    {
                        return Err(ViewFailure);
                    }
                    let snapshot = crate::scanner::scan_fixed_scopes().map_err(|_| ViewFailure)?;
                    if snapshot.scopes.iter().any(|scope| !scope.complete)
                        || !snapshot.scopes[0].entries.contains_key("fixture.service")
                    {
                        return Err(ViewFailure);
                    }
                    Ok(())
                })();
                unsafe {
                    libc::_exit(if result.is_ok() { 0 } else { 90 });
                }
            }
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
            assert_eq!(status, 0, "worker status={status}");
            assert_eq!(
                std::fs::read(root.path().join("etc/shadow")).unwrap(),
                b"synthetic-not-a-secret"
            );
            return;
        }
        let output = std::process::Command::new("timeout").args(["15s", "unshare", "--user", "--map-root-user", "--mount", "--propagation", "private"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "private_view::tests::descriptor_view_allows_fixture_scan_but_hides_other_host_files", "--nocapture"])
            .env("AEGISX_PRIVATE_VIEW_CHILD", "1").output().unwrap();
        assert!(
            output.status.success(),
            "status={:?}, stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
