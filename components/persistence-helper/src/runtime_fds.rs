//! One-shot bootstrap FD handoff. Caller must drop other Rust FD owners first.
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[derive(Debug)]
pub(crate) struct FdFailure;

/// # Safety
/// All other Rust FD owners must already be dropped or permanently abandoned
/// in a one-shot child ending with _exit. This closes their kernel descriptors.
pub(crate) unsafe fn retain_one(keep: OwnedFd) -> Result<OwnedFd, FdFailure> {
    let keep = if keep.as_raw_fd() == 3 {
        keep
    } else {
        if unsafe { libc::dup3(keep.as_raw_fd(), 3, libc::O_CLOEXEC) } != 3 {
            return Err(FdFailure);
        }
        drop(keep);
        unsafe { OwnedFd::from_raw_fd(3) }
    };
    if unsafe { libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) } != 0
        || unsafe { libc::syscall(libc::SYS_close_range, 0_u32, 2_u32, 0_u32) } != 0
        || unsafe { libc::syscall(libc::SYS_close_range, 4_u32, u32::MAX, 0_u32) } != 0
    {
        return Err(FdFailure);
    }
    Ok(keep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
    };

    #[test]
    fn handoff_closes_host_descriptors_and_stdio_but_preserves_owned_channel() {
        if std::env::var_os("AEGISX_FD_HANDOFF_CHILD").is_some() {
            let path = CString::new(
                std::env::var_os("AEGISX_FD_HANDOFF_FILE")
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
            let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            assert!(raw >= 0);
            let outside = unsafe { libc::open(c"/".as_ptr(), libc::O_PATH | libc::O_DIRECTORY) };
            assert!(outside >= 0);
            let leaked = unsafe { libc::fcntl(outside, libc::F_DUPFD_CLOEXEC, 100) };
            assert!(leaked >= 100);
            let retained = match unsafe { retain_one(OwnedFd::from_raw_fd(raw)) } {
                Ok(fd) => fd,
                Err(_) => unsafe { libc::_exit(90) },
            };
            if retained.as_raw_fd() != 3 {
                unsafe { libc::_exit(91) }
            }
            for fd in [0, 1, 2, leaked] {
                if unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
                {
                    unsafe { libc::_exit(92) }
                }
            }
            let mut bytes = [0_u8; 6];
            if unsafe { libc::read(3, bytes.as_mut_ptr().cast(), 6) } != 6 || &bytes != b"benign" {
                unsafe { libc::_exit(93) }
            }
            unsafe { libc::_exit(0) }
        }
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("fixture");
        std::fs::write(&file, b"benign").unwrap();
        let outcome = std::process::Command::new("timeout").arg("10s")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "runtime_fds::tests::handoff_closes_host_descriptors_and_stdio_but_preserves_owned_channel"])
            .env("AEGISX_FD_HANDOFF_CHILD", "1").env("AEGISX_FD_HANDOFF_FILE", &file).output().unwrap();
        assert!(
            outcome.status.success(),
            "handoff child status={:?}",
            outcome.status
        );
    }
}
