//! Final worker filter, not a substitute for read-only mounts or FD closure.
#[derive(Debug)]
pub struct FilterUnavailable;

#[cfg(not(target_arch = "x86_64"))]
pub fn install_scanner_filter() -> Result<(), FilterUnavailable> {
    Err(FilterUnavailable)
}

#[cfg(target_arch = "x86_64")]
pub fn install_scanner_filter() -> Result<(), FilterUnavailable> {
    const ALLOW: u32 = 0x7fff0000;
    const DENY: u32 = 0x00050000 | libc::EPERM as u32;
    fn instruction(code: u16, k: u32) -> libc::sock_filter {
        libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }
    fn load(offset: u32) -> libc::sock_filter {
        instruction(0x20, offset)
    }
    fn ret(action: u32) -> libc::sock_filter {
        instruction(0x06, action)
    }
    fn equal(value: u32, yes: u8, no: u8) -> libc::sock_filter {
        libc::sock_filter {
            code: 0x15,
            jt: yes,
            jf: no,
            k: value,
        }
    }
    fn rule(program: &mut Vec<libc::sock_filter>, call: libc::c_long, body: &[libc::sock_filter]) {
        program.push(equal(call as u32, 0, body.len() as u8));
        program.extend_from_slice(body);
    }
    // Validate AUDIT_ARCH_X86_64 before reading syscall numbers. x32 numbers
    // cannot match the allowlist and are denied by default as well.
    let mut program = vec![load(4), equal(0xc000003e, 1, 0), ret(0x80000000), load(0)];
    for call in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_fstatfs,
        libc::SYS_lseek,
        libc::SYS_getdents64,
        libc::SYS_readlinkat,
        libc::SYS_poll,
        libc::SYS_ppoll,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        libc::SYS_getsockopt,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_fcntl,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_capget,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_sched_yield,
        libc::SYS_getrandom,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_restart_syscall,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ] {
        rule(&mut program, call, &[ret(ALLOW)]);
    }
    let safe_flags = libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_DIRECTORY
        | libc::O_PATH
        | libc::O_LARGEFILE;
    // Rust sets UnixStream nonblocking mode with FIONBIO, not fcntl.
    // Do not allow arbitrary device/terminal ioctl requests.
    rule(
        &mut program,
        libc::SYS_ioctl,
        &[
            load(28),
            equal(0, 1, 0),
            ret(DENY),
            load(24),
            equal(libc::FIONBIO as u32, 1, 0),
            ret(DENY),
            ret(ALLOW),
        ],
    );
    rule(
        &mut program,
        libc::SYS_openat,
        &[
            load(36),
            equal(0, 1, 0),
            ret(DENY),
            load(32),
            libc::sock_filter {
                code: 0x45,
                jt: 0,
                jf: 1,
                k: !(safe_flags as u32),
            },
            ret(DENY),
            ret(ALLOW),
        ],
    );
    rule(
        &mut program,
        libc::SYS_prctl,
        &[
            load(20),
            equal(0, 1, 0),
            ret(DENY),
            load(16),
            equal(libc::PR_GET_DUMPABLE as u32, 4, 0),
            equal(libc::PR_GET_NO_NEW_PRIVS as u32, 3, 0),
            equal(libc::PR_GET_SECCOMP as u32, 2, 0),
            equal(libc::PR_CAPBSET_READ as u32, 1, 0),
            ret(DENY),
            ret(ALLOW),
        ],
    );
    // getrlimit() may be implemented via prlimit64. Allow reads for this
    // process only, never changing limits or querying another process.
    let own_pid = unsafe { libc::getpid() } as u32;
    rule(
        &mut program,
        libc::SYS_prlimit64,
        &[
            load(20),
            equal(0, 1, 0),
            ret(DENY),
            load(16),
            equal(0, 2, 0),
            equal(own_pid, 1, 0),
            ret(DENY),
            load(32),
            equal(0, 1, 0),
            ret(DENY),
            load(36),
            equal(0, 1, 0),
            ret(DENY),
            ret(ALLOW),
        ],
    );
    program.push(ret(DENY));
    let descriptor = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &descriptor) } != 0
    {
        return Err(FilterUnavailable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::CString, os::unix::ffi::OsStrExt, process::Command};

    struct BoundedChild {
        child: std::process::Child,
        deadline: std::time::Instant,
    }

    impl BoundedChild {
        fn remaining(&self) -> std::io::Result<std::time::Duration> {
            self.deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|time| !time.is_zero())
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))
        }
        fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
            loop {
                self.remaining()?;
                if let Some(status) = self.child.try_wait()? {
                    return Ok(status);
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
        fn read_exact(
            &self,
            stream: &mut std::os::unix::net::UnixStream,
            mut bytes: &mut [u8],
        ) -> std::io::Result<()> {
            use std::io::Read;
            while !bytes.is_empty() {
                stream.set_read_timeout(Some(self.remaining()?))?;
                let count = stream.read(bytes)?;
                if count == 0 {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
                bytes = &mut bytes[count..];
            }
            Ok(())
        }
    }

    impl Drop for BoundedChild {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    #[test]
    fn transport_child_is_reaped_when_it_never_completes() {
        use std::time::{Duration, Instant};
        if std::env::var_os("AEGISX_FILTER_STALLED_CHILD").is_some() {
            std::thread::sleep(Duration::from_millis(500));
            return;
        }
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "syscall_filter::tests::transport_child_is_reaped_when_it_never_completes",
            ])
            .env("AEGISX_FILTER_STALLED_CHILD", "1")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let mut owned = BoundedChild {
            child,
            deadline: Instant::now() + Duration::from_millis(50),
        };
        assert_eq!(
            owned.wait().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        drop(owned);
        assert_eq!(
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    fn existing_snapshot_transport_works_after_filter_installation() {
        use std::{
            io::Write,
            os::unix::net::{UnixListener, UnixStream},
            time::Duration,
        };
        if let Some(endpoint) = std::env::var_os("AEGISX_FILTER_TRANSPORT_CHILD") {
            let connection = UnixStream::connect(endpoint).unwrap();
            let uid = unsafe { libc::getuid() };
            if install_scanner_filter().is_err() {
                unsafe { libc::_exit(90) }
            }
            let outcome = crate::server::handle_connection(connection, uid, || {
                Ok(crate::types::SnapshotResponse {
                    protocol_version: 1,
                    helper_version: "0.1.0",
                    session_id: uuid::Uuid::new_v4(),
                    scopes: vec![],
                })
            });
            unsafe { libc::_exit(if outcome.is_ok() { 0 } else { 91 }) }
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "syscall_filter::tests::existing_snapshot_transport_works_after_filter_installation"])
            .env("AEGISX_FILTER_TRANSPORT_CHILD", &path)
            .stdout(std::process::Stdio::null()).spawn().unwrap();
        let mut child = BoundedChild {
            child,
            deadline: std::time::Instant::now() + Duration::from_secs(3),
        };
        let mut stream = loop {
            child.remaining().unwrap();
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        child.child.try_wait().unwrap().is_none(),
                        "child exited before connecting"
                    );
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        stream
            .set_write_timeout(Some(child.remaining().unwrap()))
            .unwrap();
        let request = br#"{"protocol_version":1,"operation":"snapshot"}"#;
        stream
            .write_all(&(request.len() as u32).to_be_bytes())
            .unwrap();
        stream
            .set_write_timeout(Some(child.remaining().unwrap()))
            .unwrap();
        stream.write_all(request).unwrap();
        let mut header = [0_u8; 4];
        child.read_exact(&mut stream, &mut header).unwrap();
        let length = u32::from_be_bytes(header) as usize;
        assert!(length < 4096);
        let mut body = vec![0; length];
        child.read_exact(&mut stream, &mut body).unwrap();
        let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(response["protocol_version"], 1);
        assert_eq!(response["scopes"], serde_json::json!([]));
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn worker_filter_blocks_mutation_exec_and_network_in_a_real_child() {
        if std::env::var_os("AEGISX_FILTER_TEST_CHILD").is_some() {
            let file = CString::new(
                std::env::var_os("AEGISX_FILTER_TEST_FILE")
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
            if install_scanner_filter().is_err() {
                unsafe { libc::_exit(90) }
            }
            let fd = unsafe { libc::open(file.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                unsafe { libc::_exit(91) }
            }
            let mut bytes = [0_u8; 6];
            if unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), bytes.len()) } != 6
                || &bytes != b"benign"
            {
                unsafe { libc::_exit(92) }
            }
            unsafe {
                libc::close(fd);
            }
            let calls: [unsafe fn(*const libc::c_char) -> libc::c_long; 7] = [
                |_| unsafe {
                    libc::syscall(
                        libc::SYS_ioctl,
                        -1,
                        libc::TIOCSTI,
                        std::ptr::null::<libc::c_void>(),
                    )
                },
                |path| unsafe {
                    libc::syscall(
                        libc::SYS_openat,
                        libc::AT_FDCWD,
                        path,
                        libc::O_WRONLY | libc::O_TRUNC,
                        0,
                    )
                },
                |path| unsafe {
                    libc::syscall(
                        libc::SYS_openat,
                        libc::AT_FDCWD,
                        path,
                        libc::O_RDONLY | libc::O_CREAT,
                        0o600,
                    )
                },
                |path| unsafe { libc::syscall(libc::SYS_chmod, path, 0o777) },
                |_| unsafe { libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_STREAM, 0) },
                |_| unsafe { libc::syscall(libc::SYS_unshare, 0) },
                |_| unsafe {
                    libc::syscall(
                        libc::SYS_execve,
                        c"".as_ptr(),
                        std::ptr::null::<*const libc::c_char>(),
                        std::ptr::null::<*const libc::c_char>(),
                    )
                },
            ];
            for call in calls {
                if unsafe { call(file.as_ptr()) } != -1
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
                {
                    unsafe { libc::_exit(93) }
                }
            }
            if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1
                || unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } != 2
            {
                unsafe { libc::_exit(94) }
            }
            unsafe { libc::_exit(0) }
        }
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("fixture");
        std::fs::write(&file, b"benign").unwrap();
        let outcome = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "syscall_filter::tests::worker_filter_blocks_mutation_exec_and_network_in_a_real_child", "--nocapture"])
            .env("AEGISX_FILTER_TEST_CHILD", "1")
            .env("AEGISX_FILTER_TEST_FILE", &file)
            .output().unwrap();
        assert!(
            outcome.status.success(),
            "child status {:?}, stderr {}",
            outcome.status,
            String::from_utf8_lossy(&outcome.stderr)
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"benign");
    }
}
