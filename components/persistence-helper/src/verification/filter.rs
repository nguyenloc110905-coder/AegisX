//! No target mutation or networking beyond the already authenticated manager FD.
use super::VerifyError;

#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn install(_bus: i32, _output: i32, _error: i32) -> Result<(), VerifyError> {
    Err(VerifyError("UNSUPPORTED_FILTER_ARCH"))
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn install(bus: i32, output: i32, error: i32) -> Result<(), VerifyError> {
    const ALLOW: u32 = 0x7fff0000;
    const DENY: u32 = 0x00050000 | libc::EPERM as u32;
    fn ins(code: u16, k: u32) -> libc::sock_filter {
        libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }
    fn eq(k: u32, yes: u8, no: u8) -> libc::sock_filter {
        libc::sock_filter {
            code: 0x15,
            jt: yes,
            jf: no,
            k,
        }
    }
    fn ret(value: u32) -> libc::sock_filter {
        ins(0x06, value)
    }
    fn rule(code: &mut Vec<libc::sock_filter>, call: libc::c_long, body: &[libc::sock_filter]) {
        code.push(eq(call as u32, 0, body.len() as u8));
        code.extend_from_slice(body);
    }
    fn fds(values: &[i32]) -> Vec<libc::sock_filter> {
        let mut result = vec![ins(0x20, 20), eq(0, 1, 0), ret(DENY), ins(0x20, 16)];
        for value in values {
            result.push(eq(*value as u32, 0, 1));
            result.push(ret(ALLOW));
        }
        result.push(ret(DENY));
        result
    }
    if bus < 3 || output < 0 || error < 0 || output == bus || error == bus {
        return Err(VerifyError("INVALID_FILTER_DESCRIPTOR"));
    }
    let mut code = vec![
        ins(0x20, 4),
        eq(0xc000003e, 1, 0),
        ret(0x80000000),
        ins(0x20, 0),
    ];
    for call in [
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_pread64,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_fstatfs,
        libc::SYS_lseek,
        libc::SYS_getdents64,
        libc::SYS_readlink,
        libc::SYS_readlinkat,
        libc::SYS_fgetxattr,
        libc::SYS_poll,
        libc::SYS_ppoll,
        libc::SYS_getsockopt,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getresuid,
        libc::SYS_getresgid,
        libc::SYS_capget,
        libc::SYS_pidfd_open,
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
        rule(&mut code, call, &[ret(ALLOW)]);
    }
    for call in [
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
    ] {
        rule(&mut code, call, &fds(&[bus]));
    }
    for call in [libc::SYS_write, libc::SYS_writev] {
        rule(&mut code, call, &fds(&[output, error, bus]));
    }
    let safe = libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_DIRECTORY
        | libc::O_PATH
        | libc::O_LARGEFILE;
    rule(
        &mut code,
        libc::SYS_openat,
        &[
            ins(0x20, 36),
            eq(0, 1, 0),
            ret(DENY),
            ins(0x20, 32),
            libc::sock_filter {
                code: 0x45,
                jt: 0,
                jf: 1,
                k: !(safe as u32),
            },
            ret(DENY),
            ret(ALLOW),
        ],
    );
    rule(
        &mut code,
        libc::SYS_fcntl,
        &[
            ins(0x20, 28),
            eq(0, 1, 0),
            ret(DENY),
            ins(0x20, 24),
            eq(libc::F_GETFD as u32, 4, 0),
            eq(libc::F_GETFL as u32, 3, 0),
            eq(libc::F_SETFL as u32, 2, 0),
            eq(libc::F_SETFD as u32, 1, 0),
            ret(DENY),
            ret(ALLOW),
        ],
    );
    rule(
        &mut code,
        libc::SYS_prctl,
        &[
            ins(0x20, 20),
            eq(0, 1, 0),
            ret(DENY),
            ins(0x20, 16),
            eq(libc::PR_GET_DUMPABLE as u32, 4, 0),
            eq(libc::PR_GET_NO_NEW_PRIVS as u32, 3, 0),
            eq(libc::PR_GET_SECCOMP as u32, 2, 0),
            eq(libc::PR_CAPBSET_READ as u32, 1, 0),
            ret(DENY),
            ret(ALLOW),
        ],
    );
    code.push(ret(DENY));
    let program = libc::sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) } != 0
    {
        return Err(VerifyError("VERIFIER_FILTER_UNAVAILABLE"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::AsRawFd, unix::net::UnixStream};

    #[test]
    #[ignore = "read-only host system-manager integration"]
    fn actual_manager_query_remains_usable_after_native_filter() {
        if std::env::var_os("AEGISX_FILTER_MANAGER_FIXTURE").is_some() {
            let manager = crate::verification::manager::Manager::open().unwrap();
            install(manager.fd().unwrap(), 1, 2).unwrap();
            assert!(manager.inventory().unwrap().len() <= 256);
            unsafe {
                libc::_exit(0);
            }
        }
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","verification::filter::tests::actual_manager_query_remains_usable_after_native_filter","--ignored","--nocapture"])
            .env("AEGISX_FILTER_MANAGER_FIXTURE","1").output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn kernel_filter_denies_mutation_memory_process_control_and_other_sockets() {
        if std::env::var_os("AEGISX_VERIFIER_FILTER_CHILD").is_some() {
            let (bus, _peer) = UnixStream::pair().unwrap();
            install(bus.as_raw_fd(), 1, 2).unwrap();
            let calls = [
                unsafe { libc::syscall(libc::SYS_ptrace, 0, 0, 0, 0) },
                unsafe { libc::syscall(libc::SYS_process_vm_readv, -1, 0, 0, 0, 0, 0) },
                unsafe { libc::syscall(libc::SYS_process_vm_writev, -1, 0, 0, 0, 0, 0) },
                unsafe { libc::syscall(libc::SYS_kill, -1, 0) },
                unsafe { libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_STREAM, 0) },
                unsafe {
                    libc::syscall(
                        libc::SYS_openat,
                        -1,
                        c"not-created".as_ptr(),
                        libc::O_WRONLY | libc::O_CREAT,
                        0o600,
                    )
                },
                unsafe { libc::syscall(libc::SYS_open_by_handle_at, -1, 0, libc::O_RDONLY) },
                unsafe { libc::syscall(libc::SYS_unshare, 0) },
            ];
            assert!(calls.iter().all(|result| *result == -1));
            for operation in [
                libc::SYS_ptrace,
                libc::SYS_process_vm_readv,
                libc::SYS_process_vm_writev,
                libc::SYS_open_by_handle_at,
                libc::SYS_kill,
                libc::SYS_setns,
                libc::SYS_mount,
                libc::SYS_linkat,
                libc::SYS_execve,
            ] {
                assert_eq!(unsafe { libc::syscall(operation, -1, 0, 0, 0, 0, 0) }, -1);
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EPERM)
                );
            }
            // Rust's harness runs this on a test thread: /proc/self/status is
            // the unfiltered group leader, not the thread executing seccomp.
            let file = std::fs::read_to_string("/proc/thread-self/status").unwrap();
            assert!(file.contains("Seccomp:\t2"));
            // File writes and creating a thread/process are denied before they
            // can affect an outside object. All write probes above use bad FDs.
            let forked = unsafe { libc::fork() };
            if forked == 0 {
                unsafe {
                    libc::_exit(91);
                }
            }
            if forked > 0 {
                unsafe {
                    libc::waitpid(forked, std::ptr::null_mut(), 0);
                }
            }
            assert_eq!(forked, -1);
            unsafe {
                libc::_exit(0);
            }
        }
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","verification::filter::tests::kernel_filter_denies_mutation_memory_process_control_and_other_sockets","--nocapture"])
            .env("AEGISX_VERIFIER_FILTER_CHILD","1").output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
