//! Own-child-only monitor. Never takes a PID from the wire or executes a response.
use std::time::Instant;

#[cfg(not(target_arch = "x86_64"))]
fn install_filter(_pid: i32) -> Result<(), ()> {
    Err(())
}

#[cfg(target_arch = "x86_64")]
fn install_filter(pid: i32) -> Result<(), ()> {
    if pid <= 0 || pid == unsafe { libc::getpid() } {
        return Err(());
    }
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
    const ALLOW: u32 = 0x7fff0000;
    const DENY: u32 = 0x00050000 | libc::EPERM as u32;
    let mut code = vec![
        ins(0x20, 4),
        eq(0xc000003e, 1, 0),
        ins(0x06, 0x80000000),
        ins(0x20, 0),
    ];
    for call in [
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_rt_sigreturn,
        libc::SYS_close,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ] {
        code.extend([eq(call as u32, 0, 1), ins(0x06, ALLOW)]);
    }
    for (call, option) in [
        (libc::SYS_wait4, None),
        (libc::SYS_kill, Some(libc::SIGKILL as u32)),
    ] {
        let mut body = vec![
            ins(0x20, 20),
            eq(0, 1, 0),
            ins(0x06, DENY),
            ins(0x20, 16),
            eq(pid as u32, 1, 0),
            ins(0x06, DENY),
        ];
        if let Some(signal) = option {
            body.extend([
                ins(0x20, 28),
                eq(0, 1, 0),
                ins(0x06, DENY),
                ins(0x20, 24),
                eq(signal, 1, 0),
                ins(0x06, DENY),
            ]);
        }
        body.push(ins(0x06, ALLOW));
        code.push(eq(call as u32, 0, body.len() as u8));
        code.extend(body);
    }
    code.push(ins(0x06, DENY));
    let program = libc::sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) } != 0
    {
        return Err(());
    }
    Ok(())
}

pub(crate) fn monitor_owned_child(pid: i32, deadline: Instant) -> ! {
    if pid <= 0 || pid == unsafe { libc::getpid() } {
        unsafe { libc::_exit(2) }
    }
    if install_filter(pid).is_err() {
        // pid is a just-forked, unreaped OWN child, never supplied by a caller.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
            libc::_exit(2);
        }
    }
    let mut timed_out = false;
    loop {
        let mut status = 0;
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if result == pid {
            let code = if timed_out {
                124
            } else if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                2
            };
            unsafe { libc::_exit(code) }
        }
        if result < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            unsafe { libc::_exit(2) }
        }
        if !timed_out && Instant::now() >= deadline {
            timed_out = true;
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        let sleep = libc::timespec {
            tv_sec: 0,
            tv_nsec: 2_000_000,
        };
        unsafe {
            libc::nanosleep(&sleep, std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owned_worker_exit_is_propagated_and_stalled_worker_is_killed_and_reaped() {
        if let Some(mode) = std::env::var_os("AEGISX_SUPERVISOR_CHILD") {
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                if mode == "exit" {
                    unsafe { libc::_exit(7) }
                }
                loop {
                    unsafe {
                        libc::pause();
                    }
                }
            }
            if mode == "guard" {
                let own = unsafe { libc::getpid() };
                if install_filter(pid).is_err() {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                        libc::waitpid(pid, std::ptr::null_mut(), 0);
                        libc::_exit(91);
                    }
                }
                let mut valid = true;
                let operations: [unsafe fn(i32, i32) -> i32; 4] = [
                    |_, _| unsafe { libc::open(c"".as_ptr(), libc::O_RDONLY) },
                    |_, _| unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) },
                    |worker, _| unsafe { libc::kill(worker, 0) },
                    |_, own| unsafe { libc::kill(own, 0) },
                ];
                for operation in operations {
                    valid &= unsafe { operation(pid, own) } == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
                }
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, std::ptr::null_mut(), 0);
                    libc::_exit(if valid { 0 } else { 92 });
                }
            }
            monitor_owned_child(pid, Instant::now() + std::time::Duration::from_millis(100));
        }
        for (mode, expected) in [("exit", 7), ("stall", 124), ("guard", 0)] {
            let output = std::process::Command::new("timeout").arg("5s")
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "supervisor::tests::owned_worker_exit_is_propagated_and_stalled_worker_is_killed_and_reaped"])
                .env("AEGISX_SUPERVISOR_CHILD", mode).output().unwrap();
            assert_eq!(output.status.code(), Some(expected), "mode={mode}");
        }
    }
}
