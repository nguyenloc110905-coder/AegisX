use aegisx_persistence_helper::{dumpability, syscall_filter};
use std::{os::unix::process::ExitStatusExt, process::Command};

#[test]
fn no_core_memory_survives_fork_or_confined_abort() {
    if std::env::var_os("AEGISX_DUMPABILITY_FIXTURE").is_some() {
        dumpability::disable_core_dumps().unwrap();
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            if unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0 {
                unsafe { libc::_exit(90) }
            }
            unsafe { libc::_exit(0) }
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert_eq!(status, 0);
        syscall_filter::install_scanner_filter().unwrap();
        dumpability::require_non_dumpable().unwrap();
        assert_eq!(
            unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        // No crash is attempted unless the kernel itself confirms no core dump.
        if unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            unsafe { libc::_exit(91) }
        }
        // Scanner filter denies signal syscalls. A deliberate invalid instruction
        // tests the kernel crash path without enabling any new operation.
        unsafe { std::arch::asm!("ud2", options(noreturn)) }
    }
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "no_core_memory_survives_fork_or_confined_abort",
            "--nocapture",
        ])
        .env("AEGISX_DUMPABILITY_FIXTURE", "1")
        .output()
        .unwrap();
    assert_eq!(result.status.signal(), Some(libc::SIGILL), "{result:?}");
    assert!(!result.status.core_dumped());
}
