//! Process-local bootstrap deadline; never signals a caller-selected PID.
use std::time::Duration;

pub(crate) fn arm(duration: Duration) -> Result<(), ()> {
    if duration.is_zero() || duration.as_secs() > i64::MAX as u64 {
        return Err(());
    }
    // Linux delivers this uncatchable signal to this process even if inherited
    // signal masks/handlers are hostile. Timers are not inherited across fork;
    // the worker is protected by PDEATHSIG plus a parent pidfd race check.
    let mut event: libc::sigevent = unsafe { std::mem::zeroed() };
    event.sigev_notify = libc::SIGEV_SIGNAL;
    event.sigev_signo = libc::SIGKILL;
    let mut timer = std::ptr::null_mut();
    if unsafe { libc::timer_create(libc::CLOCK_BOOTTIME, &mut event, &mut timer) } != 0 {
        return Err(());
    }
    let spec = libc::itimerspec {
        it_interval: libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        it_value: libc::timespec {
            tv_sec: duration.as_secs() as libc::time_t,
            tv_nsec: duration.subsec_nanos() as libc::c_long,
        },
    };
    if unsafe { libc::timer_settime(timer, 0, &spec, std::ptr::null_mut()) } != 0 {
        unsafe { libc::timer_delete(timer) };
        return Err(());
    }
    // Kept armed until _exit. No cleanup syscall is needed after confinement.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn kernel_deadline_kills_a_blocked_bootstrap() {
        if std::env::var_os("AEGISX_WATCHDOG_FIXTURE").is_some() {
            arm(Duration::from_millis(40)).unwrap();
            loop {
                unsafe { libc::pause() };
            }
        }
        let status = std::process::Command::new("timeout")
            .args(["2s"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "watchdog::tests::kernel_deadline_kills_a_blocked_bootstrap",
            ])
            .env("AEGISX_WATCHDOG_FIXTURE", "1")
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }
}
