//! Fixed one-shot activated bootstrap. No caller paths, shell, stage flags or exec.
use crate::{private_view::PrivateView, sources::SourcePins};
use std::{
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    time::{Duration, Instant},
};

struct Origin {
    wall: String,
    boottime: u64,
    started: Instant,
    deadline: Instant,
}

fn stop(code: i32) -> ! {
    unsafe { libc::_exit(code) }
}

fn boottime() -> Option<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) } != 0
        || time.tv_sec < 0
        || time.tv_nsec < 0
    {
        return None;
    }
    Some(time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64)
}

pub fn run() -> ! {
    let started = Instant::now();
    if crate::dumpability::disable_core_dumps().is_err() {
        stop(2);
    }
    if crate::watchdog::arm(Duration::from_secs(8)).is_err() {
        stop(2);
    }
    let Some(start) = boottime() else { stop(2) };
    let wall = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let deadline = started + Duration::from_secs(8);
    if std::env::args_os().count() != 1 || crate::privileges::verify_setup_boundary().is_err() {
        eprintln!(
            "persistence helper requires the fixed activated root service and exact setup capabilities"
        );
        stop(2);
    }
    // A native one-shot process must not fork a multithreaded runtime.
    let single_thread = std::fs::read_dir("/proc/self/task")
        .ok()
        .map(|tasks| tasks.take(2).collect::<Result<Vec<_>, _>>());
    if !matches!(single_thread, Some(Ok(ref tasks)) if tasks.len() == 1) {
        stop(2);
    }
    let policy = match crate::access::CollectorPolicy::load_fixed() {
        Ok(policy) => policy,
        Err(_) => stop(2),
    };
    let connection = match crate::activation::systemd_connection(policy.authorized_uid) {
        Ok(connection) => connection,
        Err(_) => stop(2),
    };
    let mut boot_bytes = Vec::new();
    let boot = match std::fs::File::open("/proc/sys/kernel/random/boot_id")
        .and_then(|file| file.take(38).read_to_end(&mut boot_bytes))
    {
        Ok(37) if boot_bytes.ends_with(b"\n") => std::str::from_utf8(&boot_bytes[..36])
            .ok()
            .and_then(|boot| uuid::Uuid::parse_str(boot).ok()),
        _ => None,
    };
    let Some(boot) = boot else {
        stop(2);
    };
    let origin = Origin {
        wall,
        boottime: start,
        started,
        deadline,
    };
    let lease = match crate::access::RateGuard::acquire_fixed(boot, start) {
        Ok(lease) => lease.into_fd(),
        Err(_) => stop(2),
    };
    if prepare_namespaces().is_err() {
        stop(20);
    }
    let pins = match SourcePins::pin_fixed_sources() {
        Ok(pins) => pins,
        Err(_) => stop(2),
    };
    isolate_connection(connection, pins, lease, boot, policy.authorized_uid, origin)
}

fn prepare_namespaces() -> Result<(), ()> {
    if unsafe { libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWNET) } != 0
        || unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        } != 0
    {
        return Err(());
    }
    Ok(())
}

fn isolate_connection(
    connection: UnixStream,
    pins: SourcePins,
    lease: OwnedFd,
    boot: uuid::Uuid,
    authorized_uid: u32,
    origin: Origin,
) -> ! {
    if crate::privileges::verify_setup_boundary().is_err() || Instant::now() >= origin.deadline {
        stop(20);
    }
    let parent = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0_u32) };
    if parent < 0 {
        stop(20);
    }
    let parent = unsafe { OwnedFd::from_raw_fd(parent as i32) };
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        stop(20);
    }
    if pid == 0 {
        worker(
            connection,
            pins,
            lease,
            parent,
            boot,
            authorized_uid,
            origin,
        );
    }
    drop(connection);
    drop(pins);
    drop(parent);
    // This branch never returns/unwinds. Other inherited Rust FD owners below
    // its stack are abandoned and cannot close newly reused descriptor numbers.
    let retained = unsafe { crate::runtime_fds::retain_one(lease) };
    if retained.is_err()
        || crate::privileges::drop_to_supervisor().is_err()
        || crate::dumpability::require_non_dumpable().is_err()
    {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        stop(21);
    }
    crate::supervisor::monitor_owned_child(pid, origin.deadline)
}

fn worker(
    connection: UnixStream,
    pins: SourcePins,
    lease: OwnedFd,
    parent: OwnedFd,
    boot: uuid::Uuid,
    authorized_uid: u32,
    origin: Origin,
) -> ! {
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        stop(22);
    }
    let mut parent_state = libc::pollfd {
        fd: parent.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // A pidfd closes the race where the parent died before PDEATHSIG was set.
    if unsafe { libc::poll(&mut parent_state, 1, 0) } != 0 {
        stop(22);
    }
    let view = match PrivateView::create(&pins, boot) {
        Ok(view) => view,
        Err(_) => stop(22),
    };
    drop(pins);
    drop(lease);
    drop(parent);
    let failures = match view.enter() {
        Ok(failures) => failures,
        Err(_) => stop(22),
    };
    let bounds = libc::rlimit {
        rlim_cur: 128 * 1024 * 1024,
        rlim_max: 128 * 1024 * 1024,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_AS, &bounds) } != 0
        || Instant::now() >= origin.deadline
    {
        stop(22);
    }
    let channel = match unsafe { crate::runtime_fds::retain_one(connection.into()) } {
        Ok(channel) => UnixStream::from(channel),
        Err(_) => stop(22),
    };
    if crate::privileges::drop_to_scanner().is_err()
        || crate::dumpability::require_non_dumpable().is_err()
    {
        stop(23);
    }
    if crate::syscall_filter::install_scanner_filter().is_err()
        || crate::sandbox::verify_runtime().is_err()
    {
        stop(24);
    }
    let outcome = crate::server::handle_connection(channel, authorized_uid, || {
        let mut response = crate::scanner::scan_fixed_scopes_since(
            origin.wall.clone(),
            origin.boottime,
            origin.started,
        )?;
        for (index, scope) in response.scopes.iter_mut().enumerate() {
            if let Some(failure) = failures[index] {
                scope.entries.clear();
                scope.complete = false;
                scope.failure_category = Some(failure);
            }
            crate::scanner::enforce_response_deadline(scope);
        }
        Ok(response)
    });
    stop(if outcome.is_ok() { 0 } else { 25 });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::CString,
        io::{Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
        time::Duration,
    };

    #[test]
    fn isolated_request_has_valid_scopes_without_raw_config_or_host_access() {
        if let Some(mode) = std::env::var_os("AEGISX_RUNTIME_FIXTURE") {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
            std::fs::create_dir_all(root.path().join("etc/cron.d")).unwrap();
            std::fs::write(root.path().join("etc/crontab"), b"# harmless").unwrap();
            std::fs::write(
                root.path().join("etc/systemd/system/fixture.service"),
                b"SYNTHETIC_CONFIG_NOT_FOR_WIRE",
            )
            .unwrap();
            if mode == "missing" {
                std::fs::remove_dir(root.path().join("etc/cron.d")).unwrap();
            }
            let name = CString::new(root.path().as_os_str().as_bytes()).unwrap();
            let raw = unsafe {
                libc::open(
                    name.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            assert!(raw >= 0);
            let pins = SourcePins::pin_from_host(unsafe { OwnedFd::from_raw_fd(raw) }).unwrap();
            let lease: OwnedFd = std::fs::File::create(root.path().join("lease"))
                .unwrap()
                .into();
            assert_eq!(
                unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            let (mut client, helper) = UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let coordinator = unsafe { libc::fork() };
            assert!(coordinator >= 0);
            if coordinator == 0 {
                drop(client);
                if crate::privileges::prepare_fixture_setup().is_err() {
                    unsafe { libc::_exit(91) }
                }
                if prepare_namespaces().is_err() {
                    unsafe { libc::_exit(92) }
                }
                if mode == "nested" {
                    let nested = root.path().join("etc/cron.d/nested");
                    std::fs::create_dir(&nested).unwrap();
                    let path = CString::new(nested.as_os_str().as_bytes()).unwrap();
                    if unsafe {
                        libc::mount(
                            c"tmpfs".as_ptr(),
                            path.as_ptr(),
                            c"tmpfs".as_ptr(),
                            libc::MS_NODEV | libc::MS_NOSUID,
                            c"size=1m".as_ptr().cast(),
                        )
                    } != 0
                    {
                        unsafe { libc::_exit(92) }
                    }
                }
                drop(pins);
                // open_tree requires pinned sources from the current mount
                // namespace, not descriptors inherited from its predecessor.
                let raw = unsafe {
                    libc::open(
                        name.as_ptr(),
                        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if raw < 0 {
                    unsafe { libc::_exit(92) }
                }
                let pins = SourcePins::pin_from_host(unsafe { OwnedFd::from_raw_fd(raw) }).unwrap();
                // This fixture enters the internal bootstrap directly, bypassing run().
                crate::dumpability::disable_core_dumps().unwrap();
                isolate_connection(
                    helper,
                    pins,
                    lease,
                    uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap(),
                    if mode == "wrong-peer" { 1 } else { 0 },
                    Origin {
                        wall: chrono::Utc::now()
                            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
                        boottime: fixture_boottime()
                            - if mode == "expired-scan" {
                                6_000_000_000
                            } else {
                                0
                            },
                        started: Instant::now()
                            - Duration::from_secs(if mode == "expired-scan" { 6 } else { 0 }),
                        deadline: Instant::now()
                            + Duration::from_secs(if mode == "deadline" { 1 } else { 8 }),
                    },
                );
            }
            drop(helper);
            drop(pins);
            drop(lease);
            if mode == "observe" {
                // Exercise the independent reader against an actual assembled
                // private view, not a hand-written mount/status response. This
                // remains an owned rootless namespace fixture, not host root.
                let limit = Instant::now() + Duration::from_secs(1);
                loop {
                    let observation = (|| -> Result<(), crate::verification::VerifyError> {
                        use crate::verification::process::{PinnedProcess, ProcRoot};
                        let procfs = ProcRoot::open()?;
                        let group =
                            std::fs::read_to_string(format!("/proc/{coordinator}/cgroup")).unwrap();
                        let executable =
                            std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
                        let supervisor = PinnedProcess::capture(
                            &procfs,
                            coordinator as u32,
                            &group,
                            &executable,
                        )?;
                        let scanner = PinnedProcess::capture(
                            &procfs,
                            supervisor.scanner_pid()?,
                            &group,
                            &executable,
                        )?;
                        scanner.verify_role(true)?;
                        let view = scanner
                            .root_view()
                            .map_err(|_| crate::verification::VerifyError("NATIVE_VIEW_STAGE"))?;
                        assert!(
                            view.as_array()
                                .unwrap()
                                .iter()
                                .any(|entry| entry["path"] == "etc/systemd/system/fixture.service")
                        );
                        assert!(
                            view.as_array()
                                .unwrap()
                                .iter()
                                .any(|entry| entry["path"] == "proc/1/fd/3")
                        );
                        assert!(
                            view.as_array()
                                .unwrap()
                                .iter()
                                .all(|entry| entry["readonly"] == true)
                        );
                        assert!(scanner.mountinfo()?.is_none()); // Detached root: never treat empty mountinfo as complete topology.
                        Ok(())
                    })();
                    if observation.is_ok() {
                        break;
                    }
                    assert!(
                        Instant::now() < limit,
                        "native observation failed: {observation:?}"
                    );
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            if mode == "silent" || mode == "deadline" {
                let contender = std::fs::File::open(root.path().join("lease")).unwrap();
                assert_eq!(
                    unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                    -1
                );
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EWOULDBLOCK)
                );
            }
            if mode == "malformed" {
                client.write_all(&2048_u32.to_be_bytes()).unwrap();
            } else if mode != "silent" && mode != "deadline" {
                let request = br#"{"protocol_version":1,"operation":"snapshot"}"#;
                client
                    .write_all(&(request.len() as u32).to_be_bytes())
                    .unwrap();
                client.write_all(request).unwrap();
            }
            let mut header = [0_u8; 4];
            let read = client.read_exact(&mut header);
            if mode == "malformed" || mode == "wrong-peer" || mode == "silent" || mode == "deadline"
            {
                assert!(read.is_err());
                let mut status = 0;
                assert_eq!(
                    unsafe { libc::waitpid(coordinator, &mut status, 0) },
                    coordinator
                );
                assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) != 0);
                if mode == "deadline" {
                    assert_eq!(libc::WEXITSTATUS(status), 124);
                }
                let contender = std::fs::File::open(root.path().join("lease")).unwrap();
                assert_eq!(
                    unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                    0
                );
                return;
            }
            if read.is_err() {
                let mut status = 0;
                unsafe {
                    libc::waitpid(coordinator, &mut status, 0);
                }
                panic!("runtime failed: read={read:?}, coordinator={status}");
            }
            let size = u32::from_be_bytes(header) as usize;
            assert!(size <= crate::types::MAX_RESPONSE_BYTES);
            let mut body = vec![0; size];
            client.read_exact(&mut body).unwrap();
            let response: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(response["scopes"].as_array().unwrap().len(), 3);
            if mode == "expired-scan" {
                for scope in response["scopes"].as_array().unwrap() {
                    assert_eq!(scope["complete"], false);
                    assert_eq!(scope["failure_category"], "SCAN_TIMEOUT");
                    assert_eq!(scope["entries"], serde_json::json!({}));
                }
            } else {
                assert!(
                    response["scopes"][0]["entries"]
                        .get("fixture.service")
                        .is_some(),
                    "scope={}",
                    response["scopes"][0]
                );
            }
            assert!(!String::from_utf8_lossy(&body).contains("SYNTHETIC_CONFIG_NOT_FOR_WIRE"));
            if mode == "missing" || mode == "nested" {
                assert_eq!(response["scopes"][2]["complete"], false);
                assert_eq!(
                    response["scopes"][2]["failure_category"],
                    if mode == "missing" {
                        "MISSING_ROOT"
                    } else {
                        "UNSAFE_ENTRY"
                    }
                );
                assert_eq!(response["scopes"][2]["entries"], serde_json::json!({}));
            } else if mode != "expired-scan" {
                assert!(
                    response["scopes"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|scope| scope["complete"] == true)
                );
            }
            let mut status = 0;
            assert_eq!(
                unsafe { libc::waitpid(coordinator, &mut status, 0) },
                coordinator
            );
            assert_eq!(status, 0);
            return;
        }
        for mode in [
            "valid",
            "observe",
            "missing",
            "nested",
            "malformed",
            "wrong-peer",
            "silent",
            "deadline",
            "expired-scan",
        ] {
            let output = std::process::Command::new("timeout").args(["15s", "unshare", "--user", "--map-root-user", "--mount", "--propagation", "private"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "runtime::tests::isolated_request_has_valid_scopes_without_raw_config_or_host_access", "--nocapture"])
                .env("AEGISX_RUNTIME_FIXTURE", mode).output().unwrap();
            assert!(
                output.status.success(),
                "mode={mode}, status={:?}, stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    fn fixture_boottime() -> u64 {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) },
            0
        );
        time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
    }
}
