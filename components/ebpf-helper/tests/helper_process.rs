use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::{Command, Stdio};
use std::time::Duration;

use aegisx_ebpf_helper::protocol::{FATAL, HELLO, MAX_PACKET_BYTES, decode_packet};
use uuid::Uuid;

// These tests deliberately inherit one non-CLOEXEC endpoint. Concurrent spawns
// would inherit another test's endpoint before it is closed in the parent.
static PROCESS_FIXTURE: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn provenance_opt_in_requires_one_and_reports_actual_v3_start_failure() {
    let _guard = PROCESS_FIXTURE.lock().unwrap();
    use aegisx_ebpf_helper::protocol::decode_packet_version;
    for value in ["0", "true", "", "2"] {
        let (agent, helper) = seqpacket_pair().unwrap();
        set_close_on_exec(agent.as_raw_fd()).unwrap();
        assert!(
            !helper_command()
                .env("AEGISX_HELPER_FD", helper.as_raw_fd().to_string())
                .env("AEGISX_EBPF_EXEC_PROVENANCE", value)
                .status()
                .unwrap()
                .success()
        );
    }
    for credentials in [false, true] {
        let (agent, helper) = seqpacket_pair().unwrap();
        set_close_on_exec(agent.as_raw_fd()).unwrap();
        set_receive_timeout(agent.as_raw_fd(), Duration::from_secs(8)).unwrap();
        let mut command = helper_command();
        command
            .env("AEGISX_HELPER_FD", helper.as_raw_fd().to_string())
            .env("AEGISX_EBPF_EXEC_PROVENANCE", "1");
        if credentials {
            command.env("AEGISX_EBPF_CREDENTIALS", "1");
        }
        let mut child = command.spawn().unwrap();
        drop(helper);
        let hello = decode_packet_version(3, &receive(agent.as_raw_fd()).unwrap()).unwrap();
        assert_eq!(hello.message_type, HELLO);
        assert_eq!(hello.payload["protocol_version"], 3);
        assert_eq!(hello.payload["provenance"]["state"], "unavailable");
        assert_eq!(hello.payload["provenance"]["capture_mode"], "legacy");
        assert_eq!(hello.payload["provenance"]["reason"], "permission_denied");
        assert_eq!(hello.payload["credentials"].is_null(), !credentials);
        let fatal = decode_packet_version(3, &receive(agent.as_raw_fd()).unwrap()).unwrap();
        assert_eq!(fatal.message_type, FATAL);
        assert!(!child.wait().unwrap().success());
    }
}

#[test]
fn credential_opt_in_uses_v2_but_rejects_other_supplied_values() {
    let _guard = PROCESS_FIXTURE.lock().unwrap();
    use aegisx_ebpf_helper::protocol::decode_packet_version;
    for value in ["0", "true", "", "2"] {
        let (agent, helper) = seqpacket_pair().unwrap();
        set_close_on_exec(agent.as_raw_fd()).unwrap();
        let status = helper_command()
            .env("AEGISX_HELPER_FD", helper.as_raw_fd().to_string())
            .env("AEGISX_EBPF_CREDENTIALS", value)
            .status()
            .unwrap();
        assert!(!status.success());
    }
    let (agent, helper) = seqpacket_pair().unwrap();
    set_close_on_exec(agent.as_raw_fd()).unwrap();
    set_receive_timeout(agent.as_raw_fd(), Duration::from_secs(8)).unwrap();
    let mut child = helper_command()
        .env("AEGISX_HELPER_FD", helper.as_raw_fd().to_string())
        .env("AEGISX_EBPF_CREDENTIALS", "1")
        .spawn()
        .unwrap();
    drop(helper);
    let hello = decode_packet_version(2, &receive(agent.as_raw_fd()).unwrap()).unwrap();
    assert_eq!(hello.message_type, HELLO);
    assert_eq!(hello.payload["protocol_version"], 2);
    assert_eq!(hello.payload["credentials"]["requested"], true);
    assert_eq!(hello.payload["credentials"]["state"], "unavailable");
    assert_eq!(hello.payload["credentials"]["reason"], "permission_denied");
    let fatal = decode_packet_version(2, &receive(agent.as_raw_fd()).unwrap()).unwrap();
    assert_eq!(fatal.message_type, FATAL);
    assert!(!child.wait().unwrap().success());
}

fn seqpacket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut descriptors = [-1, -1];
    // SAFETY: `descriptors` is writable storage for exactly two descriptors.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET,
            0,
            descriptors.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socketpair returned two newly owned descriptors.
    Ok(unsafe {
        (
            OwnedFd::from_raw_fd(descriptors[0]),
            OwnedFd::from_raw_fd(descriptors[1]),
        )
    })
}

fn set_receive_timeout(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let timeout = libc::timeval {
        tv_sec: timeout.as_secs().try_into().unwrap_or(libc::time_t::MAX),
        tv_usec: timeout.subsec_micros().into(),
    };
    // SAFETY: timeout is a valid timeval and its size is passed exactly.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_close_on_exec(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl reads flags from a valid descriptor without pointer arguments.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl writes descriptor flags using the documented integer argument.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn receive(fd: RawFd) -> io::Result<Vec<u8>> {
    let mut packet = vec![0_u8; MAX_PACKET_BYTES + 1];
    // SAFETY: packet is writable for its full length and fd is the test socket.
    let received = unsafe { libc::recv(fd, packet.as_mut_ptr().cast(), packet.len(), 0) };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    packet.truncate(received as usize);
    Ok(packet)
}

fn helper_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aegisx-ebpf-helper"));
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

#[test]
fn helper_rejects_missing_extra_or_non_socket_startup_environment() {
    let _guard = PROCESS_FIXTURE.lock().unwrap();
    assert!(!helper_command().status().unwrap().success());

    let extra_environment = helper_command()
        .env("AEGISX_HELPER_FD", "3")
        .env("UNEXPECTED", "value")
        .status()
        .unwrap();
    assert!(!extra_environment.success());

    let non_socket = helper_command()
        .env("AEGISX_HELPER_FD", "1")
        .status()
        .unwrap();
    assert!(!non_socket.success());
}

#[test]
fn unprivileged_helper_uses_only_inherited_socket_and_fails_closed() {
    let _guard = PROCESS_FIXTURE.lock().unwrap();
    let (agent_socket, helper_socket) = seqpacket_pair().unwrap();
    set_close_on_exec(agent_socket.as_raw_fd()).unwrap();
    set_receive_timeout(agent_socket.as_raw_fd(), Duration::from_secs(8)).unwrap();
    let helper_fd = helper_socket.as_raw_fd();
    let expected_socket = fs::read_link(format!("/proc/self/fd/{helper_fd}"))
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let mut child = helper_command()
        .env("AEGISX_HELPER_FD", helper_fd.to_string())
        .spawn()
        .unwrap();
    drop(helper_socket);

    let hello = decode_packet(&receive(agent_socket.as_raw_fd()).unwrap()).unwrap();
    assert_eq!(hello.message_type, HELLO);
    assert_eq!(hello.payload["protocol_version"], 1);
    let session_id: Uuid = hello.payload["session_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let child_sockets: Vec<String> = match fs::read_dir(format!("/proc/{}/fd", child.id())) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter_map(|entry| fs::read_link(entry.path()).ok())
            .map(|target| target.to_string_lossy().into_owned())
            .filter(|target| target.starts_with("socket:["))
            .collect(),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            // Linux can deny access to /proc/<pid>/fd after mm teardown.
            // Accept absence only after proving that this helper has exited;
            // an inaccessible live helper remains a test failure.
            let status = child
                .try_wait()
                .unwrap()
                .expect("cannot inspect descriptors of a still-running helper");
            assert!(!status.success());
            Vec::new()
        }
        Err(error) => panic!("cannot inspect helper descriptors: {error}"),
    };
    // A fast permission failure may already have closed every descriptor; the
    // HELLO received above proves that the intended inherited channel was used.
    assert!(
        child_sockets
            .iter()
            .all(|socket| socket == &expected_socket)
    );

    let fatal = decode_packet(&receive(agent_socket.as_raw_fd()).unwrap()).unwrap();
    assert_eq!(fatal.message_type, FATAL);
    assert_eq!(fatal.payload["session_id"], session_id.to_string());
    assert_eq!(fatal.payload["sequence"], 1);
    assert_eq!(fatal.payload["category"], "PERMISSION_DENIED");
    assert!(fatal.payload["errno"].is_null());
    assert!(!child.wait().unwrap().success());
}
