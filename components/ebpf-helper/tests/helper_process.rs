use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::{Command, Stdio};
use std::time::Duration;

use aegisx_ebpf_helper::protocol::{
    HEALTH, HELLO, MAX_PACKET_BYTES, SHUTDOWN_ACK, SHUTDOWN_REQUEST, decode_packet, encode_packet,
};
use serde_json::json;
use uuid::Uuid;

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

fn send(fd: RawFd, packet: &[u8]) -> io::Result<()> {
    // SAFETY: packet is readable for its full length and fd is the test socket.
    let sent = unsafe { libc::send(fd, packet.as_ptr().cast(), packet.len(), libc::MSG_NOSIGNAL) };
    if sent == packet.len() as isize {
        Ok(())
    } else if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::new(io::ErrorKind::WriteZero, "partial packet"))
    }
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
fn helper_uses_only_inherited_socket_emits_health_and_shuts_down_cleanly() {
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

    let child_sockets: Vec<String> = fs::read_dir(format!("/proc/{}/fd", child.id()))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| fs::read_link(entry.path()).ok())
        .map(|target| target.to_string_lossy().into_owned())
        .filter(|target| target.starts_with("socket:["))
        .collect();
    assert_eq!(child_sockets, vec![expected_socket]);

    let health = decode_packet(&receive(agent_socket.as_raw_fd()).unwrap()).unwrap();
    assert_eq!(health.message_type, HEALTH);
    assert_eq!(health.payload["session_id"], session_id.to_string());
    assert_eq!(health.payload["sequence"], 1);
    assert_eq!(health.payload["ring_size"], 8 * 1024 * 1024);
    assert_eq!(health.payload["produced"], 0);
    assert_eq!(health.payload["consumed"], 0);
    assert_eq!(health.payload["lost"], 0);
    assert_eq!(health.payload["last_lifecycle_sequence"], 0);
    assert!(health.payload["heartbeat_boottime_ns"].as_u64().unwrap() > 0);

    send(
        agent_socket.as_raw_fd(),
        &encode_packet(SHUTDOWN_REQUEST, &json!({"session_id": session_id})).unwrap(),
    )
    .unwrap();
    let shutdown = decode_packet(&receive(agent_socket.as_raw_fd()).unwrap()).unwrap();
    assert_eq!(shutdown.message_type, SHUTDOWN_ACK);
    assert_eq!(shutdown.payload["session_id"], session_id.to_string());
    assert_eq!(shutdown.payload["sequence"], 2);
    assert!(child.wait().unwrap().success());
}
