use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use aegisx_ebpf_helper::protocol::{
    ControlMessage, HEALTH, HELLO, MAX_PACKET_BYTES, SHUTDOWN_ACK, decode_control, encode_packet,
};
use aegisx_ebpf_helper::security::{harden_after_initialization, inherited_socket_fd};
use aegisx_ebpf_helper::session::Session;
use serde_json::json;
use uuid::Uuid;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_RING_SIZE: u64 = 8 * 1024 * 1024;

fn send_packet(fd: RawFd, packet: &[u8]) -> io::Result<()> {
    // SAFETY: `packet` is a valid readable buffer and `fd` was validated as a socket.
    let sent = unsafe { libc::send(fd, packet.as_ptr().cast(), packet.len(), libc::MSG_NOSIGNAL) };
    if sent == packet.len() as isize {
        Ok(())
    } else if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "seqpacket send was incomplete",
        ))
    }
}

fn receive_packet(fd: RawFd) -> io::Result<Vec<u8>> {
    let mut packet = vec![0_u8; MAX_PACKET_BYTES + 1];
    // SAFETY: `packet` is a valid writable buffer and `fd` was validated as a socket.
    let received = unsafe {
        libc::recv(
            fd,
            packet.as_mut_ptr().cast(),
            packet.len(),
            libc::MSG_TRUNC,
        )
    };
    if received <= 0 {
        return if received == 0 {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "agent disconnected",
            ))
        } else {
            Err(io::Error::last_os_error())
        };
    }
    if received as usize > MAX_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control packet exceeded bound",
        ));
    }
    packet.truncate(received as usize);
    Ok(packet)
}

fn wait_readable(fd: RawFd, timeout: Duration) -> io::Result<bool> {
    let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    let mut descriptor = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: descriptor points to one initialized pollfd for the duration of the call.
    let result = unsafe { libc::poll(&raw mut descriptor, 1, timeout_ms) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "agent socket closed",
        ));
    }
    Ok(result > 0 && descriptor.revents & libc::POLLIN != 0)
}

fn boottime_ns() -> io::Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid writable timespec and CLOCK_BOOTTIME is read-only.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut time) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let seconds = u64::try_from(time.tv_sec).map_err(|_| io::Error::other("negative boot time"))?;
    let nanos =
        u64::try_from(time.tv_nsec).map_err(|_| io::Error::other("negative boot nanoseconds"))?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(nanos))
        .ok_or_else(|| io::Error::other("boot time overflow"))
}

fn read_boot_id() -> io::Result<Uuid> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    raw.trim()
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "kernel boot id is invalid"))
}

fn run() -> Result<(), ()> {
    let raw_fd = inherited_socket_fd().map_err(|_| ())?;
    // SAFETY: the launcher transfers sole ownership of this inherited descriptor to the helper.
    let socket = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let boot_id = read_boot_id().map_err(|_| ())?;
    let session_id = Uuid::new_v4();
    let mut session = Session::new(session_id);
    harden_after_initialization().map_err(|_| ())?;

    let hello = json!({
        "boot_id": boot_id,
        "helper_version": env!("CARGO_PKG_VERSION"),
        "protocol_version": 1,
        "session_id": session_id,
        "supported_hooks": [
            "sched_process_fork",
            "sched_process_exec",
            "sched_process_exit"
        ]
    });
    send_packet(
        socket.as_raw_fd(),
        &encode_packet(HELLO, &hello).map_err(|_| ())?,
    )
    .map_err(|_| ())?;

    let mut next_heartbeat = Instant::now() + HEARTBEAT_INTERVAL;
    loop {
        let now = Instant::now();
        let timeout = next_heartbeat.saturating_duration_since(now);
        if wait_readable(socket.as_raw_fd(), timeout).map_err(|_| ())? {
            let packet = receive_packet(socket.as_raw_fd()).map_err(|_| ())?;
            match decode_control(&packet).map_err(|_| ())? {
                ControlMessage::Acknowledge {
                    session_id: control_session,
                    sequence,
                } => {
                    session
                        .validate_control_session(control_session)
                        .and_then(|()| session.acknowledge(sequence))
                        .map_err(|_| ())?;
                }
                ControlMessage::Shutdown {
                    session_id: control_session,
                } => {
                    session
                        .validate_control_session(control_session)
                        .map_err(|_| ())?;
                    let sequence = session.next_sequence().map_err(|_| ())?;
                    let payload = json!({
                        "sequence": sequence,
                        "session_id": session_id,
                    });
                    send_packet(
                        socket.as_raw_fd(),
                        &encode_packet(SHUTDOWN_ACK, &payload).map_err(|_| ())?,
                    )
                    .map_err(|_| ())?;
                    return Ok(());
                }
            }
        }
        if Instant::now() >= next_heartbeat {
            let sequence = session.next_sequence().map_err(|_| ())?;
            let payload = json!({
                "boot_id": boot_id,
                "consumed": 0,
                "heartbeat_boottime_ns": boottime_ns().map_err(|_| ())?,
                "last_lifecycle_sequence": session.last_lifecycle_sequence(),
                "lost": 0,
                "produced": 0,
                "ring_size": DEFAULT_RING_SIZE,
                "sequence": sequence,
                "session_id": session_id,
            });
            send_packet(
                socket.as_raw_fd(),
                &encode_packet(HEALTH, &payload).map_err(|_| ())?,
            )
            .map_err(|_| ())?;
            next_heartbeat = Instant::now() + HEARTBEAT_INTERVAL;
        }
    }
}

fn main() -> ExitCode {
    if run().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
