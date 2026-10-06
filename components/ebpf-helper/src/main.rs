use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use aegisx_ebpf_helper::bpf::ProcessCollector;
use aegisx_ebpf_helper::probe::{BpfLifecycleRecord, DEFAULT_RING_BYTES, current_static_support};
use aegisx_ebpf_helper::protocol::{
    ControlMessage, FATAL, HEALTH, HELLO, MAX_PACKET_BYTES, PROCESS_EXEC, PROCESS_EXIT,
    PROCESS_FORK, SHUTDOWN_ACK, decode_control, encode_packet,
};
use aegisx_ebpf_helper::security::{
    configured_heartbeat_seconds, configured_ring_bytes, drop_process_capabilities,
    harden_after_initialization, inherited_socket_fd,
};
use aegisx_ebpf_helper::session::{MAX_UNACKNOWLEDGED, Session};
use serde_json::json;
use uuid::Uuid;

const DEFAULT_HEARTBEAT_SECONDS: f64 = 5.0;
const MAX_LIFECYCLE_SEND_BATCH: usize = 64;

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

fn receive_packet_nonblocking(fd: RawFd) -> io::Result<Option<Vec<u8>>> {
    let mut packet = vec![0_u8; MAX_PACKET_BYTES + 1];
    // SAFETY: `packet` is a valid writable buffer and `fd` was validated as a socket.
    let received = unsafe {
        libc::recv(
            fd,
            packet.as_mut_ptr().cast(),
            packet.len(),
            libc::MSG_TRUNC | libc::MSG_DONTWAIT,
        )
    };
    if received < 0 {
        let error = io::Error::last_os_error();
        if matches!(error.kind(), io::ErrorKind::WouldBlock) {
            return Ok(None);
        }
        return Err(error);
    }
    if received == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "agent disconnected",
        ));
    }
    if received as usize > MAX_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control packet exceeded bound",
        ));
    }
    packet.truncate(received as usize);
    Ok(Some(packet))
}

fn handle_control_packets(fd: RawFd, session: &mut Session, session_id: Uuid) -> Result<bool, ()> {
    loop {
        let Some(packet) = receive_packet_nonblocking(fd).map_err(|_| ())? else {
            return Ok(false);
        };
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
                send_packet(fd, &encode_packet(SHUTDOWN_ACK, &payload).map_err(|_| ())?)
                    .map_err(|_| ())?;
                return Ok(true);
            }
        }
    }
}

fn wait_activity(
    control_fd: RawFd,
    ring_fd: Option<RawFd>,
    timeout: Duration,
) -> io::Result<(bool, bool)> {
    let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    let mut descriptors = [
        libc::pollfd {
            fd: control_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: ring_fd.unwrap_or(-1),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let count = if ring_fd.is_some() { 2 } else { 1 };
    // SAFETY: descriptors contains `count` initialized pollfd values for this call.
    let result = unsafe { libc::poll(descriptors.as_mut_ptr(), count, timeout_ms) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if descriptors[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "agent socket closed",
        ));
    }
    if ring_fd.is_some()
        && descriptors[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "BPF ring buffer closed",
        ));
    }
    Ok((
        result > 0 && descriptors[0].revents & libc::POLLIN != 0,
        result > 0 && descriptors[1].revents & libc::POLLIN != 0,
    ))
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

fn bounded_c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn send_lifecycle(
    fd: RawFd,
    session: &mut Session,
    session_id: Uuid,
    boot_id: Uuid,
    record: &BpfLifecycleRecord,
) -> Result<(), ()> {
    let message_type = match record.kind {
        1 => PROCESS_FORK,
        2 => PROCESS_EXEC,
        3 => PROCESS_EXIT,
        _ => return Err(()),
    };
    let sequence = session.record_lifecycle().map_err(|_| ())?;
    let executable = bounded_c_string(&record.executable);
    let mut payload = json!({
        "boot_id": boot_id,
        "comm": bounded_c_string(&record.comm),
        "event_boottime_ns": record.event_boottime_ns,
        "parent_tgid": record.parent_tgid,
        "pid": record.pid,
        "process_start_boottime_ns": record.process_start_boottime_ns,
        "sequence": sequence,
        "session_id": session_id,
        "tgid": record.tgid,
        "uid": record.uid,
    });
    let fields = payload.as_object_mut().ok_or(())?;
    if message_type == PROCESS_EXEC {
        if executable.is_empty() {
            return Err(());
        }
        fields.insert("executable".to_owned(), executable.into());
    }
    if message_type == PROCESS_EXIT {
        fields.insert("exit_code".to_owned(), record.exit_code.into());
        fields.insert(
            "signal".to_owned(),
            if record.signal == 0 {
                serde_json::Value::Null
            } else {
                record.signal.into()
            },
        );
    }
    send_packet(fd, &encode_packet(message_type, &payload).map_err(|_| ())?).map_err(|_| ())
}

fn send_fatal(fd: RawFd, session: &mut Session, session_id: Uuid, category: &str) {
    let Ok(sequence) = session.next_sequence() else {
        return;
    };
    let payload = json!({
        "category": category,
        "errno": null,
        "sequence": sequence,
        "session_id": session_id,
    });
    if let Ok(packet) = encode_packet(FATAL, &payload) {
        let _ = send_packet(fd, &packet);
    }
}

fn run() -> Result<(), ()> {
    let raw_fd = inherited_socket_fd().map_err(|_| ())?;
    let ring_size = configured_ring_bytes(DEFAULT_RING_BYTES)
        .ok()
        .and_then(|value| aegisx_ebpf_helper::probe::validate_ring_size(value).ok())
        .ok_or(())?;
    let heartbeat_interval = Duration::from_secs_f64(
        configured_heartbeat_seconds(DEFAULT_HEARTBEAT_SECONDS).map_err(|_| ())?,
    );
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

    if current_static_support().is_err() {
        send_fatal(socket.as_raw_fd(), &mut session, session_id, "UNSUPPORTED");
        return Err(());
    }

    let mut collector = match ProcessCollector::load_and_attach(ring_size) {
        Ok(collector) => collector,
        Err(error) => {
            send_fatal(
                socket.as_raw_fd(),
                &mut session,
                session_id,
                error.fatal_category(),
            );
            return Err(());
        }
    };
    if drop_process_capabilities().is_err() {
        send_fatal(
            socket.as_raw_fd(),
            &mut session,
            session_id,
            "INTERNAL_ERROR",
        );
        return Err(());
    }

    let mut next_heartbeat = Instant::now() + heartbeat_interval;
    loop {
        let now = Instant::now();
        let timeout = next_heartbeat.saturating_duration_since(now);
        let capacity = MAX_UNACKNOWLEDGED.saturating_sub(session.unacknowledged());
        let (control_ready, ring_ready) = wait_activity(
            socket.as_raw_fd(),
            (capacity > 0).then(|| collector.epoll_fd()),
            timeout,
        )
        .map_err(|_| ())?;
        if control_ready && handle_control_packets(socket.as_raw_fd(), &mut session, session_id)? {
            return Ok(());
        }
        if ring_ready {
            let records = match collector.consume(capacity.min(MAX_LIFECYCLE_SEND_BATCH)) {
                Ok(records) => records,
                Err(_) => {
                    send_fatal(
                        socket.as_raw_fd(),
                        &mut session,
                        session_id,
                        "INTERNAL_ERROR",
                    );
                    return Err(());
                }
            };
            for record in records {
                if send_lifecycle(
                    socket.as_raw_fd(),
                    &mut session,
                    session_id,
                    boot_id,
                    &record,
                )
                .is_err()
                {
                    send_fatal(
                        socket.as_raw_fd(),
                        &mut session,
                        session_id,
                        "INTERNAL_ERROR",
                    );
                    return Err(());
                }
            }
        }
        if Instant::now() >= next_heartbeat {
            let sequence = session.next_sequence().map_err(|_| ())?;
            let (produced, consumed, lost) = match collector.counters() {
                Ok(counters) => counters,
                Err(_) => {
                    send_fatal(
                        socket.as_raw_fd(),
                        &mut session,
                        session_id,
                        "INTERNAL_ERROR",
                    );
                    return Err(());
                }
            };
            let payload = json!({
                "boot_id": boot_id,
                "consumed": consumed,
                "heartbeat_boottime_ns": boottime_ns().map_err(|_| ())?,
                "last_lifecycle_sequence": session.last_lifecycle_sequence(),
                "lost": lost,
                "produced": produced,
                "ring_size": collector.ring_size(),
                "sequence": sequence,
                "session_id": session_id,
            });
            send_packet(
                socket.as_raw_fd(),
                &encode_packet(HEALTH, &payload).map_err(|_| ())?,
            )
            .map_err(|_| ())?;
            next_heartbeat = Instant::now() + heartbeat_interval;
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

#[cfg(test)]
mod tests {
    use super::*;
    use aegisx_ebpf_helper::protocol::ACK;

    #[test]
    fn control_handler_drains_all_pending_cumulative_acknowledgements() {
        let mut descriptors = [-1, -1];
        // SAFETY: descriptors is writable storage for exactly two socket descriptors.
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET,
                    0,
                    descriptors.as_mut_ptr(),
                )
            },
            0
        );
        // SAFETY: socketpair returned two newly owned descriptors.
        let helper = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
        // SAFETY: socketpair returned two newly owned descriptors.
        let agent = unsafe { OwnedFd::from_raw_fd(descriptors[1]) };
        let session_id = Uuid::new_v4();
        let mut session = Session::new(session_id);
        for sequence in 1..=3 {
            assert_eq!(session.record_lifecycle().unwrap(), sequence);
            let payload = json!({"sequence": sequence, "session_id": session_id});
            send_packet(agent.as_raw_fd(), &encode_packet(ACK, &payload).unwrap()).unwrap();
        }

        assert!(!handle_control_packets(helper.as_raw_fd(), &mut session, session_id).unwrap());
        assert_eq!(session.unacknowledged(), 0);
    }
}
