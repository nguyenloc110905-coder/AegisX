use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use aegisx_ebpf_helper::bpf::{
    CREDENTIAL_RING_BYTES, CredentialCollector, CredentialCounters, ProcessCollector,
    credential_failure_category,
};
use aegisx_ebpf_helper::credentials::{BpfCredentialRecord, CredentialPayload};
use aegisx_ebpf_helper::probe::{DEFAULT_RING_BYTES, current_static_support};
use aegisx_ebpf_helper::protocol::{
    CREDENTIAL_CHANGE, ControlMessage, FATAL, HEALTH, HELLO, MAX_PACKET_BYTES, PROCESS_EXEC,
    PROCESS_EXIT, PROCESS_FORK, SHUTDOWN_ACK, decode_control_version, encode_packet_version,
};
use aegisx_ebpf_helper::provenance::{
    ExecFileProvenance, ObservedLifecycleRecord, ProvenanceStartupStatus,
};
use aegisx_ebpf_helper::security::{
    configured_heartbeat_seconds, configured_ring_bytes, credentials_requested,
    drop_process_capabilities, harden_after_initialization, inherited_socket_fd,
    provenance_requested,
};
use aegisx_ebpf_helper::session::{MAX_UNACKNOWLEDGED, Session};
use serde_json::json;
use uuid::Uuid;

const DEFAULT_HEARTBEAT_SECONDS: f64 = 5.0;
const MAX_LIFECYCLE_SEND_BATCH: usize = 64;

struct Transport {
    fd: RawFd,
    version: u16,
    pending_controls: RefCell<VecDeque<ControlMessage>>,
    last_transmitted: Cell<u64>,
}

impl Transport {
    fn new(fd: RawFd, version: u16) -> Self {
        Self {
            fd,
            version,
            pending_controls: RefCell::new(VecDeque::new()),
            last_transmitted: Cell::new(0),
        }
    }

    fn validate_ack(&self, control: &ControlMessage) -> Result<(), ()> {
        if let ControlMessage::Acknowledge { sequence, .. } = control
            && *sequence > self.last_transmitted.get()
        {
            return Err(());
        }
        Ok(())
    }

    fn send(&self, kind: u16, payload: &serde_json::Value) -> Result<(), ()> {
        let packet = encode_packet_version(self.version, kind, payload).map_err(|_| ())?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match send_packet(self.fd, &packet) {
                Ok(()) => {
                    if let Some(sequence) =
                        payload.get("sequence").and_then(serde_json::Value::as_u64)
                    {
                        self.last_transmitted.set(sequence);
                    }
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(()),
            }
            // Drain peer controls under duplex pressure; apply to Session later,
            // in original order. Never allow unbounded buffering or future ACKs.
            while let Some(packet) = receive_packet_nonblocking(self.fd).map_err(|_| ())? {
                let control = decode_control_version(self.version, &packet).map_err(|_| ())?;
                self.validate_ack(&control)?;
                let mut pending = self.pending_controls.borrow_mut();
                if pending.len() >= MAX_UNACKNOWLEDGED {
                    return Err(());
                }
                pending.push_back(control);
            }
            if Instant::now() >= deadline {
                return Err(());
            }
            let mut descriptor = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN | libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: descriptor is one initialized pollfd, bounded one-second wait.
            let result = unsafe { libc::poll(&raw mut descriptor, 1, 1000) };
            if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return Err(());
            }
            if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Err(());
            }
        }
    }
}

fn send_packet(fd: RawFd, packet: &[u8]) -> io::Result<()> {
    // SAFETY: `packet` is a valid readable buffer and `fd` was validated as a socket.
    let sent = unsafe {
        libc::send(
            fd,
            packet.as_ptr().cast(),
            packet.len(),
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        )
    };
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

fn handle_control_packets(
    transport: &Transport,
    session: &mut Session,
    session_id: Uuid,
) -> Result<bool, ()> {
    loop {
        let queued = { transport.pending_controls.borrow_mut().pop_front() };
        let control = if let Some(control) = queued {
            control
        } else {
            let Some(packet) = receive_packet_nonblocking(transport.fd).map_err(|_| ())? else {
                return Ok(false);
            };
            decode_control_version(transport.version, &packet).map_err(|_| ())?
        };
        transport.validate_ack(&control)?;
        match control {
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
                transport.send(SHUTDOWN_ACK, &payload)?;
                return Ok(true);
            }
        }
    }
}

fn wait_activity(
    control_fd: RawFd,
    ring_fd: Option<RawFd>,
    credential_fd: Option<RawFd>,
    timeout: Duration,
) -> io::Result<(bool, bool, bool)> {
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
        libc::pollfd {
            fd: credential_fd.unwrap_or(-1),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let count = descriptors.len() as libc::nfds_t;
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
    if descriptors[1..]
        .iter()
        .any(|fd| fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "BPF ring buffer closed",
        ));
    }
    Ok((
        result > 0 && descriptors[0].revents & libc::POLLIN != 0,
        result > 0 && descriptors[1].revents & libc::POLLIN != 0,
        result > 0 && descriptors[2].revents & libc::POLLIN != 0,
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

// Reconstruct argv from the in-kernel exec block: the valid prefix
// (cmdline_len bytes copied from mm->arg_start..arg_end) holds NUL-separated
// argument strings. Split on NUL, dropping the trailing empty from the final
// terminator. Bounded to the agent's accepted shape (<=64 args, <=4096 chars).
fn cmdline_fields(bytes: &[u8], cmdline_len: u32) -> Vec<String> {
    let end = (cmdline_len as usize).min(bytes.len());
    bytes[..end]
        .split(|byte| *byte == 0)
        .filter(|field| !field.is_empty())
        .take(64)
        .map(|field| {
            let mut s = String::from_utf8_lossy(field).into_owned();
            s.truncate(4096);
            s
        })
        .collect()
}

fn send_lifecycle(
    transport: &Transport,
    session: &mut Session,
    session_id: Uuid,
    boot_id: Uuid,
    observed: &ObservedLifecycleRecord,
) -> Result<(), ()> {
    let record = &observed.lifecycle;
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
        fields.insert(
            "command_line".to_owned(),
            serde_json::to_value(cmdline_fields(&record.cmdline, record.cmdline_len))
                .map_err(|_| ())?,
        );
        if transport.version == 3 {
            fields.insert(
                "exec_file_provenance".to_owned(),
                serde_json::to_value(
                    observed
                        .exec_file_provenance
                        .clone()
                        .unwrap_or_else(ExecFileProvenance::unavailable),
                )
                .map_err(|_| ())?,
            );
        }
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
    transport.send(message_type, &payload)
}

fn send_credential(
    transport: &Transport,
    session: &mut Session,
    boot_id: Uuid,
    record: BpfCredentialRecord,
) -> Result<(), ()> {
    let payload = CredentialPayload {
        session_id: session.session_id(),
        sequence: session.record_credential().map_err(|_| ())?,
        boot_id,
        tgid: record.tgid,
        tid: record.tid,
        process_start_time_ns: record.leader_start_ns,
        task_start_time_ns: record.task_start_ns,
        kernel_entry_time_ns: record.entry_ns,
        kernel_event_time_ns: record.return_ns,
        before: record.before,
        after: record.after,
        observed_fields_version: 1,
        subject_scope: "task".to_owned(),
        capture_method: "commit_creds_fexit".to_owned(),
    };
    transport.send(
        CREDENTIAL_CHANGE,
        &serde_json::to_value(payload).map_err(|_| ())?,
    )
}

fn send_fatal(transport: &Transport, session: &mut Session, session_id: Uuid, category: &str) {
    let Ok(sequence) = session.next_sequence() else {
        return;
    };
    let payload = json!({
        "category": category,
        "errno": null,
        "sequence": sequence,
        "session_id": session_id,
    });
    let _ = transport.send(FATAL, &payload);
}

fn refresh_credentials(
    collector: &CredentialCollector,
    counters: &mut CredentialCounters,
    state: &mut &'static str,
    reason: &mut Option<&'static str>,
) -> Result<(), ()> {
    match collector.counters() {
        Ok(current) => *counters = current,
        Err(error) => {
            *state = "failed";
            *reason = Some(credential_failure_category(&error).ok_or(())?);
            return Ok(());
        }
    }
    if *state == "active" && (counters.capture_errors > 0 || counters.lost > 0) {
        *state = "failed";
        *reason = Some(if counters.capture_errors > 0 {
            "capture_failure"
        } else {
            "record_loss"
        });
    }
    Ok(())
}

fn run() -> Result<(), ()> {
    let raw_fd = inherited_socket_fd().map_err(|_| ())?;
    let requested = credentials_requested().map_err(|_| ())?;
    let provenance_requested = provenance_requested().map_err(|_| ())?;
    let transport = Transport::new(
        raw_fd,
        if provenance_requested {
            3
        } else if requested {
            2
        } else {
            1
        },
    );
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

    let mut credential_collector = None;
    let mut credential_state = "unavailable";
    let mut credential_reason: Option<&str> = None;
    if requested {
        match CredentialCollector::load_and_attach(CREDENTIAL_RING_BYTES) {
            Ok(collector) => {
                credential_collector = Some(collector);
                credential_state = "active";
            }
            Err(error) => {
                credential_reason = Some(match error.fatal_category() {
                    "PERMISSION_DENIED" => "permission_denied",
                    "BPF_LOAD_FAILED" | "BPF_ATTACH_FAILED" => "unsupported",
                    _ => "start_failure",
                });
            }
        }
    }
    // AGXR3 must advertise the actual selected capture mode, not an intention.
    // Legacy sessions retain their original HELLO-before-load ordering.
    let provenance_load =
        provenance_requested.then(|| ProcessCollector::load_with_provenance(ring_size, true));
    let provenance_status = provenance_load.as_ref().map(|loaded| match loaded {
        Ok((_, Some(status))) => status.clone(),
        Err(error) => ProvenanceStartupStatus {
            requested: true,
            state: "unavailable",
            capture_mode: "legacy",
            reason: Some(match error.fatal_category() {
                "PERMISSION_DENIED" => "permission_denied",
                "BPF_LOAD_FAILED" | "BPF_ATTACH_FAILED" | "UNSUPPORTED" => "unsupported",
                _ => "start_failure",
            }),
        },
        // A requested collector without a status is an internal contract failure.
        Ok((_, None)) => ProvenanceStartupStatus {
            requested: true,
            state: "unavailable",
            capture_mode: "legacy",
            reason: Some("start_failure"),
        },
    });
    let mut hello = json!({
        "boot_id": boot_id,
        "helper_version": env!("CARGO_PKG_VERSION"),
        "protocol_version": transport.version,
        "session_id": session_id,
        "supported_hooks": [
            "sched_process_fork",
            "sched_process_exec",
            "sched_process_exit"
        ]
    });
    if requested {
        hello["credentials"] =
            json!({"requested":true,"state":credential_state,"reason":credential_reason});
    }
    if let Some(status) = provenance_status.as_ref() {
        hello["provenance"] = serde_json::to_value(status).map_err(|_| ())?;
        if !requested {
            hello["credentials"] = serde_json::Value::Null;
        }
    }
    transport.send(HELLO, &hello)?;

    if current_static_support().is_err() {
        send_fatal(&transport, &mut session, session_id, "UNSUPPORTED");
        return Err(());
    }

    let loaded = match provenance_load {
        Some(Ok((collector, Some(_)))) => Ok(collector),
        Some(Ok((_, None))) => {
            send_fatal(&transport, &mut session, session_id, "INTERNAL_ERROR");
            return Err(());
        }
        Some(Err(error)) => Err(error),
        None => ProcessCollector::load_and_attach(ring_size),
    };
    let mut collector = match loaded {
        Ok(collector) => collector,
        Err(error) => {
            send_fatal(&transport, &mut session, session_id, error.fatal_category());
            return Err(());
        }
    };
    if drop_process_capabilities().is_err() {
        send_fatal(&transport, &mut session, session_id, "INTERNAL_ERROR");
        return Err(());
    }

    let mut credential_counters = CredentialCounters::default();
    let mut provenance_available = 0_u64;
    let mut provenance_unknown = 0_u64;
    let mut next_heartbeat = Instant::now() + heartbeat_interval;
    loop {
        if handle_control_packets(&transport, &mut session, session_id)? {
            return Ok(());
        }
        let now = Instant::now();
        let timeout = next_heartbeat.saturating_duration_since(now);
        let capacity = MAX_UNACKNOWLEDGED.saturating_sub(session.unacknowledged());
        let (control_ready, ring_ready, credentials_ready) = wait_activity(
            socket.as_raw_fd(),
            (capacity > 0).then(|| collector.epoll_fd()),
            credential_collector
                .as_ref()
                .filter(|_| capacity > 0 && credential_state == "active")
                .map(|collector| collector.epoll_fd()),
            timeout,
        )
        .map_err(|_| ())?;
        if control_ready && handle_control_packets(&transport, &mut session, session_id)? {
            return Ok(());
        }
        if ring_ready {
            let records = match collector.consume_observed(capacity.min(MAX_LIFECYCLE_SEND_BATCH)) {
                Ok(records) => records,
                Err(_) => {
                    send_fatal(&transport, &mut session, session_id, "INTERNAL_ERROR");
                    return Err(());
                }
            };
            for record in records {
                if let Some(context) = &record.exec_file_provenance {
                    let counter = match context.state {
                        "available" => &mut provenance_available,
                        "unknown" => &mut provenance_unknown,
                        _ => return Err(()),
                    };
                    *counter = counter.checked_add(1).ok_or(())?;
                }
                if send_lifecycle(&transport, &mut session, session_id, boot_id, &record).is_err() {
                    send_fatal(&transport, &mut session, session_id, "INTERNAL_ERROR");
                    return Err(());
                }
            }
        }
        if credentials_ready && credential_state == "active" {
            let capacity = MAX_UNACKNOWLEDGED.saturating_sub(session.unacknowledged());
            let credential = credential_collector.as_mut().ok_or(())?;
            // Validate loss counters before sending any records from this trust interval.
            refresh_credentials(
                credential,
                &mut credential_counters,
                &mut credential_state,
                &mut credential_reason,
            )?;
            if credential_state == "active" {
                match credential.consume(capacity.min(MAX_LIFECYCLE_SEND_BATCH)) {
                    Ok(records) => {
                        for record in records {
                            send_credential(&transport, &mut session, boot_id, record)?;
                        }
                    }
                    Err(error) => {
                        credential_reason = Some(credential_failure_category(&error).ok_or(())?);
                        credential_state = "failed";
                    }
                }
            }
        }
        if Instant::now() >= next_heartbeat {
            let sequence = session.next_sequence().map_err(|_| ())?;
            let (produced, consumed, lost) = match collector.counters() {
                Ok(counters) => counters,
                Err(_) => {
                    send_fatal(&transport, &mut session, session_id, "INTERNAL_ERROR");
                    return Err(());
                }
            };
            let mut payload = json!({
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
            if requested {
                if let Some(credential) = credential_collector.as_ref() {
                    refresh_credentials(
                        credential,
                        &mut credential_counters,
                        &mut credential_state,
                        &mut credential_reason,
                    )?;
                }
                payload["credentials"] = json!({
                    "state":credential_state,"reason":credential_reason,
                    "produced":credential_counters.produced,
                    "consumed":credential_counters.consumed,
                    "lost":credential_counters.lost,
                    "capture_errors":credential_counters.capture_errors,
                    "last_credential_sequence":session.last_credential_sequence(),
                    "ring_size":CREDENTIAL_RING_BYTES,
                });
            }
            if let Some(status) = provenance_status.as_ref() {
                let mut coverage = serde_json::to_value(status).map_err(|_| ())?;
                coverage["attempted"] = provenance_available
                    .checked_add(provenance_unknown)
                    .ok_or(())?
                    .into();
                coverage["available"] = provenance_available.into();
                coverage["unknown"] = provenance_unknown.into();
                payload["provenance"] = coverage;
                if !requested {
                    payload["credentials"] = serde_json::Value::Null;
                }
            }
            transport.send(HEALTH, &payload)?;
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
    use aegisx_ebpf_helper::protocol::{ACK, encode_packet};

    #[test]
    fn v3_sender_keeps_context_on_one_exec_packet_and_one_ack_slot() {
        use aegisx_ebpf_helper::protocol::decode_packet_version;
        use aegisx_ebpf_helper::provenance::decode_provenance_record;
        let mut descriptors = [-1, -1];
        // SAFETY: writable storage for the two newly owned descriptors.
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
        // SAFETY: socketpair succeeded and returned sole ownership of both descriptors.
        let (helper, agent) = unsafe {
            (
                OwnedFd::from_raw_fd(descriptors[0]),
                OwnedFd::from_raw_fd(descriptors[1]),
            )
        };
        let transport = Transport::new(helper.as_raw_fd(), 3);
        let session_id = Uuid::new_v4();
        let mut session = Session::new(session_id);
        let mut bytes = [0_u8; 648];
        bytes[..8].copy_from_slice(&200_u64.to_ne_bytes());
        bytes[8..16].copy_from_slice(&100_u64.to_ne_bytes());
        bytes[16..20].copy_from_slice(&2_u32.to_ne_bytes());
        bytes[20..24].copy_from_slice(&42_u32.to_ne_bytes());
        bytes[24..28].copy_from_slice(&42_u32.to_ne_bytes());
        bytes[48..52].copy_from_slice(b"test");
        bytes[64..73].copy_from_slice(b"/bin/true");
        // provenance extension now begins at offset 584 (after the 584-byte record)
        bytes[584..588].copy_from_slice(&2_u32.to_ne_bytes());
        bytes[588..592].copy_from_slice(&2_u32.to_ne_bytes());
        bytes[592..596].copy_from_slice(&1_u32.to_ne_bytes());
        let mut observed = decode_provenance_record(&bytes).unwrap();
        for unavailable in [false, true] {
            if unavailable {
                observed.exec_file_provenance = None;
            }
            send_lifecycle(&transport, &mut session, session_id, Uuid::nil(), &observed).unwrap();
            let mut packet = [0_u8; MAX_PACKET_BYTES];
            // SAFETY: recv writes at most the supplied packet capacity to a valid socket.
            let size = unsafe {
                libc::recv(
                    agent.as_raw_fd(),
                    packet.as_mut_ptr().cast(),
                    packet.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            assert!(size > 0);
            let decoded = decode_packet_version(3, &packet[..size as usize]).unwrap();
            assert_eq!(decoded.message_type, PROCESS_EXEC);
            assert_eq!(
                decoded.payload["exec_file_provenance"]["state"],
                if unavailable {
                    "unavailable"
                } else {
                    "unknown"
                }
            );
            assert!(
                decoded.payload["exec_file_provenance"]
                    .get("inode")
                    .is_none()
            );
            assert_eq!(decoded.payload["sequence"], if unavailable { 2 } else { 1 });
        }
        assert_eq!(session.unacknowledged(), 2);
    }

    #[test]
    fn ack_for_allocated_but_unsent_evidence_is_rejected() {
        let mut descriptors = [-1, -1];
        // SAFETY: two writable descriptors for socketpair.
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
        // SAFETY: socketpair returned newly owned descriptors.
        let helper = unsafe { OwnedFd::from_raw_fd(descriptors[0]) };
        // SAFETY: socketpair returned newly owned descriptors.
        let agent = unsafe { OwnedFd::from_raw_fd(descriptors[1]) };
        let transport = Transport::new(helper.as_raw_fd(), 1);
        let session_id = Uuid::new_v4();
        let mut session = Session::new(session_id);
        assert_eq!(session.record_lifecycle().unwrap(), 1);
        let ack = encode_packet(ACK, &json!({"sequence":1,"session_id":session_id})).unwrap();
        send_packet(agent.as_raw_fd(), &ack).unwrap();
        assert!(handle_control_packets(&transport, &mut session, session_id).is_err());
        assert_eq!(session.unacknowledged(), 1);
    }

    #[test]
    fn sender_drains_acks_while_data_socket_is_backpressured() {
        let mut descriptors = [-1, -1];
        // SAFETY: writable storage for both returned socket descriptors.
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
        let small: libc::c_int = 4096;
        for fd in [helper.as_raw_fd(), agent.as_raw_fd()] {
            // SAFETY: small is initialized and size matches the setsockopt argument.
            assert_eq!(
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_SNDBUF,
                        (&raw const small).cast(),
                        std::mem::size_of_val(&small) as libc::socklen_t,
                    )
                },
                0
            );
        }
        // SAFETY: valid descriptor; nonblocking affects only the agent endpoint.
        assert_eq!(
            unsafe { libc::fcntl(agent.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
            0
        );
        let session_id = Uuid::new_v4();
        let reader = std::thread::spawn(move || -> Result<OwnedFd, &'static str> {
            let deadline = Instant::now() + Duration::from_secs(2);
            for sequence in 1..=64 {
                let received = loop {
                    if Instant::now() >= deadline {
                        return Err("data/ACK duplex stalled");
                    }
                    if let Some(data) = receive_packet_nonblocking(agent.as_raw_fd())
                        .map_err(|_| "receive failed")?
                    {
                        break data;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                };
                let received = aegisx_ebpf_helper::protocol::decode_packet(&received).unwrap();
                assert_eq!(received.payload["sequence"], sequence);
                let ack = encode_packet(ACK, &json!({"sequence":sequence,"session_id":session_id}))
                    .unwrap();
                loop {
                    if send_packet(agent.as_raw_fd(), &ack).is_ok() {
                        break;
                    }
                    if Instant::now() >= deadline {
                        return Err("ACK socket remained backpressured");
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            Ok(agent)
        });
        let transport = Transport::new(helper.as_raw_fd(), 1);
        let mut session = Session::new(session_id);
        let mut sent = true;
        for _ in 0..64 {
            let sequence = session.record_lifecycle().unwrap();
            if transport
                .send(
                    PROCESS_FORK,
                    &json!({"sequence":sequence,"session_id":session_id,"comm":"x".repeat(3000)}),
                )
                .is_err()
            {
                sent = false;
                break;
            }
        }
        // The peer may still be flushing its final ACKs after the last payload.
        // Joining before draining creates a test-only circular wait. Production
        // returns to handle_control_packets at the next event-loop iteration.
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        while !reader.is_finished() && Instant::now() < drain_deadline {
            assert!(!handle_control_packets(&transport, &mut session, session_id).unwrap());
            std::thread::sleep(Duration::from_millis(1));
        }
        let peer = reader.join().unwrap();
        assert!(
            sent,
            "sender deadlocked while the peer was sending valid ACKs: {peer:?}"
        );
        let _peer = peer.unwrap();
        assert!(!handle_control_packets(&transport, &mut session, session_id).unwrap());
        assert_eq!(session.unacknowledged(), 0);
    }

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
        let transport = Transport::new(helper.as_raw_fd(), 1);
        for sequence in 1..=3 {
            assert_eq!(session.record_lifecycle().unwrap(), sequence);
            let payload = json!({"sequence": sequence, "session_id": session_id});
            transport.send(PROCESS_FORK, &payload).unwrap();
            send_packet(agent.as_raw_fd(), &encode_packet(ACK, &payload).unwrap()).unwrap();
        }

        assert!(!handle_control_packets(&transport, &mut session, session_id).unwrap());
        assert_eq!(session.unacknowledged(), 0);
    }
}
