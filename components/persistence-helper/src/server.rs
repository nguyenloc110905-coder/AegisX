use crate::{
    protocol::encode_snapshot,
    types::{ScanFailure, SnapshotResponse},
};
use serde::Deserialize;
use std::{
    io::{Read, Write},
    os::{fd::AsRawFd, unix::net::UnixStream},
    time::{Duration, Instant},
};

const MAX_REQUEST_BYTES: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol_version: u8,
    operation: Operation,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Snapshot,
    Status,
}

#[derive(Debug, PartialEq)]
pub enum TransportFailure {
    UntrustedPeer,
    InvalidRequest,
    InvalidFrame,
    Timeout,
    Io,
    Scan,
}

pub fn handle_connection(
    mut stream: UnixStream,
    authorized_uid: u32,
    collect: impl FnOnce() -> Result<SnapshotResponse, ScanFailure>,
) -> Result<(), TransportFailure> {
    authenticate(&stream, authorized_uid)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut header = [0_u8; 4];
    read_before_deadline(&mut stream, &mut header, deadline)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_REQUEST_BYTES {
        return Err(TransportFailure::InvalidFrame);
    }
    let mut payload = vec![0_u8; length];
    read_before_deadline(&mut stream, &mut payload, deadline)?;
    let request: Request =
        serde_json::from_slice(&payload).map_err(|_| TransportFailure::InvalidRequest)?;
    if request.protocol_version != 1 {
        return Err(TransportFailure::InvalidRequest);
    }
    let mut extra = 0_u8;
    // A connection accepts exactly one request. Pending pipelined requests are
    // rejected before collection; later bytes can never trigger a second scan.
    let pending = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            (&mut extra as *mut u8).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if pending > 0 {
        return Err(TransportFailure::InvalidFrame);
    }
    if pending < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock {
        return Err(TransportFailure::Io);
    }
    let response = match request.operation {
        Operation::Snapshot => encode_snapshot(&collect().map_err(|_| TransportFailure::Scan)?)
            .map_err(|_| TransportFailure::Scan)?,
        Operation::Status => serde_json::to_vec(&serde_json::json!({
            "protocol_version":1, "helper_version":env!("CARGO_PKG_VERSION"), "operation":"status",
        }))
        .map_err(|_| TransportFailure::Io)?,
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    write_before_deadline(
        &mut stream,
        &(response.len() as u32).to_be_bytes(),
        deadline,
    )?;
    write_before_deadline(&mut stream, &response, deadline)?;
    Ok(())
}

fn authenticate(stream: &UnixStream, authorized_uid: u32) -> Result<(), TransportFailure> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if result != 0 || size as usize != std::mem::size_of::<libc::ucred>() {
        return Err(TransportFailure::UntrustedPeer);
    }
    let credentials = unsafe { credentials.assume_init() };
    if credentials.uid != authorized_uid {
        return Err(TransportFailure::UntrustedPeer);
    }
    Ok(())
}

fn read_before_deadline(
    stream: &mut UnixStream,
    mut output: &mut [u8],
    deadline: Instant,
) -> Result<(), TransportFailure> {
    stream
        .set_nonblocking(true)
        .map_err(|_| TransportFailure::Io)?;
    while !output.is_empty() {
        remaining_time(deadline)?;
        match stream.read(output) {
            Ok(0) => return Err(TransportFailure::InvalidFrame),
            Ok(size) => output = &mut output[size..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                wait_ready(stream, libc::POLLIN, deadline)?
            }
            Err(_) => return Err(TransportFailure::Io),
        }
    }
    remaining_time(deadline).map(|_| ())
}

fn write_before_deadline(
    stream: &mut UnixStream,
    mut output: &[u8],
    deadline: Instant,
) -> Result<(), TransportFailure> {
    stream
        .set_nonblocking(true)
        .map_err(|_| TransportFailure::Io)?;
    while !output.is_empty() {
        remaining_time(deadline)?;
        match stream.write(output) {
            Ok(0) => return Err(TransportFailure::Io),
            Ok(size) => output = &output[size..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                wait_ready(stream, libc::POLLOUT, deadline)?
            }
            Err(_) => return Err(TransportFailure::Io),
        }
    }
    remaining_time(deadline).map(|_| ())
}

fn remaining_time(deadline: Instant) -> Result<Duration, TransportFailure> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|value| !value.is_zero())
        .ok_or(TransportFailure::Timeout)
}

fn wait_ready(
    stream: &UnixStream,
    events: libc::c_short,
    deadline: Instant,
) -> Result<(), TransportFailure> {
    loop {
        let remaining = remaining_time(deadline)?;
        let milliseconds = remaining
            .as_nanos()
            .div_ceil(1_000_000)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd: stream.as_raw_fd(),
            events,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut descriptor, 1, milliseconds) };
        if result < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(TransportFailure::Io);
        }
        remaining_time(deadline)?;
        if result == 0 {
            return Err(TransportFailure::Timeout);
        }
        if descriptor.revents & libc::POLLNVAL != 0 {
            return Err(TransportFailure::Io);
        }
        return Ok(());
    }
}

#[cfg(test)]
mod deadline_tests;
#[cfg(test)]
mod tests;
