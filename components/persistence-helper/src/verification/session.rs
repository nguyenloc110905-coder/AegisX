//! Bounded private framing. No paths, process selectors or commands on the wire.
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io,
    os::fd::{AsRawFd, OwnedFd},
    time::Instant,
};

#[derive(Debug)]
pub struct SessionError;

pub trait Backend {
    fn observe(&mut self) -> Result<Value, SessionError>;
    /// Conservative CLOCK_BOOTTIME cutoff for the selected collector's read window.
    fn observation_cutoff(&self) -> Option<u64> {
        None
    }
    fn finish(&mut self) -> Result<(), SessionError>;
}

pub struct Channel {
    input: OwnedFd,
    output: OwnedFd,
    deadline: Instant,
    written: usize,
    observation_cutoff: Option<u64>,
}

impl Channel {
    pub(crate) fn output_fd(&self) -> i32 {
        self.output.as_raw_fd()
    }
    pub fn new(input: OwnedFd, output: OwnedFd, deadline: Instant) -> Result<Self, SessionError> {
        if deadline <= Instant::now()
            || deadline > Instant::now() + std::time::Duration::from_secs(12)
        {
            return Err(SessionError);
        }
        for fd in [&input, &output] {
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
            if flags < 0
                || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
                    != 0
            {
                return Err(SessionError);
            }
        }
        Ok(Self {
            input,
            output,
            deadline,
            written: 0,
            observation_cutoff: None,
        })
    }

    fn remaining(&self) -> Result<std::time::Duration, SessionError> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or(SessionError)?;
        if let Some(cutoff) = self.observation_cutoff {
            let nanos = cutoff
                .checked_sub(super::boottime().map_err(|_| SessionError)?)
                .ok_or(SessionError)?;
            if nanos == 0 {
                return Err(SessionError);
            }
            return Ok(remaining.min(std::time::Duration::from_nanos(nanos)));
        }
        Ok(remaining)
    }

    fn ready(&self, fd: i32, events: i16) -> Result<(), SessionError> {
        loop {
            let remaining = self.remaining()?;
            let mut state = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            let result = unsafe {
                libc::poll(
                    &mut state,
                    1,
                    remaining
                        .as_millis()
                        .saturating_add(1)
                        .min(i32::MAX as u128) as i32,
                )
            };
            self.remaining()?;
            if result > 0 && state.revents & libc::POLLNVAL == 0 {
                return Ok(());
            }
            if result < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                return Err(SessionError);
            }
        }
    }

    fn transfer(&self, bytes: &mut [u8], write: bool) -> Result<(), SessionError> {
        let fd = if write {
            self.output.as_raw_fd()
        } else {
            self.input.as_raw_fd()
        };
        let mut offset = 0;
        while offset < bytes.len() {
            self.ready(fd, if write { libc::POLLOUT } else { libc::POLLIN })?;
            let result = unsafe {
                if write {
                    libc::write(fd, bytes[offset..].as_ptr().cast(), bytes.len() - offset)
                } else {
                    libc::read(
                        fd,
                        bytes[offset..].as_mut_ptr().cast(),
                        bytes.len() - offset,
                    )
                }
            };
            if result > 0 {
                offset += result as usize;
            } else if result == 0
                || !matches!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::EAGAIN | libc::EINTR)
                )
            {
                return Err(SessionError);
            }
        }
        self.remaining()?;
        Ok(())
    }

    fn require_eof(&self) -> Result<(), SessionError> {
        loop {
            self.ready(self.input.as_raw_fd(), libc::POLLIN)?;
            let mut byte = 0_u8;
            let count =
                unsafe { libc::read(self.input.as_raw_fd(), (&mut byte as *mut u8).cast(), 1) };
            self.remaining()?;
            if count == 0 {
                return Ok(());
            }
            if count > 0
                || !matches!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::EAGAIN | libc::EINTR)
                )
            {
                return Err(SessionError);
            }
        }
    }

    fn receive(&self) -> Result<Control, SessionError> {
        let mut header = [0; 4];
        self.transfer(&mut header, false)?;
        let size = u32::from_be_bytes(header) as usize;
        if size == 0 || size > 4096 {
            return Err(SessionError);
        }
        let mut bytes = vec![0; size];
        self.transfer(&mut bytes, false)?;
        serde_json::from_slice(&bytes).map_err(|_| SessionError)
    }

    fn send(&mut self, value: Value) -> Result<(), SessionError> {
        let mut bytes = serde_json::to_vec(&value).map_err(|_| SessionError)?;
        let length = bytes.len();
        self.written = self.written.checked_add(length + 4).ok_or(SessionError)?;
        if self.written > 4 * 1024 * 1024 {
            return Err(SessionError);
        }
        self.transfer(&mut (length as u32).to_be_bytes(), true)?;
        self.transfer(&mut bytes, true)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    version: u32,
    operation: String,
    nonce: String,
}

fn nonce() -> Result<String, SessionError> {
    let mut bytes = [0_u8; 16];
    let mut used = 0;
    while used < bytes.len() {
        let count =
            unsafe { libc::getrandom(bytes[used..].as_mut_ptr().cast(), bytes.len() - used, 0) };
        if count > 0 {
            used += count as usize;
        } else if count == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return Err(SessionError);
        }
    }
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub fn serve(mut channel: Channel, backend: &mut impl Backend) -> Result<(), SessionError> {
    let nonce = nonce()?;
    channel.send(json!({"version":1, "phase":"READY", "nonce":nonce}))?;
    for operation in ["OBSERVE", "FINISH"] {
        let control = channel.receive()?;
        if control.version != 1 || control.operation != operation || control.nonce != nonce {
            return Err(SessionError);
        }
        if operation == "OBSERVE" {
            let session_deadline = channel.deadline;
            channel.deadline =
                session_deadline.min(Instant::now() + std::time::Duration::from_millis(1500));
            channel.observation_cutoff = Some(
                super::boottime()
                    .map_err(|_| SessionError)?
                    .checked_add(1_500_000_000)
                    .ok_or(SessionError)?,
            );
            let evidence = backend.observe().map_err(|_| SessionError)?;
            if let Some(cutoff) = backend.observation_cutoff() {
                channel.observation_cutoff =
                    Some(channel.observation_cutoff.ok_or(SessionError)?.min(cutoff));
            }
            channel
                .send(json!({"version":1,"phase":"OBSERVED","nonce":nonce,"evidence":evidence}))?;
            channel.deadline = session_deadline;
            channel.observation_cutoff = None;
        } else {
            channel.require_eof()?;
            backend.finish().map_err(|_| SessionError)?;
            channel.send(json!({"version":1,"phase":"FINISHED","nonce":nonce}))?;
        }
    }
    Ok(())
}
