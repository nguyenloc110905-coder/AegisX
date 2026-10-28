use std::collections::VecDeque;
use std::ffi::OsStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use libbpf_rs::{Link, MapCore, MapFlags, Object, ObjectBuilder, RingBuffer, RingBufferBuilder};
use thiserror::Error;

use crate::credentials::BpfCredentialRecord;
use crate::probe::{BpfLifecycleRecord, validate_ring_size};

const BPF_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/process_lifecycle.bpf.o"));
const CREDENTIAL_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/credential_changes.bpf.o"));
pub const CREDENTIAL_RING_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Default, Clone, Copy)]
pub struct CredentialCounters {
    pub produced: u64,
    pub consumed: u64,
    pub lost: u64,
    pub capture_errors: u64,
}

/// None means malformed kernel evidence: the entire transport must fail closed.
pub fn credential_failure_category(error: &CollectorError) -> Option<&'static str> {
    match error {
        CollectorError::MalformedRecord => None,
        _ => Some("capture_failure"),
    }
}

pub struct CredentialCollector {
    object: Object,
    _links: Vec<Link>,
    ring_buffer: RingBuffer<'static>,
    records: Arc<Mutex<VecDeque<BpfCredentialRecord>>>,
    malformed: Arc<AtomicBool>,
    consumed: u64,
}

impl CredentialCollector {
    pub fn load_and_attach(ring_bytes: u64) -> Result<Self, CollectorError> {
        if ring_bytes != CREDENTIAL_RING_BYTES {
            return Err(CollectorError::InvalidRingSize);
        }
        let mut builder = ObjectBuilder::default();
        let open = builder
            .open_memory(CREDENTIAL_OBJECT)
            .map_err(CollectorError::Open)?;
        let object = open.load().map_err(CollectorError::Load)?;
        let mut links = Vec::new();
        // Return attaches before entry: no entry is accepted without its return hook.
        for name in [
            "aegisx_credential_cleanup",
            "aegisx_credential_return",
            "aegisx_credential_entry",
        ] {
            let program = object
                .progs_mut()
                .find(|program| program.name() == OsStr::new(name))
                .ok_or(CollectorError::MissingMap)?;
            links.push(program.attach().map_err(CollectorError::Attach)?);
        }
        let records = Arc::new(Mutex::new(VecDeque::new()));
        let malformed = Arc::new(AtomicBool::new(false));
        let callback_records = Arc::clone(&records);
        let callback_malformed = Arc::clone(&malformed);
        let events = object
            .maps()
            .find(|map| map.name() == OsStr::new("events"))
            .ok_or(CollectorError::MissingMap)?;
        let mut ring_builder = RingBufferBuilder::new();
        ring_builder
            .add(&events, move |data| {
                let Ok(record) = BpfCredentialRecord::from_ne_bytes(data) else {
                    callback_malformed.store(true, Ordering::Release);
                    return -libc::EINVAL;
                };
                let Ok(mut queue) = callback_records.lock() else {
                    return -libc::EOWNERDEAD;
                };
                queue.push_back(record);
                0
            })
            .map_err(CollectorError::RingBuffer)?;
        let ring_buffer = ring_builder.build().map_err(CollectorError::RingBuffer)?;
        Ok(Self {
            object,
            _links: links,
            ring_buffer,
            records,
            malformed,
            consumed: 0,
        })
    }

    pub fn epoll_fd(&self) -> i32 {
        self.ring_buffer.epoll_fd()
    }

    pub fn consume(&mut self, maximum: usize) -> Result<Vec<BpfCredentialRecord>, CollectorError> {
        if maximum == 0 {
            return Ok(Vec::new());
        }
        let result = self.ring_buffer.consume_raw_n(maximum);
        if self.malformed.swap(false, Ordering::AcqRel) {
            return Err(CollectorError::MalformedRecord);
        }
        if result < 0 {
            return Err(CollectorError::RingBuffer(
                libbpf_rs::Error::from_raw_os_error(-result),
            ));
        }
        let mut queue = self
            .records
            .lock()
            .map_err(|_| CollectorError::Synchronization)?;
        let records: Vec<_> = queue.drain(..).collect();
        self.consumed = self
            .consumed
            .checked_add(records.len() as u64)
            .ok_or(CollectorError::Synchronization)?;
        Ok(records)
    }

    pub fn counters(&self) -> Result<CredentialCounters, CollectorError> {
        Ok(CredentialCounters {
            produced: read_object_counter(&self.object, "produced_records")?,
            consumed: self.consumed,
            lost: read_object_counter(&self.object, "lost_records")?,
            capture_errors: read_object_counter(&self.object, "capture_errors")?,
        })
    }
}

fn read_object_counter(object: &Object, name: &str) -> Result<u64, CollectorError> {
    let map = object
        .maps()
        .find(|map| map.name() == OsStr::new(name))
        .ok_or(CollectorError::MissingMap)?;
    let value = map
        .lookup(&0_u32.to_ne_bytes(), MapFlags::ANY)
        .map_err(CollectorError::Counter)?
        .ok_or(CollectorError::MissingMap)?;
    let bytes = value
        .as_slice()
        .try_into()
        .map_err(|_| CollectorError::MissingMap)?;
    Ok(u64::from_ne_bytes(bytes))
}

#[derive(Debug, Error)]
pub enum CollectorError {
    #[error("ring size is invalid")]
    InvalidRingSize,
    #[error("BPF object could not be opened")]
    Open(#[source] libbpf_rs::Error),
    #[error("BPF object is missing required maps")]
    MissingMap,
    #[error("BPF object could not be loaded")]
    Load(#[source] libbpf_rs::Error),
    #[error("BPF program could not be attached")]
    Attach(#[source] libbpf_rs::Error),
    #[error("BPF ring buffer could not be created")]
    RingBuffer(#[source] libbpf_rs::Error),
    #[error("BPF ring buffer record was malformed")]
    MalformedRecord,
    #[error("BPF counter could not be read")]
    Counter(#[source] libbpf_rs::Error),
    #[error("collector synchronization failed")]
    Synchronization,
}

impl CollectorError {
    pub fn fatal_category(&self) -> &'static str {
        let library_error = match self {
            Self::Open(error)
            | Self::Load(error)
            | Self::Attach(error)
            | Self::RingBuffer(error)
            | Self::Counter(error) => Some(error),
            _ => None,
        };
        if library_error.is_some_and(|error| error.kind() == libbpf_rs::ErrorKind::PermissionDenied)
        {
            return "PERMISSION_DENIED";
        }
        match self {
            Self::Attach(_) => "BPF_ATTACH_FAILED",
            Self::Open(_) | Self::Load(_) => "BPF_LOAD_FAILED",
            Self::InvalidRingSize
            | Self::MissingMap
            | Self::RingBuffer(_)
            | Self::MalformedRecord
            | Self::Counter(_)
            | Self::Synchronization => "INTERNAL_ERROR",
        }
    }
}

pub struct ProcessCollector {
    object: Object,
    _links: Vec<Link>,
    ring_buffer: RingBuffer<'static>,
    records: Arc<Mutex<VecDeque<BpfLifecycleRecord>>>,
    malformed: Arc<AtomicBool>,
    consumed: u64,
    ring_size: u64,
}

impl ProcessCollector {
    pub fn load_and_attach(ring_size: u64) -> Result<Self, CollectorError> {
        validate_ring_size(ring_size).map_err(|_| CollectorError::InvalidRingSize)?;
        let mut builder = ObjectBuilder::default();
        let mut open = builder
            .open_memory(BPF_OBJECT)
            .map_err(CollectorError::Open)?;
        let mut found_events = false;
        for mut map in open.maps_mut() {
            if map.name() == OsStr::new("events") {
                map.set_max_entries(ring_size as u32)
                    .map_err(CollectorError::Open)?;
                found_events = true;
            }
        }
        if !found_events {
            return Err(CollectorError::MissingMap);
        }
        let object = open.load().map_err(CollectorError::Load)?;
        let mut links = Vec::new();
        for program in object.progs_mut() {
            links.push(program.attach().map_err(CollectorError::Attach)?);
        }

        let records = Arc::new(Mutex::new(VecDeque::new()));
        let malformed = Arc::new(AtomicBool::new(false));
        let callback_records = Arc::clone(&records);
        let callback_malformed = Arc::clone(&malformed);
        let events = object
            .maps()
            .find(|map| map.name() == OsStr::new("events"))
            .ok_or(CollectorError::MissingMap)?;
        let mut ring_builder = RingBufferBuilder::new();
        ring_builder
            .add(&events, move |data| {
                let Ok(record) = BpfLifecycleRecord::from_ne_bytes(data) else {
                    callback_malformed.store(true, Ordering::Release);
                    return -libc::EINVAL;
                };
                let Ok(mut queue) = callback_records.lock() else {
                    return -libc::EOWNERDEAD;
                };
                queue.push_back(record);
                0
            })
            .map_err(CollectorError::RingBuffer)?;
        let ring_buffer = ring_builder.build().map_err(CollectorError::RingBuffer)?;

        Ok(Self {
            object,
            _links: links,
            ring_buffer,
            records,
            malformed,
            consumed: 0,
            ring_size,
        })
    }

    pub fn epoll_fd(&self) -> i32 {
        self.ring_buffer.epoll_fd()
    }

    pub fn consume(&mut self, maximum: usize) -> Result<Vec<BpfLifecycleRecord>, CollectorError> {
        if maximum == 0 {
            return Ok(Vec::new());
        }
        let result = self.ring_buffer.consume_raw_n(maximum);
        if self.malformed.swap(false, Ordering::AcqRel) {
            return Err(CollectorError::MalformedRecord);
        }
        if result < 0 {
            return Err(CollectorError::RingBuffer(
                libbpf_rs::Error::from_raw_os_error(-result),
            ));
        }
        let mut queue = self
            .records
            .lock()
            .map_err(|_| CollectorError::Synchronization)?;
        let records: Vec<_> = queue.drain(..).collect();
        self.consumed = self
            .consumed
            .checked_add(records.len() as u64)
            .ok_or(CollectorError::Synchronization)?;
        Ok(records)
    }

    pub fn counters(&self) -> Result<(u64, u64, u64), CollectorError> {
        Ok((
            self.read_counter("produced_records")?,
            self.consumed,
            self.read_counter("lost_records")?,
        ))
    }

    pub fn ring_size(&self) -> u64 {
        self.ring_size
    }

    fn read_counter(&self, name: &str) -> Result<u64, CollectorError> {
        let map = self
            .object
            .maps()
            .find(|map| map.name() == OsStr::new(name))
            .ok_or(CollectorError::MissingMap)?;
        let value = map
            .lookup(&0_u32.to_ne_bytes(), MapFlags::ANY)
            .map_err(CollectorError::Counter)?
            .ok_or(CollectorError::MissingMap)?;
        let bytes: [u8; 8] = value
            .as_slice()
            .try_into()
            .map_err(|_| CollectorError::MissingMap)?;
        Ok(u64::from_ne_bytes(bytes))
    }
}
