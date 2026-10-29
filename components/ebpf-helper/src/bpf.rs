use std::collections::VecDeque;
use std::ffi::OsStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use libbpf_rs::{Link, MapCore, MapFlags, Object, ObjectBuilder, RingBuffer, RingBufferBuilder};
use thiserror::Error;

use crate::credentials::BpfCredentialRecord;
use crate::probe::{BpfLifecycleRecord, validate_ring_size};
use crate::provenance::{
    ObservedLifecycleRecord, ProvenanceStartupStatus, decode_provenance_record,
};

const BPF_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/process_lifecycle.bpf.o"));
const PROVENANCE_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/process_exec_provenance.bpf.o"));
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
    records: Arc<Mutex<VecDeque<ObservedLifecycleRecord>>>,
    malformed: Arc<AtomicBool>,
    consumed: u64,
    ring_size: u64,
    enriched: bool,
}

// Loading can fall back, attachment cannot: partially attached hooks must be
// destroyed, never mixed with another lifecycle collector in the same session.
fn initialize_lifecycle<T, U>(
    requested: bool,
    mut load: impl FnMut(bool) -> Result<T, CollectorError>,
    attach: impl FnOnce(T, bool) -> Result<U, CollectorError>,
) -> Result<(U, Option<ProvenanceStartupStatus>), CollectorError> {
    let (object, enriched, status) = if requested {
        match load(true) {
            Ok(object) => (
                object,
                true,
                Some(ProvenanceStartupStatus {
                    requested: true,
                    state: "active",
                    capture_mode: "enriched",
                    reason: None,
                }),
            ),
            Err(error) => {
                let reason = if error.fatal_category() == "PERMISSION_DENIED" {
                    "permission_denied"
                } else {
                    "unsupported"
                };
                (
                    load(false)?,
                    false,
                    Some(ProvenanceStartupStatus {
                        requested: true,
                        state: "unavailable",
                        capture_mode: "legacy",
                        reason: Some(reason),
                    }),
                )
            }
        }
    } else {
        (load(false)?, false, None)
    };
    Ok((attach(object, enriched)?, status))
}

impl ProcessCollector {
    pub fn load_and_attach(ring_size: u64) -> Result<Self, CollectorError> {
        Self::load_with_provenance(ring_size, false).map(|(collector, _)| collector)
    }

    pub fn load_with_provenance(
        ring_size: u64,
        requested: bool,
    ) -> Result<(Self, Option<ProvenanceStartupStatus>), CollectorError> {
        validate_ring_size(ring_size).map_err(|_| CollectorError::InvalidRingSize)?;
        initialize_lifecycle(
            requested,
            |enriched| Self::load_object(ring_size, enriched),
            |object, enriched| Self::attach_object(object, ring_size, enriched),
        )
    }

    fn load_object(ring_size: u64, enriched: bool) -> Result<Object, CollectorError> {
        let mut builder = ObjectBuilder::default();
        let mut open = builder
            .open_memory(if enriched {
                PROVENANCE_OBJECT
            } else {
                BPF_OBJECT
            })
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
        open.load().map_err(CollectorError::Load)
    }

    fn attach_object(
        object: Object,
        ring_size: u64,
        enriched: bool,
    ) -> Result<Self, CollectorError> {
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
                let decoded = if enriched {
                    decode_provenance_record(data)
                } else {
                    BpfLifecycleRecord::from_ne_bytes(data).map(|lifecycle| {
                        ObservedLifecycleRecord {
                            lifecycle,
                            exec_file_provenance: None,
                        }
                    })
                };
                let Ok(record) = decoded else {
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
            enriched,
        })
    }

    pub fn epoll_fd(&self) -> i32 {
        self.ring_buffer.epoll_fd()
    }

    pub fn consume(&mut self, maximum: usize) -> Result<Vec<BpfLifecycleRecord>, CollectorError> {
        // Prevent a legacy consumer silently dropping new authoritative evidence.
        if self.enriched {
            return Err(CollectorError::MalformedRecord);
        }
        self.consume_observed(maximum)
            .map(|records| records.into_iter().map(|record| record.lifecycle).collect())
    }

    pub fn consume_observed(
        &mut self,
        maximum: usize,
    ) -> Result<Vec<ObservedLifecycleRecord>, CollectorError> {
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

#[cfg(test)]
mod provenance_selection_tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn unsupported_enrichment_load_falls_back_before_one_legacy_attach() {
        let calls = RefCell::new(Vec::new());
        let (value, status) = initialize_lifecycle(
            true,
            |enriched| {
                calls.borrow_mut().push(if enriched {
                    "load_enriched"
                } else {
                    "load_legacy"
                });
                if enriched {
                    Err(CollectorError::Load(libbpf_rs::Error::from_raw_os_error(
                        libc::EINVAL,
                    )))
                } else {
                    Ok(42)
                }
            },
            |object, enriched| {
                assert!(!enriched);
                calls.borrow_mut().push("attach_legacy");
                Ok(object)
            },
        )
        .unwrap();
        assert_eq!(value, 42);
        assert_eq!(
            *calls.borrow(),
            ["load_enriched", "load_legacy", "attach_legacy"]
        );
        let status = status.unwrap();
        assert_eq!(
            (status.state, status.capture_mode, status.reason),
            ("unavailable", "legacy", Some("unsupported"))
        );
    }

    #[test]
    fn attach_failure_never_retries_legacy_hooks() {
        let calls = RefCell::new(Vec::new());
        let result: Result<((), _), _> = initialize_lifecycle(
            true,
            |enriched| {
                assert!(enriched);
                calls.borrow_mut().push("load_enriched");
                Ok(())
            },
            |_, enriched| {
                assert!(enriched);
                calls.borrow_mut().push("attach_enriched");
                Err(CollectorError::Attach(libbpf_rs::Error::from_raw_os_error(
                    libc::EINVAL,
                )))
            },
        );
        assert!(result.is_err());
        assert_eq!(*calls.borrow(), ["load_enriched", "attach_enriched"]);
    }

    #[test]
    fn opted_out_loads_only_legacy_and_emits_no_provenance_status() {
        let (_, status) = initialize_lifecycle(
            false,
            |enriched| {
                assert!(!enriched);
                Ok(())
            },
            |_, enriched| {
                assert!(!enriched);
                Ok(())
            },
        )
        .unwrap();
        assert!(status.is_none());
    }
}
