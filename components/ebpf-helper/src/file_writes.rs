//! Experimental synchronous-write backend, not registered in helper transport.

use libbpf_rs::{Link, MapCore, MapFlags, Object, ObjectBuilder, RingBuffer, RingBufferBuilder};
use std::ffi::OsStr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use thiserror::Error;

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/file_writes.bpf.o"));
pub const FILE_WRITE_LIMIT: usize = 1024;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FileWriteRecord {
    pub observed_ns: u64,
    pub leader_start_ns: u64,
    pub task_start_ns: u64,
    pub written_bytes: u64,
    pub inode: u64,
    pub filesystem_magic: u64,
    pub tgid: u32,
    pub tid: u32,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub inode_generation: u32,
    pub file_type: u32,
    pub version: u32,
    pub reserved: u32,
    pub filesystem_uuid: [u8; 16],
    pub filesystem_driver: u32,
    pub identity_reserved: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct FileWriteScope {
    pub tgid: u32,
    pub leader_start_ns: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FileWriteError {
    #[error("explicit process incarnation scope is required")]
    InvalidScope,
    #[error("malformed file-write record")]
    Malformed,
    #[error("file-write backend failure: {0}")]
    Backend(String),
}

impl FileWriteScope {
    pub fn accepts(self, record: FileWriteRecord) -> Result<(), FileWriteError> {
        self.validate()?;
        record.validate()?;
        if record.tgid != self.tgid || record.leader_start_ns != self.leader_start_ns {
            return Err(FileWriteError::Malformed);
        }
        Ok(())
    }

    pub fn validate(self) -> Result<(), FileWriteError> {
        if self.tgid == 0
            || self.tgid > i32::MAX as u32
            || self.leader_start_ns == 0
            || self.leader_start_ns > i64::MAX as u64
        {
            return Err(FileWriteError::InvalidScope);
        }
        Ok(())
    }
}

/// Dormant backend: callers must separately establish consent and native support.
/// No helper main/protocol/agent code invokes this collector.
pub struct FileWriteCollector {
    object: Object,
    _link: Link,
    ring: RingBuffer<'static>,
    records: Arc<Mutex<Vec<FileWriteRecord>>>,
    fatal: Arc<AtomicBool>,
}

#[derive(Debug, Default)]
pub struct FileWriteCounters {
    pub selected: u64,
    pub produced: u64,
    pub ring_lost: u64,
    pub read_errors: u64,
    pub limit_suppressed: u64,
}

fn backend(error: libbpf_rs::Error) -> FileWriteError {
    FileWriteError::Backend(error.to_string())
}

fn missing() -> FileWriteError {
    FileWriteError::Backend("required map or program unavailable".into())
}

impl FileWriteCollector {
    pub fn load_and_attach(scope: FileWriteScope) -> Result<Self, FileWriteError> {
        scope.validate()?; // No privileged operation precedes validation.
        let object = ObjectBuilder::default()
            .open_memory(OBJECT)
            .map_err(backend)?
            .load()
            .map_err(backend)?;
        let mut bytes = Vec::with_capacity(16);
        bytes.extend(scope.leader_start_ns.to_ne_bytes());
        bytes.extend(scope.tgid.to_ne_bytes());
        bytes.extend(0_u32.to_ne_bytes());
        object
            .maps()
            .find(|m| m.name() == OsStr::new("file_write_scope"))
            .ok_or_else(missing)?
            .update(&0_u32.to_ne_bytes(), &bytes, MapFlags::ANY)
            .map_err(backend)?;
        let records = Arc::new(Mutex::new(Vec::new()));
        let fatal = Arc::new(AtomicBool::new(false));
        let callback_records = Arc::clone(&records);
        let callback_fatal = Arc::clone(&fatal);
        let map = object
            .maps()
            .find(|m| m.name() == OsStr::new("file_write_events"))
            .ok_or_else(missing)?;
        let mut builder = RingBufferBuilder::new();
        builder
            .add(&map, move |data| {
                let result = FileWriteRecord::from_ne_bytes(data).and_then(|record| {
                    scope.accepts(record)?;
                    let mut queue = callback_records
                        .lock()
                        .map_err(|_| FileWriteError::Malformed)?;
                    if queue.len() >= FILE_WRITE_LIMIT {
                        return Err(FileWriteError::Malformed);
                    }
                    queue.push(record);
                    Ok(())
                });
                if result.is_err() {
                    callback_fatal.store(true, Ordering::Release);
                    return -libc::EINVAL;
                }
                0
            })
            .map_err(backend)?;
        let ring = builder.build().map_err(backend)?;
        // Configure the consumer before attaching the new observation point.
        let link = object
            .progs_mut()
            .find(|p| p.name() == OsStr::new("aegisx_file_write_return"))
            .ok_or_else(missing)?
            .attach()
            .map_err(backend)?;
        Ok(Self {
            object,
            _link: link,
            ring,
            records,
            fatal,
        })
    }

    pub fn consume(&mut self, maximum: usize) -> Result<Vec<FileWriteRecord>, FileWriteError> {
        if maximum == 0 || maximum > FILE_WRITE_LIMIT {
            return Err(FileWriteError::Backend(
                "batch limit must be 1..1024".into(),
            ));
        }
        if self.fatal.load(Ordering::Acquire) {
            return Err(FileWriteError::Malformed);
        }
        let returned = self.ring.consume_raw_n(maximum);
        if self.fatal.load(Ordering::Acquire) {
            return Err(FileWriteError::Malformed);
        }
        if returned < 0 {
            self.fatal.store(true, Ordering::Release);
            return Err(FileWriteError::Backend("ring consumption failed".into()));
        }
        let mut records = self.records.lock().map_err(|_| FileWriteError::Malformed)?;
        Ok(std::mem::take(&mut *records))
    }

    /// A live, non-atomic counter snapshot; do not infer cross-field equality.
    pub fn counters(&self) -> Result<FileWriteCounters, FileWriteError> {
        let map = self
            .object
            .maps()
            .find(|m| m.name() == OsStr::new("file_write_counters"))
            .ok_or_else(missing)?;
        let read = |key: u32| -> Result<u64, FileWriteError> {
            let bytes = map
                .lookup(&key.to_ne_bytes(), MapFlags::ANY)
                .map_err(backend)?
                .ok_or_else(missing)?;
            Ok(u64::from_ne_bytes(
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| FileWriteError::Malformed)?,
            ))
        };
        Ok(FileWriteCounters {
            selected: read(0)?,
            produced: read(1)?,
            ring_lost: read(2)?,
            read_errors: read(3)?,
            limit_suppressed: read(4)?,
        })
    }
}

impl FileWriteRecord {
    pub fn validate(self) -> Result<(), FileWriteError> {
        if !matches!(self.version, 1 | 2)
            || (self.version == 1 && self.filesystem_uuid != [0; 16])
            || self.filesystem_driver > 2
            || (self.version == 1 && self.filesystem_driver != 0)
            || self.identity_reserved != 0
            || self.reserved != 0
            || self.dev_major >= 1 << 12
            || self.dev_minor >= 1 << 20
            || self.file_type != 0o100000
            || self.tgid == 0
            || self.tgid > i32::MAX as u32
            || self.tid == 0
            || self.tid > i32::MAX as u32
            || self.leader_start_ns == 0
            || self.task_start_ns < self.leader_start_ns
            || self.observed_ns < self.task_start_ns
            || self.observed_ns > i64::MAX as u64
            || self.written_bytes == 0
            || self.written_bytes > i64::MAX as u64
            || self.inode == 0
            || self.filesystem_magic == 0
        {
            return Err(FileWriteError::Malformed);
        }
        Ok(())
    }

    pub fn from_ne_bytes(data: &[u8]) -> Result<Self, FileWriteError> {
        if !matches!(data.len(), 80 | 104) {
            return Err(FileWriteError::Malformed);
        }
        let u64_at = |i| u64::from_ne_bytes(data[i..i + 8].try_into().unwrap());
        let u32_at = |i| u32::from_ne_bytes(data[i..i + 4].try_into().unwrap());
        if !matches!((data.len(), u32_at(72)), (80, 1) | (104, 2)) {
            return Err(FileWriteError::Malformed);
        }
        let record = Self {
            observed_ns: u64_at(0),
            leader_start_ns: u64_at(8),
            task_start_ns: u64_at(16),
            written_bytes: u64_at(24),
            inode: u64_at(32),
            filesystem_magic: u64_at(40),
            tgid: u32_at(48),
            tid: u32_at(52),
            dev_major: u32_at(56),
            dev_minor: u32_at(60),
            inode_generation: u32_at(64),
            file_type: u32_at(68),
            version: u32_at(72),
            reserved: u32_at(76),
            filesystem_uuid: if data.len() == 104 {
                data[80..96].try_into().unwrap()
            } else {
                [0; 16]
            },
            filesystem_driver: if data.len() == 104 { u32_at(96) } else { 0 },
            identity_reserved: if data.len() == 104 { u32_at(100) } else { 0 },
        };
        record.validate()?;
        Ok(record)
    }
}
