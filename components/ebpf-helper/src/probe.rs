use std::ffi::CStr;
use std::fs::File;
use thiserror::Error;

pub const MIN_RING_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_RING_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_RING_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeFacts {
    pub kernel_major: u32,
    pub kernel_minor: u32,
    pub architecture: String,
    pub little_endian: bool,
    pub btf_readable: bool,
    pub ring_buffer: bool,
    pub typed_tracepoints: bool,
    pub task_identity_fields: bool,
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum UnsupportedReason {
    #[error("kernel is older than 5.8")]
    KernelTooOld,
    #[error("architecture has no AegisX helper artifact")]
    Architecture,
    #[error("architecture is not little-endian")]
    Endian,
    #[error("kernel BTF is unavailable")]
    KernelBtf,
    #[error("BPF ring buffer is unavailable")]
    RingBuffer,
    #[error("required typed tracepoints are unavailable")]
    TypedTracepoints,
    #[error("required task identity fields are unavailable")]
    TaskIdentityFields,
}

pub fn evaluate_support(facts: &ProbeFacts) -> Result<(), UnsupportedReason> {
    if (facts.kernel_major, facts.kernel_minor) < (5, 8) {
        return Err(UnsupportedReason::KernelTooOld);
    }
    if !matches!(facts.architecture.as_str(), "x86_64" | "aarch64") {
        return Err(UnsupportedReason::Architecture);
    }
    if !facts.little_endian {
        return Err(UnsupportedReason::Endian);
    }
    if !facts.btf_readable {
        return Err(UnsupportedReason::KernelBtf);
    }
    if !facts.ring_buffer {
        return Err(UnsupportedReason::RingBuffer);
    }
    if !facts.typed_tracepoints {
        return Err(UnsupportedReason::TypedTracepoints);
    }
    if !facts.task_identity_fields {
        return Err(UnsupportedReason::TaskIdentityFields);
    }
    Ok(())
}

pub fn current_static_support() -> Result<(), UnsupportedReason> {
    let mut information = std::mem::MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: uname initializes the complete utsname structure on success.
    if unsafe { libc::uname(information.as_mut_ptr()) } != 0 {
        return Err(UnsupportedReason::KernelTooOld);
    }
    // SAFETY: uname succeeded, so the structure is initialized and release is NUL terminated.
    let information = unsafe { information.assume_init() };
    let release = unsafe { CStr::from_ptr(information.release.as_ptr()) }.to_string_lossy();
    let (kernel_major, kernel_minor) =
        parse_kernel_release(&release).ok_or(UnsupportedReason::KernelTooOld)?;
    evaluate_support(&ProbeFacts {
        kernel_major,
        kernel_minor,
        architecture: std::env::consts::ARCH.to_owned(),
        little_endian: cfg!(target_endian = "little"),
        btf_readable: File::open("/sys/kernel/btf/vmlinux").is_ok(),
        // These three properties are proven by map creation, CO-RE relocation, and attach.
        ring_buffer: true,
        typed_tracepoints: true,
        task_identity_fields: true,
    })
}

pub fn parse_kernel_release(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
#[error("ring size must be a power of two from 1 MiB through 64 MiB")]
pub struct InvalidRingSize;

pub fn validate_ring_size(value: u64) -> Result<u64, InvalidRingSize> {
    if !(MIN_RING_BYTES..=MAX_RING_BYTES).contains(&value) || !value.is_power_of_two() {
        return Err(InvalidRingSize);
    }
    Ok(value)
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfLifecycleRecord {
    pub event_boottime_ns: u64,
    pub process_start_boottime_ns: u64,
    pub kind: u32,
    pub pid: u32,
    pub tgid: u32,
    pub parent_tgid: u32,
    pub uid: u32,
    pub exit_code: i32,
    pub signal: i32,
    pub reserved: u32,
    pub comm: [u8; 16],
    pub executable: [u8; 256],
    pub cmdline_len: u32,
    pub cmdline: [u8; 256],
}

impl Default for BpfLifecycleRecord {
    fn default() -> Self {
        Self {
            event_boottime_ns: 0,
            process_start_boottime_ns: 0,
            kind: 0,
            pid: 0,
            tgid: 0,
            parent_tgid: 0,
            uid: 0,
            exit_code: 0,
            signal: 0,
            reserved: 0,
            comm: [0; 16],
            executable: [0; 256],
            cmdline_len: 0,
            cmdline: [0; 256],
        }
    }
}

impl BpfLifecycleRecord {
    pub fn from_ne_bytes(data: &[u8]) -> Result<Self, InvalidRecord> {
        if data.len() != std::mem::size_of::<Self>() {
            return Err(InvalidRecord);
        }
        let u64_at = |offset: usize| {
            u64::from_ne_bytes(data[offset..offset + 8].try_into().expect("fixed slice"))
        };
        let u32_at = |offset: usize| {
            u32::from_ne_bytes(data[offset..offset + 4].try_into().expect("fixed slice"))
        };
        let mut comm = [0_u8; 16];
        comm.copy_from_slice(&data[48..64]);
        let mut executable = [0_u8; 256];
        executable.copy_from_slice(&data[64..320]);
        let mut cmdline = [0_u8; 256];
        cmdline.copy_from_slice(&data[324..580]);
        let record = Self {
            event_boottime_ns: u64_at(0),
            process_start_boottime_ns: u64_at(8),
            kind: u32_at(16),
            pid: u32_at(20),
            tgid: u32_at(24),
            parent_tgid: u32_at(28),
            uid: u32_at(32),
            exit_code: i32::from_ne_bytes(data[36..40].try_into().expect("fixed slice")),
            signal: i32::from_ne_bytes(data[40..44].try_into().expect("fixed slice")),
            reserved: u32_at(44),
            comm,
            executable,
            cmdline_len: u32_at(320),
            cmdline,
        };
        if !matches!(record.kind, 1..=3)
            || record.pid == 0
            || record.pid != record.tgid
            || record.event_boottime_ns < record.process_start_boottime_ns
            || record.reserved != 0
        {
            return Err(InvalidRecord);
        }
        Ok(record)
    }
}

#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
#[error("BPF lifecycle record is malformed")]
pub struct InvalidRecord;

const _: () = assert!(std::mem::size_of::<BpfLifecycleRecord>() == 584);
const _: () = assert!(std::mem::align_of::<BpfLifecycleRecord>() == 8);
