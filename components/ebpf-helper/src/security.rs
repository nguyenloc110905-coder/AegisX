use std::env;
use std::io;
use std::os::fd::RawFd;

use thiserror::Error;

const HELPER_FD_ENV: &str = "AEGISX_HELPER_FD";
const RING_BYTES_ENV: &str = "AEGISX_EBPF_RING_BYTES";
const HEARTBEAT_SECONDS_ENV: &str = "AEGISX_EBPF_HEARTBEAT_SECONDS";
const CREDENTIALS_ENV: &str = "AEGISX_EBPF_CREDENTIALS";
const PROVENANCE_ENV: &str = "AEGISX_EBPF_EXEC_PROVENANCE";

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("helper environment is invalid")]
    InvalidEnvironment,
    #[error("helper descriptor is invalid")]
    InvalidDescriptor,
    #[error("helper hardening failed")]
    HardeningFailed,
}

pub fn inherited_socket_fd() -> Result<RawFd, SecurityError> {
    let variables: Vec<_> = env::vars_os().collect();
    if variables.iter().any(|(name, _)| {
        name != HELPER_FD_ENV
            && name != RING_BYTES_ENV
            && name != HEARTBEAT_SECONDS_ENV
            && name != CREDENTIALS_ENV
            && name != PROVENANCE_ENV
    }) {
        return Err(SecurityError::InvalidEnvironment);
    }
    let raw_value = env::var_os(HELPER_FD_ENV).ok_or(SecurityError::InvalidEnvironment)?;
    let raw = raw_value
        .to_str()
        .ok_or(SecurityError::InvalidEnvironment)?;
    let fd: RawFd = raw.parse().map_err(|_| SecurityError::InvalidEnvironment)?;
    if fd < 3 {
        return Err(SecurityError::InvalidDescriptor);
    }
    validate_seqpacket(fd)?;
    Ok(fd)
}

pub fn credentials_requested() -> Result<bool, SecurityError> {
    match env::var_os(CREDENTIALS_ENV) {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        Some(_) => Err(SecurityError::InvalidEnvironment),
    }
}

pub fn provenance_requested() -> Result<bool, SecurityError> {
    match env::var_os(PROVENANCE_ENV) {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        Some(_) => Err(SecurityError::InvalidEnvironment),
    }
}

pub fn configured_ring_bytes(default: u64) -> Result<u64, SecurityError> {
    parse_optional(RING_BYTES_ENV, default)
}

pub fn configured_heartbeat_seconds(default: f64) -> Result<f64, SecurityError> {
    let value = parse_optional(HEARTBEAT_SECONDS_ENV, default)?;
    if !(1.0..=30.0).contains(&value) || !value.is_finite() {
        return Err(SecurityError::InvalidEnvironment);
    }
    Ok(value)
}

fn parse_optional<T>(name: &str, default: T) -> Result<T, SecurityError>
where
    T: std::str::FromStr,
{
    match env::var_os(name) {
        Some(raw) => raw
            .to_str()
            .ok_or(SecurityError::InvalidEnvironment)?
            .parse()
            .map_err(|_| SecurityError::InvalidEnvironment),
        None => Ok(default),
    }
}

fn validate_seqpacket(fd: RawFd) -> Result<(), SecurityError> {
    let mut socket_type: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `socket_type` and `length` are valid writable pointers for getsockopt.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut socket_type).cast(),
            &raw mut length,
        )
    };
    if result != 0 || socket_type != libc::SOCK_SEQPACKET {
        return Err(SecurityError::InvalidDescriptor);
    }
    Ok(())
}

fn set_limit(resource: libc::__rlimit_resource_t, current: u64, maximum: u64) -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: current,
        rlim_max: maximum,
    };
    // SAFETY: `limit` points to an initialized rlimit value for this process.
    if unsafe { libc::setrlimit(resource, &raw const limit) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn harden_after_initialization() -> Result<(), SecurityError> {
    set_limit(libc::RLIMIT_CORE, 0, 0).map_err(|_| SecurityError::HardeningFailed)?;
    set_limit(libc::RLIMIT_FSIZE, 0, 0).map_err(|_| SecurityError::HardeningFailed)?;
    set_limit(libc::RLIMIT_NOFILE, 32, 32).map_err(|_| SecurityError::HardeningFailed)?;
    // SAFETY: prctl with PR_SET_NO_NEW_PRIVS takes the documented scalar arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(SecurityError::HardeningFailed);
    }
    Ok(())
}

#[repr(C)]
struct CapabilityHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapabilityData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

pub fn drop_process_capabilities() -> Result<(), SecurityError> {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

    let header = CapabilityHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapabilityData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: capset receives the documented v3 header and two initialized data words.
    if unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) } != 0 {
        return Err(SecurityError::HardeningFailed);
    }
    // SAFETY: this prctl operation clears, rather than grants, ambient capabilities.
    let ambient = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    if ambient != 0 {
        return Err(SecurityError::HardeningFailed);
    }
    Ok(())
}
