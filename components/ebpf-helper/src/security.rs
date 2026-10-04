use std::env;
use std::io;
use std::os::fd::RawFd;

use thiserror::Error;

const HELPER_FD_ENV: &str = "AEGISX_HELPER_FD";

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
    if variables.len() != 1 || variables[0].0 != HELPER_FD_ENV {
        return Err(SecurityError::InvalidEnvironment);
    }
    let raw = variables[0]
        .1
        .to_str()
        .ok_or(SecurityError::InvalidEnvironment)?;
    let fd: RawFd = raw.parse().map_err(|_| SecurityError::InvalidEnvironment)?;
    if fd < 3 {
        return Err(SecurityError::InvalidDescriptor);
    }
    validate_seqpacket(fd)?;
    Ok(fd)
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
