use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};
use uuid::Uuid;

const POLICY_PATH: &str = "/etc/aegisx/persistence-collector.json";
const RATE_PATH: &str = "/run/aegisx-persistence/rate";
const RATE_MAGIC: &[u8; 8] = b"AXRATE01";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePolicy {
    version: u8,
    authorized_uid: u32,
}

#[derive(Debug, PartialEq)]
pub enum AccessFailure {
    InvalidPolicy,
    UnsafeFile,
    Busy,
    RateLimited,
    InvalidRateState,
    Io,
}

#[derive(Debug, PartialEq)]
pub struct CollectorPolicy {
    pub authorized_uid: u32,
}

impl CollectorPolicy {
    pub fn decode(bytes: &[u8]) -> Result<Self, AccessFailure> {
        if bytes.len() > 1024 {
            return Err(AccessFailure::InvalidPolicy);
        }
        let policy: WirePolicy =
            serde_json::from_slice(bytes).map_err(|_| AccessFailure::InvalidPolicy)?;
        if policy.version != 1 || policy.authorized_uid == 0 || policy.authorized_uid == u32::MAX {
            return Err(AccessFailure::InvalidPolicy);
        }
        Ok(Self {
            authorized_uid: policy.authorized_uid,
        })
    }

    pub fn load_fixed() -> Result<Self, AccessFailure> {
        load_policy_at(Path::new(POLICY_PATH), 0)
    }
}

fn load_policy_at(path: &Path, owner: u32) -> Result<CollectorPolicy, AccessFailure> {
    let mut file = trusted_file(path, owner, false)?;
    let before = stat_fd(file.as_raw_fd())?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(1025)
        .read_to_end(&mut bytes)
        .map_err(|_| AccessFailure::Io)?;
    if !crate::scanner::stable(&before, &stat_fd(file.as_raw_fd())?) {
        return Err(AccessFailure::UnsafeFile);
    }
    CollectorPolicy::decode(&bytes)
}

pub struct RateGuard {
    _file: File,
}

impl RateGuard {
    pub(crate) fn into_fd(self) -> OwnedFd {
        self._file.into()
    }
    pub fn acquire_fixed(boot: Uuid, now_ns: u64) -> Result<Self, AccessFailure> {
        acquire_at(Path::new(RATE_PATH), 0, boot, now_ns)
    }
}

fn acquire_at(
    path: &Path,
    owner: u32,
    boot: Uuid,
    now_ns: u64,
) -> Result<RateGuard, AccessFailure> {
    let mut file = trusted_file(path, owner, true)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                AccessFailure::Busy
            } else {
                AccessFailure::Io
            },
        );
    }
    let length = file.metadata().map_err(|_| AccessFailure::Io)?.len();
    if length != 0 && length != 64 {
        return Err(AccessFailure::InvalidRateState);
    }
    if length == 64 {
        let mut state = [0_u8; 64];
        file.read_exact(&mut state).map_err(|_| AccessFailure::Io)?;
        // Detect interrupted/corrupt writes before interpreting a changed boot ID.
        // This is a corruption guard, not authentication against a privileged writer.
        if &state[..8] != RATE_MAGIC || Sha256::digest(&state[..32])[..] != state[32..] {
            return Err(AccessFailure::InvalidRateState);
        }
        let previous_boot =
            Uuid::from_slice(&state[8..24]).map_err(|_| AccessFailure::InvalidRateState)?;
        let previous_ns = u64::from_be_bytes(
            state[24..32]
                .try_into()
                .map_err(|_| AccessFailure::InvalidRateState)?,
        );
        if previous_boot == boot {
            let elapsed = now_ns
                .checked_sub(previous_ns)
                .ok_or(AccessFailure::InvalidRateState)?;
            if elapsed < 30_000_000_000 {
                return Err(AccessFailure::RateLimited);
            }
        }
    }
    let mut state = [0_u8; 64];
    state[..8].copy_from_slice(RATE_MAGIC);
    state[8..24].copy_from_slice(boot.as_bytes());
    state[24..32].copy_from_slice(&now_ns.to_be_bytes());
    let checksum = Sha256::digest(&state[..32]);
    state[32..].copy_from_slice(&checksum);
    file.seek(SeekFrom::Start(0))
        .map_err(|_| AccessFailure::Io)?;
    file.write_all(&state).map_err(|_| AccessFailure::Io)?;
    file.sync_data().map_err(|_| AccessFailure::Io)?;
    Ok(RateGuard { _file: file })
}

fn stat_fd(fd: i32) -> Result<libc::stat, AccessFailure> {
    let mut value = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, value.as_mut_ptr()) } != 0 {
        return Err(AccessFailure::UnsafeFile);
    }
    Ok(unsafe { value.assume_init() })
}

fn trusted_file(path: &Path, owner: u32, writable: bool) -> Result<File, AccessFailure> {
    let parent = path.parent().ok_or(AccessFailure::UnsafeFile)?;
    let directory = crate::scanner::open_root(parent).map_err(|_| AccessFailure::UnsafeFile)?;
    let details = stat_fd(directory.as_raw_fd())?;
    if details.st_uid != owner || details.st_mode & 0o022 != 0 {
        return Err(AccessFailure::UnsafeFile);
    }
    let name = CString::new(
        path.file_name()
            .ok_or(AccessFailure::UnsafeFile)?
            .as_bytes(),
    )
    .map_err(|_| AccessFailure::UnsafeFile)?;
    let raw = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if raw < 0 {
        return Err(AccessFailure::UnsafeFile);
    }
    let pinned = unsafe { OwnedFd::from_raw_fd(raw) };
    let details = stat_fd(pinned.as_raw_fd())?;
    if details.st_mode & libc::S_IFMT != libc::S_IFREG
        || details.st_uid != owner
        || details.st_mode & 0o022 != 0
        || details.st_nlink != 1
    {
        return Err(AccessFailure::UnsafeFile);
    }
    let route = CString::new(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|_| AccessFailure::UnsafeFile)?;
    let raw = unsafe {
        libc::open(
            route.as_ptr(),
            libc::O_CLOEXEC
                | if writable {
                    libc::O_RDWR
                } else {
                    libc::O_RDONLY
                },
        )
    };
    if raw < 0 {
        return Err(AccessFailure::UnsafeFile);
    }
    let file = unsafe { File::from_raw_fd(raw) };
    if !crate::scanner::stable(&details, &stat_fd(file.as_raw_fd())?) {
        return Err(AccessFailure::UnsafeFile);
    }
    Ok(file)
}

#[cfg(test)]
mod tests;
