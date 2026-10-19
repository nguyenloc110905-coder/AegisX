use crate::types::*;
use chrono::{SecondsFormat, Utc};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString},
    fs::File,
    io::Read,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::ffi::OsStrExt,
    path::{Component, Path},
    time::{Duration, Instant},
};
use unicode_general_category::{GeneralCategory, get_general_category};
use uuid::Uuid;

#[cfg(test)]
mod tests;

struct Budget {
    started: Instant,
    enumerated: usize,
    read_bytes: usize,
}

impl Budget {
    #[cfg(test)]
    fn new() -> Self {
        Self {
            started: Instant::now(),
            enumerated: 0,
            read_bytes: 0,
        }
    }
    fn check(&self) -> Result<(), ScanFailure> {
        if self.started.elapsed() > Duration::from_secs(5) {
            return Err(ScanFailure::ScanTimeout);
        }
        if self.enumerated > MAX_ENTRIES || self.read_bytes > MAX_READ_BYTES {
            return Err(ScanFailure::LimitExceeded);
        }
        Ok(())
    }
}

fn io_failure() -> ScanFailure {
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ENOENT) => ScanFailure::MissingRoot,
        Some(libc::ELOOP | libc::ENOTDIR) => ScanFailure::UnsafeEntry,
        _ => ScanFailure::Unreadable,
    }
}

fn name_bytes(bytes: &[u8]) -> Result<CString, ScanFailure> {
    CString::new(bytes).map_err(|_| ScanFailure::InvalidEncoding)
}

fn open_at(fd: RawFd, name: &CStr, directory: bool) -> Result<OwnedFd, ScanFailure> {
    let flags = libc::O_RDONLY
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | if directory { libc::O_DIRECTORY } else { 0 };
    // SAFETY: borrowed name is NUL terminated; returned descriptor is owned once.
    let raw = unsafe { libc::openat(fd, name.as_ptr(), flags) };
    if raw < 0 {
        return Err(io_failure());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

pub(crate) fn open_root(path: &Path) -> Result<OwnedFd, ScanFailure> {
    if !path.is_absolute() {
        return Err(ScanFailure::UnsafeEntry);
    }
    let mut fd = open_at(libc::AT_FDCWD, c"/", true)?;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                fd = open_at(fd.as_raw_fd(), &name_bytes(name.as_bytes())?, true)?;
            }
            _ => return Err(ScanFailure::UnsafeEntry),
        }
    }
    Ok(fd)
}

fn stat_fd(fd: RawFd) -> Result<libc::stat, ScanFailure> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(io_failure());
    }
    Ok(unsafe { stat.assume_init() })
}

fn stat_at(fd: RawFd, name: &CStr) -> Result<libc::stat, ScanFailure> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            fd,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(ScanFailure::ScanRace);
    }
    Ok(unsafe { stat.assume_init() })
}

pub(crate) fn stable(a: &libc::stat, b: &libc::stat) -> bool {
    a.st_dev == b.st_dev
        && a.st_ino == b.st_ino
        && a.st_mode == b.st_mode
        && a.st_uid == b.st_uid
        && a.st_gid == b.st_gid
        && a.st_size == b.st_size
        && a.st_mtime == b.st_mtime
        && a.st_mtime_nsec == b.st_mtime_nsec
        && a.st_ctime == b.st_ctime
        && a.st_ctime_nsec == b.st_ctime_nsec
}

fn open_verified_regular(
    fd: RawFd,
    name: &CStr,
    before: &libc::stat,
) -> Result<OwnedFd, ScanFailure> {
    // Pin a path-only inode before any readable open. An entry changed into a
    // FIFO/device is rejected without invoking its open operation.
    let raw = unsafe {
        libc::openat(
            fd,
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(ScanFailure::ScanRace);
    }
    let pinned = unsafe { OwnedFd::from_raw_fd(raw) };
    let observed = stat_fd(pinned.as_raw_fd())?;
    if observed.st_mode & libc::S_IFMT != libc::S_IFREG || !stable(before, &observed) {
        return Err(ScanFailure::ScanRace);
    }
    // Only an owned, validated descriptor number is used, never a caller path.
    // The deployed sandbox must support this self-FD route without exposing
    // host process data; missing access fails closed instead of unsafe reopen.
    let own_descriptor = CString::new(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|_| ScanFailure::InternalError)?;
    let raw = unsafe { libc::open(own_descriptor.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(ScanFailure::Unreadable);
    }
    let opened = unsafe { OwnedFd::from_raw_fd(raw) };
    if !stable(before, &stat_fd(opened.as_raw_fd())?) {
        return Err(ScanFailure::ScanRace);
    }
    Ok(opened)
}

struct Directory(*mut libc::DIR);
impl Drop for Directory {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}

fn names(fd: RawFd, budget: &mut Budget) -> Result<Vec<String>, ScanFailure> {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(io_failure());
    }
    let dir = unsafe { libc::fdopendir(duplicate) };
    if dir.is_null() {
        unsafe {
            libc::close(duplicate);
        }
        return Err(io_failure());
    }
    let dir = Directory(dir);
    let mut result = Vec::new();
    loop {
        budget.check()?;
        unsafe {
            *libc::__errno_location() = 0;
        }
        let next = unsafe { libc::readdir(dir.0) };
        if next.is_null() {
            if unsafe { *libc::__errno_location() } != 0 {
                return Err(io_failure());
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*next).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        budget.enumerated += 1;
        budget.check()?;
        let text = std::str::from_utf8(name).map_err(|_| ScanFailure::InvalidEncoding)?;
        if text.chars().any(|c| {
            matches!(
                get_general_category(c),
                GeneralCategory::Control
                    | GeneralCategory::Format
                    | GeneralCategory::Surrogate
                    | GeneralCategory::PrivateUse
                    | GeneralCategory::Unassigned
            )
        }) {
            return Err(ScanFailure::InvalidEncoding);
        }
        result.push(text.to_owned());
    }
    result.sort();
    Ok(result)
}

fn entry(
    fd: RawFd,
    name: &CStr,
    allow_link: bool,
    budget: &mut Budget,
) -> Result<Fingerprint, ScanFailure> {
    budget.check()?;
    let before = stat_at(fd, name)?;
    let kind = before.st_mode & libc::S_IFMT;
    let (bytes, fingerprint_kind) = if kind == libc::S_IFLNK && allow_link {
        let mut buffer = vec![0u8; 4097];
        let count = unsafe {
            libc::readlinkat(fd, name.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len())
        };
        if count < 0 {
            return Err(ScanFailure::ScanRace);
        }
        if count as usize > 4096 {
            return Err(ScanFailure::LimitExceeded);
        }
        buffer.truncate(count as usize);
        (buffer, "symlink")
    } else if kind == libc::S_IFREG {
        if before.st_size < 0
            || before.st_size as usize > MAX_FILE_BYTES
            || budget.read_bytes + before.st_size as usize > MAX_READ_BYTES
        {
            return Err(ScanFailure::LimitExceeded);
        }
        let opened = open_verified_regular(fd, name, &before)?;
        let mut file = File::from(opened);
        let mut buffer = Vec::new();
        (&mut file)
            .take((MAX_FILE_BYTES + 1) as u64)
            .read_to_end(&mut buffer)
            .map_err(|_| ScanFailure::Unreadable)?;
        if buffer.len() > MAX_FILE_BYTES {
            return Err(ScanFailure::LimitExceeded);
        }
        if buffer.len() as i64 != before.st_size || !stable(&before, &stat_fd(file.as_raw_fd())?) {
            return Err(ScanFailure::ScanRace);
        }
        (buffer, "regular")
    } else {
        return Err(ScanFailure::UnsafeEntry);
    };
    budget.read_bytes += bytes.len();
    budget.check()?;
    if !stable(&before, &stat_at(fd, name)?) {
        return Err(ScanFailure::ScanRace);
    }
    Ok(Fingerprint {
        kind: fingerprint_kind,
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        mode: (kind == libc::S_IFREG).then_some(before.st_mode & 0o7777),
        uid: (kind == libc::S_IFREG).then_some(before.st_uid),
        gid: (kind == libc::S_IFREG).then_some(before.st_gid),
        size_bytes: (kind == libc::S_IFREG).then_some(bytes.len() as u64),
    })
}

fn scan_directory(
    root: &Path,
    systemd: bool,
    budget: &mut Budget,
) -> Result<BTreeMap<String, Fingerprint>, ScanFailure> {
    budget.check()?;
    let fd = open_root(root)?;
    let before = stat_fd(fd.as_raw_fd())?;
    let mut entries = BTreeMap::new();
    for name in names(fd.as_raw_fd(), budget)? {
        let dropin = name.ends_with(".service.d") || name.ends_with(".timer.d");
        let dependency = name.ends_with(".wants") || name.ends_with(".requires");
        let raw_name = name_bytes(name.as_bytes())?;
        if systemd && (dropin || dependency) {
            let child = open_at(fd.as_raw_fd(), &raw_name, true)?;
            let child_before = stat_fd(child.as_raw_fd())?;
            for basename in names(child.as_raw_fd(), budget)? {
                if dropin && !basename.ends_with(".conf") {
                    continue;
                }
                let path = format!("{name}/{basename}");
                if path.len() > 4096 {
                    return Err(ScanFailure::LimitExceeded);
                }
                let item = entry(
                    child.as_raw_fd(),
                    &name_bytes(basename.as_bytes())?,
                    true,
                    budget,
                )?;
                entries.insert(path, item);
            }
            if !stable(&child_before, &stat_fd(child.as_raw_fd())?)
                || !stable(&child_before, &stat_at(fd.as_raw_fd(), &raw_name)?)
            {
                return Err(ScanFailure::ScanRace);
            }
        } else if !systemd || name.ends_with(".service") || name.ends_with(".timer") {
            entries.insert(name, entry(fd.as_raw_fd(), &raw_name, systemd, budget)?);
        }
    }
    if !stable(&before, &stat_fd(fd.as_raw_fd())?)
        || !stable(&before, &stat_fd(open_root(root)?.as_raw_fd())?)
    {
        return Err(ScanFailure::ScanRace);
    }
    budget.check()?;
    Ok(entries)
}

fn scan_crontab(budget: &mut Budget) -> Result<BTreeMap<String, Fingerprint>, ScanFailure> {
    scan_single_file(Path::new("/etc"), c"crontab", budget)
}

fn scan_single_file(
    root: &Path,
    name: &CStr,
    budget: &mut Budget,
) -> Result<BTreeMap<String, Fingerprint>, ScanFailure> {
    budget.enumerated += 1;
    budget.check()?;
    let fd = open_root(root)?;
    if stat_at(fd.as_raw_fd(), name).is_err() {
        return Err(io_failure());
    }
    let key = name
        .to_str()
        .map_err(|_| ScanFailure::InvalidEncoding)?
        .to_owned();
    Ok(BTreeMap::from([(
        key,
        entry(fd.as_raw_fd(), name, false, budget)?,
    )]))
}

pub(crate) fn enforce_response_deadline(scope: &mut ScopeSnapshot) {
    if scope.complete
        && scope
            .ended_monotonic_ns
            .checked_sub(scope.started_monotonic_ns)
            .is_none_or(|duration| duration > 5_000_000_000)
    {
        scope.entries.clear();
        scope.complete = false;
        scope.failure_category = Some(ScanFailure::ScanTimeout);
    }
}

fn boottime() -> Result<u64, ScanFailure> {
    let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, time.as_mut_ptr()) } != 0 {
        return Err(ScanFailure::InternalError);
    }
    let time = unsafe { time.assume_init() };
    Ok(time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64)
}

pub fn scan_fixed_scopes() -> Result<SnapshotResponse, ScanFailure> {
    scan_fixed_scopes_since(
        Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true),
        boottime()?,
        Instant::now(),
    )
}

pub(crate) fn scan_fixed_scopes_since(
    started_at: String,
    started_monotonic_ns: u64,
    started: Instant,
) -> Result<SnapshotResponse, ScanFailure> {
    let boot_id = Uuid::parse_str(
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|_| ScanFailure::Unreadable)?
            .trim(),
    )
    .map_err(|_| ScanFailure::InvalidEncoding)?;
    let scan_id = Uuid::new_v4();
    let mut budget = Budget {
        started,
        enumerated: 0,
        read_bytes: 0,
    };
    let scanned = [
        (
            "systemd_system",
            "systemd",
            scan_directory(Path::new("/etc/systemd/system"), true, &mut budget),
        ),
        ("cron_system_file", "cron", scan_crontab(&mut budget)),
        (
            "cron_system_directory",
            "cron",
            scan_directory(Path::new("/etc/cron.d"), false, &mut budget),
        ),
    ];
    let ended_at = Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true);
    let ended_monotonic_ns = boottime()?;
    let scopes = scanned
        .into_iter()
        .map(|(id, family, result)| {
            let (entries, error) = match result {
                Ok(entries) => (entries, None),
                Err(error) => (BTreeMap::new(), Some(error)),
            };
            let mut snapshot = ScopeSnapshot {
                scope_id: id,
                root_id: id,
                family,
                boot_id,
                scan_id,
                started_at: started_at.clone(),
                ended_at: ended_at.clone(),
                started_monotonic_ns,
                ended_monotonic_ns,
                collector_policy_version: 1,
                complete: error.is_none(),
                failure_category: error,
                entries,
            };
            enforce_response_deadline(&mut snapshot);
            snapshot
        })
        .collect();
    Ok(SnapshotResponse {
        protocol_version: 1,
        helper_version: env!("CARGO_PKG_VERSION"),
        session_id: Uuid::new_v4(),
        scopes,
    })
}

#[cfg(test)]
fn scan_test(root: &Path, systemd: bool) -> Result<BTreeMap<String, Fingerprint>, ScanFailure> {
    scan_directory(root, systemd, &mut Budget::new())
}
