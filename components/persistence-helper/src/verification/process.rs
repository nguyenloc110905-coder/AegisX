//! Pinned, bounded kernel metadata. Never follows an observed FD or reads memory.
use super::VerifyError;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{Read, Seek},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
};

pub(crate) fn open_at(fd: i32, name: &CStr, flags: i32) -> Result<OwnedFd, VerifyError> {
    let raw = unsafe { libc::openat(fd, name.as_ptr(), flags | libc::O_CLOEXEC) };
    if raw < 0 {
        Err(VerifyError("METADATA_UNAVAILABLE"))
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}
fn filesystem(fd: i32, expected: libc::c_long) -> Result<(), VerifyError> {
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(fd, &mut info) } != 0 || info.f_type != expected {
        return Err(VerifyError("UNTRUSTED_METADATA_FILESYSTEM"));
    }
    Ok(())
}
pub(crate) fn metadata(fd: i32) -> Result<libc::stat, VerifyError> {
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut info) } != 0 {
        return Err(VerifyError("METADATA_UNAVAILABLE"));
    }
    Ok(info)
}
fn same_inode(left: &libc::stat, right: &libc::stat) -> bool {
    left.st_dev == right.st_dev && left.st_ino == right.st_ino && left.st_mode == right.st_mode
}

pub(crate) fn read_at(fd: i32, name: &CStr, maximum: usize) -> Result<String, VerifyError> {
    let raw = open_at(
        fd,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
    )?;
    if metadata(raw.as_raw_fd())?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(VerifyError("INVALID_METADATA_TYPE"));
    }
    let mut bytes = Vec::new();
    File::from(raw)
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| VerifyError("METADATA_UNAVAILABLE"))?;
    if bytes.is_empty() || bytes.len() > maximum || bytes.contains(&0) {
        return Err(VerifyError("METADATA_BOUND"));
    }
    String::from_utf8(bytes).map_err(|_| VerifyError("INVALID_METADATA_ENCODING"))
}
pub(crate) fn link_at(fd: i32, name: &CStr) -> Result<String, VerifyError> {
    let mut bytes = [0_u8; 4097];
    let length =
        unsafe { libc::readlinkat(fd, name.as_ptr(), bytes.as_mut_ptr().cast(), bytes.len()) };
    if length <= 0 || length > 4096 {
        return Err(VerifyError("INVALID_METADATA_LINK"));
    }
    String::from_utf8(bytes[..length as usize].to_vec())
        .map_err(|_| VerifyError("INVALID_METADATA_LINK"))
}
struct Directory(*mut libc::DIR);
impl Drop for Directory {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}
pub(crate) fn names(fd: OwnedFd, maximum: usize) -> Result<Vec<String>, VerifyError> {
    let raw = fd.into_raw_fd();
    let pointer = unsafe { libc::fdopendir(raw) };
    if pointer.is_null() {
        unsafe {
            libc::close(raw);
        }
        return Err(VerifyError("DIRECTORY_UNAVAILABLE"));
    }
    let dir = Directory(pointer);
    let mut result = Vec::new();
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let entry = unsafe { libc::readdir(dir.0) };
        if entry.is_null() {
            if std::io::Error::last_os_error().raw_os_error() != Some(0) {
                return Err(VerifyError("DIRECTORY_UNAVAILABLE"));
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
            .to_str()
            .map_err(|_| VerifyError("INVALID_METADATA_ENCODING"))?;
        if name == "." || name == ".." {
            continue;
        }
        if result.len() >= maximum {
            return Err(VerifyError("DIRECTORY_BOUND"));
        }
        result.push(name.to_owned());
    }
    result.sort();
    Ok(result)
}

pub(crate) struct ProcRoot(OwnedFd);
pub(crate) struct HostNamespaces {
    _pins: Vec<OwnedFd>,
    pub(crate) links: Vec<(String, String)>,
}
pub(crate) fn host_namespaces() -> Result<HostNamespaces, VerifyError> {
    let root = ProcRoot::open()?;
    let mut pins = Vec::new();
    let mut links = Vec::new();
    for name in ["user", "pid", "mnt", "net"] {
        let path = CString::new(format!("1/ns/{name}")).unwrap();
        let fd = open_at(root.0.as_raw_fd(), &path, libc::O_RDONLY)?;
        filesystem(fd.as_raw_fd(), 0x6e736673)?;
        let link = link_at(root.0.as_raw_fd(), &path)?;
        if link != format!("{name}:[{}]", metadata(fd.as_raw_fd())?.st_ino) {
            return Err(VerifyError("HOST_NAMESPACE_CHANGED"));
        }
        pins.push(fd);
        links.push((name.to_owned(), link));
    }
    Ok(HostNamespaces { _pins: pins, links })
}
impl ProcRoot {
    pub(crate) fn open() -> Result<Self, VerifyError> {
        let fd = open_at(
            libc::AT_FDCWD,
            c"/proc",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        filesystem(fd.as_raw_fd(), 0x9fa0)?;
        Ok(Self(fd))
    }
}
fn identity(raw: &str) -> Result<(u32, u32, u64), VerifyError> {
    let (prefix, tail) = raw
        .rsplit_once(") ")
        .ok_or(VerifyError("INVALID_PROCESS_IDENTITY"))?;
    let (pid, _) = prefix
        .split_once(" (")
        .ok_or(VerifyError("INVALID_PROCESS_IDENTITY"))?;
    let parts: Vec<_> = tail.split_whitespace().collect();
    if parts.len() < 20 || !matches!(parts[0], "R" | "S" | "D" | "T" | "t" | "I" | "W") {
        return Err(VerifyError("INVALID_PROCESS_IDENTITY"));
    }
    let pid = pid
        .parse::<u32>()
        .map_err(|_| VerifyError("INVALID_PROCESS_IDENTITY"))?;
    let parent = parts[1]
        .parse::<u32>()
        .map_err(|_| VerifyError("INVALID_PROCESS_IDENTITY"))?;
    let start = parts[19]
        .parse::<u64>()
        .map_err(|_| VerifyError("INVALID_PROCESS_IDENTITY"))?;
    if pid == 0 || pid > i32::MAX as u32 || start == 0 {
        return Err(VerifyError("INVALID_PROCESS_IDENTITY"));
    }
    Ok((pid, parent, start))
}

#[derive(Clone, Serialize)]
pub(crate) struct KernelSample {
    pub(crate) stat: String,
    status: String,
    cgroup: String,
    namespaces: Vec<(String, String)>,
    fd_targets: Vec<(u32, String)>,
    fdinfo: String,
}
pub(crate) struct PinnedProcess {
    pid: u32,
    pidfd: OwnedFd,
    directory: OwnedFd,
    _namespaces: Vec<OwnedFd>,
    pub(crate) before: KernelSample,
    pub(crate) after: KernelSample,
}
fn check_profile(sample: &KernelSample, scanner: bool) -> Result<(), VerifyError> {
    let required = [
        "Pid",
        "PPid",
        "Uid",
        "NSpid",
        "Threads",
        "CapInh",
        "CapPrm",
        "CapEff",
        "CapBnd",
        "CapAmb",
        "NoNewPrivs",
        "Seccomp",
    ];
    let mut fields = std::collections::BTreeMap::new();
    for line in sample.status.lines() {
        if let Some((name, value)) = line.split_once(':')
            && required.contains(&name)
            && fields.insert(name, value.trim()).is_some()
        {
            return Err(VerifyError("DUPLICATE_PROCESS_FIELD"));
        }
    }
    if fields.len() != required.len() {
        return Err(VerifyError("INCOMPLETE_PROCESS_PROFILE"));
    }
    let (pid, parent, _) = identity(&sample.stat)?;
    let expected_pid = if scanner {
        vec![pid.to_string(), "1".into()]
    } else {
        vec![pid.to_string()]
    };
    if fields["Pid"] != pid.to_string()
        || fields["PPid"] != parent.to_string()
        || fields["Uid"].split_whitespace().collect::<Vec<_>>() != ["0", "0", "0", "0"]
        || fields["NSpid"].split_whitespace().collect::<Vec<_>>() != expected_pid
        || fields["Threads"] != "1"
        || fields["NoNewPrivs"] != "1"
        || fields["Seccomp"] != "2"
    {
        return Err(VerifyError("PROCESS_PROFILE_MISMATCH"));
    }
    for name in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let expected = if scanner && matches!(name, "CapPrm" | "CapEff" | "CapBnd") {
            "0000000000000004"
        } else {
            "0000000000000000"
        };
        if fields[name] != expected {
            return Err(VerifyError("PROCESS_CAPABILITY_MISMATCH"));
        }
    }
    if sample.fd_targets.len() != 1 || sample.fd_targets[0].0 != 3 {
        return Err(VerifyError("OUTSIDE_TARGET_DESCRIPTOR"));
    }
    let mut info = std::collections::BTreeMap::new();
    for line in sample.fdinfo.lines() {
        if let Some((name, value)) = line.split_once(':')
            && ["flags", "mnt_id", "ino"].contains(&name)
            && info.insert(name, value.trim()).is_some()
        {
            return Err(VerifyError("DUPLICATE_DESCRIPTOR_FIELD"));
        }
    }
    if info.len() != 3 {
        return Err(VerifyError("INCOMPLETE_DESCRIPTOR_PROFILE"));
    }
    let flags = u64::from_str_radix(info["flags"], 8)
        .map_err(|_| VerifyError("INVALID_DESCRIPTOR_FLAGS"))?;
    let inode = info["ino"]
        .parse::<u64>()
        .map_err(|_| VerifyError("INVALID_DESCRIPTOR_IDENTITY"))?;
    let mount = info["mnt_id"]
        .parse::<u64>()
        .map_err(|_| VerifyError("INVALID_DESCRIPTOR_IDENTITY"))?;
    if inode == 0
        || mount == 0
        || flags & libc::O_CLOEXEC as u64 == 0
        || flags & libc::O_ACCMODE as u64 != libc::O_RDWR as u64
        || flags & libc::O_PATH as u64 != 0
    {
        return Err(VerifyError("UNSAFE_TARGET_DESCRIPTOR"));
    }
    if sample.fd_targets[0].1
        != if scanner {
            format!("socket:[{inode}]")
        } else {
            "/run/aegisx-persistence/rate".into()
        }
    {
        return Err(VerifyError("WRONG_TARGET_DESCRIPTOR"));
    }
    Ok(())
}
impl PinnedProcess {
    pub(crate) fn request_cutoff(&self, ticks_per_second: u64) -> Result<u64, VerifyError> {
        // Kernel start ticks round down: conservative relative to the later read timer.
        let ticks = identity(&self.before.stat)?.2;
        let nanos = u128::from(ticks)
            .checked_mul(1_000_000_000)
            .and_then(|n| n.checked_div(u128::from(ticks_per_second)))
            .and_then(|n| n.checked_add(2_000_000_000))
            .and_then(|n| u64::try_from(n).ok())
            .ok_or(VerifyError("PROCESS_CLOCK_UNAVAILABLE"))?;
        Ok(nanos)
    }
    pub(crate) fn alive(&self) -> Result<bool, VerifyError> {
        let mut state = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut state, 1, 0) };
        if result < 0 {
            return Err(VerifyError("PROCESS_LIFETIME_UNAVAILABLE"));
        }
        Ok(result == 0)
    }
    fn require_alive(&self) -> Result<(), VerifyError> {
        if self.alive()? {
            Ok(())
        } else {
            Err(VerifyError("SELECTED_PROCESS_EXITED"))
        }
    }

    fn sample(directory: i32) -> Result<KernelSample, VerifyError> {
        let descriptors = || -> Result<Vec<String>, VerifyError> {
            names(
                open_at(
                    directory,
                    c"fd",
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                )?,
                2,
            )
        };
        if descriptors()? != ["3"] {
            return Err(VerifyError("OUTSIDE_TARGET_DESCRIPTOR"));
        }
        let stat = read_at(directory, c"stat", 65536)?;
        identity(&stat)?;
        let status = read_at(directory, c"status", 65536)?;
        let cgroup = read_at(directory, c"cgroup", 65536)?;
        let mut namespaces = Vec::new();
        for kind in ["user", "pid", "mnt", "net"] {
            namespaces.push((
                kind.into(),
                link_at(directory, &CString::new(format!("ns/{kind}")).unwrap())?,
            ));
        }
        let target = link_at(directory, c"fd/3")?;
        let fdinfo = read_at(directory, c"fdinfo/3", 65536)?;
        if descriptors()? != ["3"] {
            return Err(VerifyError("OUTSIDE_TARGET_DESCRIPTOR"));
        }
        Ok(KernelSample {
            stat,
            status,
            cgroup,
            namespaces,
            fd_targets: vec![(3, target)],
            fdinfo,
        })
    }

    pub(crate) fn capture(
        root: &ProcRoot,
        pid: u32,
        group: &str,
        executable: &File,
    ) -> Result<Self, VerifyError> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(VerifyError("INVALID_PROCESS_IDENTITY"));
        }
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
        if raw < 0 {
            return Err(VerifyError("PROCESS_PIN_UNAVAILABLE"));
        }
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let binding = read_at(
            root.0.as_raw_fd(),
            &CString::new(format!("self/fdinfo/{}", pidfd.as_raw_fd())).unwrap(),
            65536,
        )?;
        let pids: Vec<_> = binding
            .lines()
            .filter_map(|line| line.strip_prefix("Pid:\t"))
            .collect();
        if pids != [pid.to_string().as_str()] {
            return Err(VerifyError("PIDFD_PROCFS_MISMATCH"));
        }
        let directory = open_at(
            root.0.as_raw_fd(),
            &CString::new(pid.to_string()).unwrap(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        filesystem(directory.as_raw_fd(), 0x9fa0)?;
        let mut pins = Vec::new();
        let mut expected_links = Vec::new();
        for kind in ["user", "pid", "mnt", "net"] {
            let fd = open_at(
                directory.as_raw_fd(),
                &CString::new(format!("ns/{kind}")).unwrap(),
                libc::O_RDONLY,
            )?;
            filesystem(fd.as_raw_fd(), 0x6e736673)?;
            expected_links.push((
                kind.to_owned(),
                format!("{kind}:[{}]", metadata(fd.as_raw_fd())?.st_ino),
            ));
            pins.push(fd);
        }
        // Only the kernel's fixed executable link is followed. Never execute it.
        let exe = open_at(directory.as_raw_fd(), c"exe", libc::O_PATH)?;
        if !same_inode(
            &metadata(exe.as_raw_fd())?,
            &metadata(executable.as_raw_fd())?,
        ) {
            return Err(VerifyError("EXECUTABLE_IDENTITY_MISMATCH"));
        }
        let before = Self::sample(directory.as_raw_fd())?;
        let after = Self::sample(directory.as_raw_fd())?;
        if identity(&before.stat)?.0 != pid
            || identity(&before.stat)? != identity(&after.stat)?
            || before.cgroup != group
            || after.cgroup != group
            || before.namespaces != expected_links
            || after.namespaces != expected_links
            || before.fd_targets != after.fd_targets
            || before.fdinfo != after.fdinfo
        {
            return Err(VerifyError("PROCESS_CHANGED_DURING_CAPTURE"));
        }
        let result = Self {
            pid,
            pidfd,
            directory,
            _namespaces: pins,
            before,
            after,
        };
        result.require_alive()?;
        let again = read_at(
            root.0.as_raw_fd(),
            &CString::new(format!("self/fdinfo/{}", result.pidfd.as_raw_fd())).unwrap(),
            65536,
        )?;
        if !again.lines().any(|line| line == format!("Pid:\t{pid}")) {
            return Err(VerifyError("PIDFD_PROCFS_MISMATCH"));
        }
        Ok(result)
    }
    pub(crate) fn mountinfo(&self) -> Result<Option<String>, VerifyError> {
        self.require_alive()?;
        let fd = open_at(
            self.directory.as_raw_fd(),
            c"mountinfo",
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        )?;
        let mut bytes = Vec::new();
        File::from(fd)
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| VerifyError("MOUNTINFO_UNAVAILABLE"))?;
        if bytes.len() > 1024 * 1024 || bytes.contains(&0) {
            return Err(VerifyError("MOUNTINFO_BOUND"));
        }
        let value = if bytes.is_empty() {
            None
        } else {
            Some(String::from_utf8(bytes).map_err(|_| VerifyError("INVALID_MOUNTINFO"))?)
        };
        self.require_alive()?;
        Ok(value)
    }
    pub(crate) fn scanner_pid(&self) -> Result<u32, VerifyError> {
        self.require_alive()?;
        let raw = read_at(
            self.directory.as_raw_fd(),
            &CString::new(format!("task/{}/children", self.pid)).unwrap(),
            65536,
        )?;
        let values: Vec<_> = raw.split_whitespace().collect();
        if values.len() != 1 {
            return Err(VerifyError("AMBIGUOUS_SCANNER"));
        }
        values[0]
            .parse()
            .map_err(|_| VerifyError("INVALID_PROCESS_IDENTITY"))
    }
    pub(crate) fn evidence(&self) -> serde_json::Value {
        serde_json::json!({"before":self.before,"after":self.after})
    }
    pub(crate) fn verify_role(&self, scanner: bool) -> Result<(), VerifyError> {
        check_profile(&self.before, scanner)?;
        check_profile(&self.after, scanner)
    }
    pub(crate) fn admission_identity(&self) -> Result<serde_json::Value, VerifyError> {
        let root = open_at(
            self.directory.as_raw_fd(),
            c"root",
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        let fd = path_components(root.as_raw_fd(), "run/aegisx-persistence/rate", false)?;
        object_identity(fd.as_raw_fd(), "run/aegisx-persistence/rate")
    }
    pub(crate) fn parent_pid(&self) -> Result<u32, VerifyError> {
        Ok(identity(&self.before.stat)?.1)
    }
    pub(crate) fn namespace_links(&self) -> &[(String, String)] {
        &self.before.namespaces
    }
    pub(crate) fn root_view(&self) -> Result<serde_json::Value, VerifyError> {
        self.require_alive()?;
        let root = open_at(
            self.directory.as_raw_fd(),
            c"root",
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        filesystem(root.as_raw_fd(), 0x01021994)?; // Fresh tmpfs root, not the host filesystem.
        for (path, expected) in [
            (".", vec!["etc", "proc"]),
            ("etc", vec!["cron.d", "crontab", "systemd"]),
            ("etc/systemd", vec!["system"]),
            ("proc", vec!["1", "self", "sys"]),
            ("proc/1", vec!["fd", "status"]),
            ("proc/1/fd", vec!["3"]),
            ("proc/sys", vec!["kernel"]),
            ("proc/sys/kernel", vec!["random"]),
            ("proc/sys/kernel/random", vec!["boot_id"]),
        ] {
            let directory = path_components(root.as_raw_fd(), path, true)?;
            if names(directory, 32)? != expected {
                return Err(VerifyError("UNEXPECTED_PRIVATE_VIEW_ENTRY"));
            }
        }
        if link_at(root.as_raw_fd(), c"proc/self")? != "1" {
            return Err(VerifyError("INVALID_PRIVATE_PROC_LINK"));
        }
        if link_at(root.as_raw_fd(), c"proc/1/fd/3")? != self.before.fd_targets[0].1 {
            return Err(VerifyError("PRIVATE_PROC_FD_IDENTITY_MISMATCH"));
        }
        let mut entries = Vec::new();
        let mut bytes = 2; // JSON array brackets; each later row also costs a comma.
        walk_view(root.as_raw_fd(), c".", ".", None, &mut entries, &mut bytes)?;
        self.require_alive()?;
        Ok(serde_json::json!(entries))
    }
}

fn walk_view(
    parent: i32,
    name: &CStr,
    path: &str,
    parent_mount: Option<u64>,
    entries: &mut Vec<serde_json::Value>,
    bytes: &mut usize,
) -> Result<(), VerifyError> {
    if entries.len() >= 4128 || path.len() > 4096 {
        return Err(VerifyError("PRIVATE_VIEW_BOUND"));
    }
    for base in ["etc/systemd/system/", "etc/cron.d/"] {
        if path
            .strip_prefix(base)
            .is_some_and(|relative| relative.split('/').count() > 4)
        {
            return Err(VerifyError("PRIVATE_VIEW_DEPTH"));
        }
    }
    let pinned = open_at(parent, name, libc::O_PATH | libc::O_NOFOLLOW)?;
    let before = metadata(pinned.as_raw_fd())?;
    let row = object_identity(pinned.as_raw_fd(), path)?;
    let mount = row["mount_id"]
        .as_u64()
        .ok_or(VerifyError("MOUNT_ID_UNAVAILABLE"))?;
    let flags = row["mount_flags"]
        .as_u64()
        .ok_or(VerifyError("MOUNT_FLAGS_UNAVAILABLE"))?;
    let fs_type = row["filesystem_type"]
        .as_i64()
        .ok_or(VerifyError("FILESYSTEM_TYPE_UNAVAILABLE"))?;
    let is_proc = path == "proc/1/status" || path == "proc/1/fd" || path.starts_with("proc/1/fd/");
    let is_source = ["etc/systemd/system", "etc/crontab", "etc/cron.d"]
        .iter()
        .any(|base| path == *base || path.starts_with(&format!("{base}/")));
    if (is_proc && fs_type != 0x9fa0) || (!is_proc && !is_source && fs_type != 0x01021994) {
        return Err(VerifyError("UNEXPECTED_PRIVATE_FILESYSTEM"));
    }
    if flags & 15 != 15 {
        return Err(VerifyError("UNSAFE_PRIVATE_MOUNT_FLAGS"));
    }
    if parent_mount.is_some_and(|id| id != mount)
        && ![
            "etc/systemd/system",
            "etc/crontab",
            "etc/cron.d",
            "proc/1/status",
            "proc/1/fd",
        ]
        .contains(&path)
    {
        return Err(VerifyError("UNEXPECTED_PRIVATE_MOUNT_EDGE"));
    }
    *bytes += usize::from(!entries.is_empty())
        + serde_json::to_vec(&row)
            .map_err(|_| VerifyError("INVALID_VIEW_RECORD"))?
            .len();
    if *bytes > 1024 * 1024 {
        return Err(VerifyError("PRIVATE_MOUNT_INVENTORY_BOUND"));
    }
    entries.push(row);
    if before.st_mode & libc::S_IFMT == libc::S_IFDIR {
        let directory = open_at(
            pinned.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        let children = names(directory, 4128)?;
        for child in &children {
            let child_path = if path == "." {
                child.clone()
            } else {
                format!("{path}/{child}")
            };
            walk_view(
                pinned.as_raw_fd(),
                &CString::new(child.as_str()).map_err(|_| VerifyError("INVALID_VIEW_NAME"))?,
                &child_path,
                Some(mount),
                entries,
                bytes,
            )?;
        }
        let again = names(
            open_at(
                pinned.as_raw_fd(),
                c".",
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )?,
            4128,
        )?;
        if children != again {
            return Err(VerifyError("PRIVATE_VIEW_CHANGED"));
        }
    }
    let after = metadata(pinned.as_raw_fd())?;
    let current = open_at(parent, name, libc::O_PATH | libc::O_NOFOLLOW)?;
    if !same_inode(&before, &after)
        || !same_inode(&after, &metadata(current.as_raw_fd())?)
        || before.st_mtime != after.st_mtime
        || before.st_mtime_nsec != after.st_mtime_nsec
        || before.st_ctime != after.st_ctime
        || before.st_ctime_nsec != after.st_ctime_nsec
    {
        return Err(VerifyError("PRIVATE_VIEW_CHANGED"));
    }
    Ok(())
}

fn path_components(root: i32, path: &str, directory: bool) -> Result<OwnedFd, VerifyError> {
    let parts: Vec<_> = path.split('/').collect();
    let mut parent = open_at(
        root,
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    for (index, part) in parts.iter().enumerate() {
        let final_part = index + 1 == parts.len();
        let flags = if final_part && !directory {
            libc::O_PATH
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY
        };
        parent = open_at(
            parent.as_raw_fd(),
            &CString::new(*part).map_err(|_| VerifyError("INVALID_VIEW_PATH"))?,
            flags | libc::O_NOFOLLOW,
        )?;
        if metadata(parent.as_raw_fd())?.st_mode & libc::S_IFMT == libc::S_IFLNK {
            return Err(VerifyError("UNEXPECTED_VIEW_SYMLINK"));
        }
    }
    Ok(parent)
}
pub(crate) fn object_identity(fd: i32, path: &str) -> Result<serde_json::Value, VerifyError> {
    let mut info: libc::statx = unsafe { std::mem::zeroed() };
    let mut fs: libc::statvfs = unsafe { std::mem::zeroed() };
    let mut fs_kind: libc::statfs = unsafe { std::mem::zeroed() };
    let requested = libc::STATX_BASIC_STATS | libc::STATX_MNT_ID;
    if unsafe {
        libc::statx(
            fd,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            requested,
            &mut info,
        )
    } != 0
        || info.stx_mask & requested != requested
        || unsafe { libc::fstatvfs(fd, &mut fs) } != 0
        || unsafe { libc::fstatfs(fd, &mut fs_kind) } != 0
    {
        return Err(VerifyError("OBJECT_IDENTITY_UNAVAILABLE"));
    }
    Ok(
        serde_json::json!({"path":path,"device_major":info.stx_dev_major,"device_minor":info.stx_dev_minor,"inode":info.stx_ino,"mode":info.stx_mode,"uid":info.stx_uid,"gid":info.stx_gid,"size":info.stx_size,"mount_id":info.stx_mnt_id,"readonly":fs.f_flag & libc::ST_RDONLY != 0,"mount_flags":fs.f_flag,"filesystem_type":fs_kind.f_type}),
    )
}

pub(crate) fn fixed_sources() -> Result<serde_json::Value, VerifyError> {
    let host = open_at(
        libc::AT_FDCWD,
        c"/",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    let mut entries = Vec::new();
    for path in ["etc/systemd/system", "etc/crontab", "etc/cron.d"] {
        match path_components(host.as_raw_fd(), path, false) {
            Ok(fd) => entries.push(object_identity(fd.as_raw_fd(), path)?),
            Err(_) => entries.push(serde_json::json!({"path":path,"identity_unavailable":true})),
        }
    }
    Ok(serde_json::json!(entries))
}

pub(crate) fn fixed_executable(path: &CStr) -> Result<(File, String), VerifyError> {
    let text = path
        .to_str()
        .map_err(|_| VerifyError("INVALID_INSTALLED_PATH"))?;
    let mut current = open_at(
        libc::AT_FDCWD,
        c"/",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    let parts: Vec<_> = text.split('/').skip(1).collect();
    for (index, part) in parts.iter().enumerate() {
        let final_part = index + 1 == parts.len();
        let next = open_at(
            current.as_raw_fd(),
            &CString::new(*part).map_err(|_| VerifyError("INVALID_INSTALLED_PATH"))?,
            (if final_part {
                libc::O_PATH
            } else {
                libc::O_RDONLY
            }) | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | if final_part { 0 } else { libc::O_DIRECTORY },
        )?;
        let info = metadata(next.as_raw_fd())?;
        if info.st_uid != 0
            || info.st_mode & 0o6022 != 0
            || (final_part
                && (info.st_mode & libc::S_IFMT != libc::S_IFREG
                    || info.st_nlink != 1
                    || info.st_mode & 0o7777 != 0o755
                    || info.st_size <= 0
                    || info.st_size > 64 * 1024 * 1024))
        {
            return Err(VerifyError("UNTRUSTED_INSTALLED_EXECUTABLE"));
        }
        current = next;
    }
    // Validate the pinned inode before a readable open; never open a FIFO or
    // device for I/O merely because an installed pathname has that type.
    let procfs = ProcRoot::open()?;
    let reopened = open_at(
        procfs.0.as_raw_fd(),
        &CString::new(format!("self/fd/{}", current.as_raw_fd())).unwrap(),
        libc::O_RDONLY | libc::O_NONBLOCK,
    )?;
    if !same_inode(
        &metadata(current.as_raw_fd())?,
        &metadata(reopened.as_raw_fd())?,
    ) {
        return Err(VerifyError("EXECUTABLE_CHANGED"));
    }
    let mut file = File::from(reopened);
    let before = file
        .metadata()
        .map_err(|_| VerifyError("EXECUTABLE_UNAVAILABLE"))?;
    let capability = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if capability >= 0
        || !matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENODATA | libc::ENOTSUP)
        )
    {
        return Err(VerifyError("UNTRUSTED_INSTALLED_EXECUTABLE"));
    }
    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| VerifyError("INVALID_INSTALLED_ELF"))?;
    if magic != *b"\x7fELF" {
        return Err(VerifyError("INVALID_INSTALLED_ELF"));
    }
    file.rewind()
        .map_err(|_| VerifyError("EXECUTABLE_UNAVAILABLE"))?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    let mut bytes = 0;
    loop {
        let length = file
            .read(&mut buffer)
            .map_err(|_| VerifyError("EXECUTABLE_UNAVAILABLE"))?;
        if length == 0 {
            break;
        }
        bytes += length;
        if bytes > 64 * 1024 * 1024 {
            return Err(VerifyError("EXECUTABLE_BOUND"));
        }
        digest.update(&buffer[..length]);
    }
    let after = file
        .metadata()
        .map_err(|_| VerifyError("EXECUTABLE_UNAVAILABLE"))?;
    let path_info =
        std::fs::symlink_metadata(text).map_err(|_| VerifyError("EXECUTABLE_CHANGED"))?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.size() != after.size()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || before.dev() != path_info.dev()
        || before.ino() != path_info.ino()
    {
        return Err(VerifyError("EXECUTABLE_CHANGED"));
    }
    Ok((file, format!("{:x}", digest.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
        process::{Child, Command},
        time::Duration,
    };

    struct OwnedChild(Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn pinned_metadata_reads_real_owned_child_and_detects_exit_without_signaling_it() {
        if std::env::var_os("AEGISX_VERIFY_PROCESS_FIXTURE").is_some() {
            let fd: i32 = std::env::var("AEGISX_VERIFY_PROCESS_FD")
                .unwrap()
                .parse()
                .unwrap();
            unsafe {
                assert_eq!(libc::dup2(fd, 3), 3);
                assert_eq!(libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC), 0);
                libc::syscall(libc::SYS_close_range, 4_u32, u32::MAX, 0_u32);
                for descriptor in 0..3 {
                    libc::close(descriptor);
                }
                libc::write(3, b"R".as_ptr().cast(), 1);
                let mut byte = 0_u8;
                libc::read(3, (&mut byte as *mut u8).cast(), 1);
                libc::_exit(0);
            }
        }
        let (mut parent, child) = UnixStream::pair().unwrap();
        parent
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        unsafe {
            assert_eq!(libc::fcntl(child.as_raw_fd(), libc::F_SETFD, 0), 0);
        }
        let mut process = OwnedChild(Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "verification::process::tests::pinned_metadata_reads_real_owned_child_and_detects_exit_without_signaling_it"])
            .env("AEGISX_VERIFY_PROCESS_FIXTURE", "1")
            .env("AEGISX_VERIFY_PROCESS_FD", child.as_raw_fd().to_string()).spawn().unwrap());
        drop(child);
        let mut ready = [0];
        parent.read_exact(&mut ready).unwrap();
        assert_eq!(ready, *b"R");
        let pid = process.0.id();
        let group = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
        let executable = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let procfs = ProcRoot::open().unwrap();
        let pinned = PinnedProcess::capture(&procfs, pid, &group, &executable).unwrap();
        assert!(pinned.before.stat.starts_with(&format!("{pid} (")));
        assert_eq!(pinned.before.fd_targets[0].0, 3);
        assert_eq!(pinned.before.namespaces.len(), 4);
        assert!(pinned.alive().unwrap());
        assert!(pinned.root_view().is_err()); // An ordinary host root is not our private view.
        assert!(process.0.try_wait().unwrap().is_none());
        assert!(PinnedProcess::capture(&procfs, pid, "0::/foreign\n", &executable).is_err());
        parent.write_all(b"X").unwrap();
        process.0.wait().unwrap();
        assert!(!pinned.alive().unwrap());
    }

    #[test]
    fn stat_identity_handles_parentheses_but_refuses_zombies_or_incomplete_fields() {
        let numeric = "0 ".repeat(17);
        assert_eq!(
            identity(&format!("42 (name ) here) S 1 {numeric}99 0")).unwrap(),
            (42, 1, 99)
        );
        assert!(identity("42 (dead) Z 1").is_err());
        assert!(identity("42 (short) S 1").is_err());
    }

    #[test]
    fn root_profile_rejects_setup_rights_duplicate_identity_and_wrong_namespace_pid() {
        let mut sample = KernelSample {
            stat: format!("42 (scanner) S 41 {}99 0", "0 ".repeat(17)),
            status: "Pid:\t42\nPPid:\t41\nUid:\t0\t0\t0\t0\nNSpid:\t42\t1\nThreads:\t1\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000004\nCapEff:\t0000000000000004\nCapBnd:\t0000000000000004\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n".into(),
            cgroup: "0::/system.slice/example\n".into(), namespaces: vec![],fd_targets:vec![(3,"socket:[123]".into())],fdinfo:"flags:\t02000002\nmnt_id:\t8\nino:\t123\n".into(),
        };
        check_profile(&sample, true).unwrap();
        sample.status = sample
            .status
            .replace("CapEff:\t0000000000000004", "CapEff:\t0000000000200004");
        assert!(check_profile(&sample, true).is_err());
        sample.status = sample
            .status
            .replace("CapEff:\t0000000000200004", "CapEff:\t0000000000000004");
        sample.status.push_str("Pid:\t42\n");
        assert!(check_profile(&sample, true).is_err());
    }

    #[test]
    fn metadata_bounds_and_real_filesystem_types_do_not_silently_truncate() {
        let temporary = tempfile::tempdir().unwrap();
        let directory = File::open(temporary.path()).unwrap();
        std::fs::write(temporary.path().join("metadata"), vec![b'a'; 65536]).unwrap();
        assert_eq!(
            read_at(directory.as_raw_fd(), c"metadata", 65536)
                .unwrap()
                .len(),
            65536
        );
        std::fs::write(temporary.path().join("metadata"), vec![b'a'; 65537]).unwrap();
        assert!(read_at(directory.as_raw_fd(), c"metadata", 65536).is_err());
        std::fs::write(temporary.path().join("metadata"), b"hidden\0suffix").unwrap();
        assert!(read_at(directory.as_raw_fd(), c"metadata", 65536).is_err());
        assert!(filesystem(directory.as_raw_fd(), 0x9fa0).is_err());
        assert!(filesystem(directory.as_raw_fd(), 0x6e736673).is_err());
    }

    #[test]
    fn installed_inspection_hashes_a_trusted_inode_without_executing_it() {
        let (file, digest) = fixed_executable(c"/usr/bin/true").unwrap();
        let expected = format!(
            "{:x}",
            Sha256::digest(std::fs::read("/usr/bin/true").unwrap())
        );
        assert_eq!(digest, expected);
        assert!(file.metadata().unwrap().len() > 0);
        assert!(fixed_executable(c"/proc/self/exe").is_err());
    }
}
