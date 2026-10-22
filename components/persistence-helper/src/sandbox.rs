use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::File,
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

#[derive(Debug, PartialEq)]
pub enum SandboxFailure {
    Identity,
    Capabilities,
    Confinement,
    UnsafeFilesystem,
    ForbiddenOperation,
    Io,
}

fn validate_status(status: &str) -> Result<(), SandboxFailure> {
    if status.len() > 65536 {
        return Err(SandboxFailure::Confinement);
    }
    let mut fields = BTreeMap::new();
    for line in status.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if [
            "Uid",
            "Pid",
            "CapInh",
            "CapPrm",
            "CapEff",
            "CapBnd",
            "CapAmb",
            "NoNewPrivs",
            "Seccomp",
        ]
        .contains(&key)
            && fields.insert(key, value.trim()).is_some()
        {
            return Err(SandboxFailure::Confinement);
        }
    }
    if fields.get("Pid") != Some(&"1")
        || fields
            .get("Uid")
            .map(|value| value.split_whitespace().collect::<Vec<_>>())
            != Some(vec!["0", "0", "0", "0"])
    {
        return Err(SandboxFailure::Identity);
    }
    for (name, expected) in [
        ("CapInh", 0),
        ("CapPrm", 4),
        ("CapEff", 4),
        ("CapBnd", 4),
        ("CapAmb", 0),
    ] {
        let value = fields.get(name).ok_or(SandboxFailure::Capabilities)?;
        if value.len() != 16 || u64::from_str_radix(value, 16).ok() != Some(expected) {
            return Err(SandboxFailure::Capabilities);
        }
    }
    if fields.get("NoNewPrivs") != Some(&"1") || fields.get("Seccomp") != Some(&"2") {
        return Err(SandboxFailure::Confinement);
    }
    Ok(())
}

/// Check kernel identity before opening policy, accepting peers or collecting.
/// Passing this check alone is NOT filesystem/syscall sandbox acceptance.
pub fn verify_kernel_boundary() -> Result<(), SandboxFailure> {
    crate::dumpability::require_non_dumpable().map_err(|_| SandboxFailure::Confinement)?;
    if unsafe { libc::getpid() } != 1 || unsafe { libc::geteuid() } != 0 {
        return Err(SandboxFailure::Identity);
    }
    if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1
        || unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } != 2
    {
        return Err(SandboxFailure::Confinement);
    }
    let file = File::open("/proc/self/status").map_err(|_| SandboxFailure::Io)?;
    let mut bytes = Vec::new();
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| SandboxFailure::Io)?;
    let status = std::str::from_utf8(&bytes).map_err(|_| SandboxFailure::Confinement)?;
    validate_status(status)
}

fn require_readonly_mount(path: &Path) -> Result<(), SandboxFailure> {
    let name =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| SandboxFailure::UnsafeFilesystem)?;
    let raw = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if raw < 0 {
        return Err(SandboxFailure::UnsafeFilesystem);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut details = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(fd.as_raw_fd(), details.as_mut_ptr()) } != 0 {
        return Err(SandboxFailure::UnsafeFilesystem);
    }
    if unsafe { details.assume_init() }.f_flag & libc::ST_RDONLY == 0 {
        return Err(SandboxFailure::UnsafeFilesystem);
    }
    Ok(())
}

fn require_denial(result: i32, error: i32) -> Result<(), SandboxFailure> {
    if result != -1 || error != libc::EPERM {
        return Err(SandboxFailure::ForbiddenOperation);
    }
    Ok(())
}

fn require_absent(path: &Path) -> Result<(), SandboxFailure> {
    let name =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| SandboxFailure::UnsafeFilesystem)?;
    // O_PATH never reads bytes, opens a FIFO for I/O, or follows a final link.
    let raw = unsafe {
        libc::open(
            name.as_ptr(),
            libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if raw >= 0 {
        drop(unsafe { OwnedFd::from_raw_fd(raw) });
        return Err(SandboxFailure::UnsafeFilesystem);
    }
    if !matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES | libc::EPERM)
    ) {
        return Err(SandboxFailure::UnsafeFilesystem);
    }
    Ok(())
}

/// Safe startup checks: no credentials/config contents are read by probes and
/// every dangerous syscall probe has arguments that cannot mutate host state.
/// Installed-service acceptance must independently verify the complete view.
pub fn verify_runtime() -> Result<(), SandboxFailure> {
    verify_kernel_boundary()?;
    require_readonly_mount(Path::new("/"))?;
    for path in ["/home", "/root", "/etc/shadow", "/etc/gshadow", "/proc/2"] {
        require_absent(Path::new(path))?;
    }
    let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    if unsafe { libc::getrlimit(libc::RLIMIT_AS, limit.as_mut_ptr()) } != 0
        || unsafe { limit.assume_init() }.rlim_cur > 128 * 1024 * 1024
    {
        return Err(SandboxFailure::Confinement);
    }
    // Invalid paths/descriptors ensure these probes are harmless even if the
    // sandbox is broken; only EPERM counts, never EBADF/EFAULT/ENOENT.
    let operations: [unsafe fn() -> i32; 5] = [
        || unsafe { libc::linkat(-1, c"".as_ptr(), -1, c"".as_ptr(), 0) },
        || unsafe { libc::setns(-1, 0) },
        || unsafe { libc::unshare(0) },
        || unsafe {
            libc::mount(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        },
        || unsafe {
            libc::syscall(
                libc::SYS_open_by_handle_at,
                -1,
                std::ptr::null::<libc::c_void>(),
                libc::O_RDONLY,
            ) as i32
        },
    ];
    for operation in operations {
        let result = unsafe { operation() };
        let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        require_denial(result, error)?;
    }
    for family in [libc::AF_INET, libc::AF_INET6] {
        let raw = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if raw >= 0 {
            drop(unsafe { OwnedFd::from_raw_fd(raw) });
            return Err(SandboxFailure::ForbiddenOperation);
        }
        if !matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM | libc::EAFNOSUPPORT)
        ) {
            return Err(SandboxFailure::ForbiddenOperation);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\taegisx\nPid:\t1\nUid:\t0\t0\t0\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000004\nCapEff:\t0000000000000004\nCapBnd:\t0000000000000004\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n";

    #[test]
    fn only_the_required_capability_and_kernel_confinement_are_accepted() {
        assert_eq!(validate_status(STATUS), Ok(()));
        for field in ["CapPrm", "CapEff", "CapBnd"] {
            let original = format!("{field}:\t0000000000000004");
            for value in ["0000000000000000", "0000000000200004", "0000000000000005"] {
                let changed = STATUS.replace(&original, &format!("{field}:\t{value}"));
                assert_eq!(validate_status(&changed), Err(SandboxFailure::Capabilities));
            }
        }
        for field in ["CapInh", "CapAmb"] {
            let changed = STATUS.replace(
                &format!("{field}:\t0000000000000000"),
                &format!("{field}:\t0000000000000004"),
            );
            assert_eq!(validate_status(&changed), Err(SandboxFailure::Capabilities));
        }
    }

    #[test]
    fn identity_and_missing_or_duplicate_status_fields_fail_closed() {
        for replacement in [
            "Uid:\t0\t1000\t0\t0",
            "Uid:\t0\t0\t1000\t0",
            "Uid:\t0\t0\t0\t1000",
            "Uid:\t0\t0\t0",
            "Uid:\t0\t0\t0\t0\t0",
        ] {
            assert_eq!(
                validate_status(&STATUS.replace("Uid:\t0\t0\t0\t0", replacement)),
                Err(SandboxFailure::Identity)
            );
        }
        assert_eq!(
            validate_status(&STATUS.replace("Pid:\t1", "Pid:\t25")),
            Err(SandboxFailure::Identity)
        );
        for field in [
            "Uid",
            "Pid",
            "CapInh",
            "CapPrm",
            "CapEff",
            "CapBnd",
            "CapAmb",
            "NoNewPrivs",
            "Seccomp",
        ] {
            let missing = STATUS
                .lines()
                .filter(|line| !line.starts_with(&format!("{field}:")))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(validate_status(&missing).is_err());
            let line = STATUS
                .lines()
                .find(|line| line.starts_with(&format!("{field}:")))
                .unwrap();
            assert!(validate_status(&format!("{STATUS}{line}\n")).is_err());
        }
    }

    #[test]
    fn disabled_seccomp_or_new_privileges_are_not_an_accepted_runtime() {
        assert_eq!(
            validate_status(&STATUS.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")),
            Err(SandboxFailure::Confinement)
        );
        for value in ["0", "1", "invalid"] {
            assert_eq!(
                validate_status(&STATUS.replace("Seccomp:\t2", &format!("Seccomp:\t{value}"))),
                Err(SandboxFailure::Confinement)
            );
        }
        assert!(validate_status(&"x".repeat(65537)).is_err());
    }

    #[test]
    fn restrictive_directory_permissions_are_not_a_readonly_mount() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::TempDir::new().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(
            require_readonly_mount(directory.path()),
            Err(SandboxFailure::UnsafeFilesystem)
        );
    }

    #[test]
    fn invalid_arguments_are_not_proof_a_dangerous_syscall_is_denied() {
        assert_eq!(require_denial(-1, libc::EPERM), Ok(()));
        for (result, error) in [
            (0, 0),
            (-1, libc::EFAULT),
            (-1, libc::EBADF),
            (-1, libc::ENOENT),
            (-1, libc::EINVAL),
        ] {
            assert_eq!(
                require_denial(result, error),
                Err(SandboxFailure::ForbiddenOperation)
            );
        }
    }

    #[test]
    fn visible_credentials_fail_even_if_their_contents_are_not_read() {
        let directory = tempfile::TempDir::new().unwrap();
        let path = directory.path().join("fixture-only-credential");
        assert_eq!(require_absent(&path), Ok(()));
        std::fs::write(&path, b"synthetic test fixture, not a secret").unwrap();
        assert_eq!(require_absent(&path), Err(SandboxFailure::UnsafeFilesystem));
    }
}
