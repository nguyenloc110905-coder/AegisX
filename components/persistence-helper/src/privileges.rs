//! Irreversible capability transitions used only by the native bootstrap.
#[derive(Debug, PartialEq)]
pub struct PrivilegeFailure;

#[derive(Debug, PartialEq)]
struct Capabilities {
    effective: u64,
    permitted: u64,
    inheritable: u64,
    bounding: u64,
}

const SETUP: u64 = (1 << 2) | (1 << 8) | (1 << 18) | (1 << 21);
const SCANNER: u64 = 1 << 2;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn capabilities() -> Result<Capabilities, PrivilegeFailure> {
    let mut header = CapHeader {
        version: 0x20080522,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    if unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) } != 0 {
        return Err(PrivilegeFailure);
    }
    let mut bounding = 0_u64;
    for bit in 0..64 {
        match unsafe { libc::prctl(libc::PR_CAPBSET_READ, bit, 0, 0, 0) } {
            0 => (),
            1 => bounding |= 1_u64 << bit,
            _ if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) => break,
            _ => return Err(PrivilegeFailure),
        }
    }
    Ok(Capabilities {
        effective: data[0].effective as u64 | (data[1].effective as u64) << 32,
        permitted: data[0].permitted as u64 | (data[1].permitted as u64) << 32,
        inheritable: data[0].inheritable as u64 | (data[1].inheritable as u64) << 32,
        bounding,
    })
}

fn apply_boundary(mask: u64) -> Result<(), PrivilegeFailure> {
    // Lock NOROOT and NO_CAP_AMBIENT_RAISE before losing SETPCAP. These do
    // not replace no-new-privileges, bounding-set reduction or seccomp.
    if unsafe { libc::prctl(libc::PR_SET_SECUREBITS, 0x01 | 0x02 | 0x40 | 0x80, 0, 0, 0) } != 0
        || unsafe { libc::prctl(libc::PR_CAP_AMBIENT, 4, 0, 0, 0) } != 0
    {
        return Err(PrivilegeFailure);
    }
    let current = capabilities()?;
    for bit in 0..64 {
        if current.bounding & (1_u64 << bit) != 0
            && mask & (1_u64 << bit) == 0
            && unsafe { libc::prctl(libc::PR_CAPBSET_DROP, bit, 0, 0, 0) } != 0
        {
            return Err(PrivilegeFailure);
        }
    }
    let header = CapHeader {
        version: 0x20080522,
        pid: 0,
    };
    let data = [
        CapData {
            effective: mask as u32,
            permitted: mask as u32,
            inheritable: 0,
        },
        CapData {
            effective: (mask >> 32) as u32,
            permitted: (mask >> 32) as u32,
            inheritable: 0,
        },
    ];
    if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } != 0
        || unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
    {
        return Err(PrivilegeFailure);
    }
    Ok(())
}

pub(crate) fn verify_setup_boundary() -> Result<(), PrivilegeFailure> {
    let (mut real, mut effective, mut saved) = (0, 0, 0);
    if unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) } != 0
        || (real, effective, saved) != (0, 0, 0)
        || capabilities()?
            != (Capabilities {
                effective: SETUP,
                permitted: SETUP,
                inheritable: 0,
                bounding: SETUP,
            })
    {
        return Err(PrivilegeFailure);
    }
    Ok(())
}

fn drop_setup(mask: u64) -> Result<(), PrivilegeFailure> {
    verify_setup_boundary()?;
    apply_boundary(mask)?;
    if capabilities()?
        != (Capabilities {
            effective: mask,
            permitted: mask,
            inheritable: 0,
            bounding: mask,
        })
    {
        return Err(PrivilegeFailure);
    }
    Ok(())
}

/// Failure is terminal for the caller; never serve a request after a partial drop.
pub fn drop_to_scanner() -> Result<(), PrivilegeFailure> {
    drop_setup(SCANNER)
}
/// UID 0 with zero capabilities still requires the separate wait-only filter.
pub fn drop_to_supervisor() -> Result<(), PrivilegeFailure> {
    drop_setup(0)
}

/// Independent verifier only: never give these inspection rights to the scanner.
pub(crate) fn drop_to_verifier() -> Result<(), PrivilegeFailure> {
    let (mut real, mut effective, mut saved) = (0, 0, 0);
    let mask = (1_u64 << 2) | (1_u64 << 19);
    if unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) } != 0
        || (real, effective, saved) != (0, 0, 0)
    {
        return Err(PrivilegeFailure);
    }
    apply_boundary(mask)?;
    if capabilities()?
        != (Capabilities {
            effective: mask,
            permitted: mask,
            inheritable: 0,
            bounding: mask,
        })
    {
        return Err(PrivilegeFailure);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn prepare_fixture_setup() -> Result<(), PrivilegeFailure> {
    apply_boundary(SETUP)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_drops_to_inspection_only_and_cannot_regain_setup_rights() {
        if std::env::var_os("AEGISX_PRIVILEGE_CHILD").is_some() {
            drop_to_verifier().unwrap();
            assert_eq!(
                capabilities().unwrap(),
                Capabilities {
                    effective: 524292,
                    permitted: 524292,
                    inheritable: 0,
                    bounding: 524292
                }
            );
            assert_eq!(
                unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
                1
            );
            assert_kernel_rejects_regain(SETUP);
            return;
        }
        child_test(
            "privileges::tests::verifier_drops_to_inspection_only_and_cannot_regain_setup_rights",
        );
    }

    fn assert_kernel_rejects_regain(mask: u64) {
        let header = CapHeader {
            version: 0x20080522,
            pid: 0,
        };
        let data = [
            CapData {
                effective: mask as u32,
                permitted: mask as u32,
                inheritable: 0,
            },
            CapData::default(),
        ];
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }

    #[test]
    fn scanner_capability_drop_is_real_and_cannot_be_reversed() {
        if std::env::var_os("AEGISX_PRIVILEGE_CHILD").is_some() {
            apply_boundary(SETUP).unwrap();
            drop_to_scanner().unwrap();
            assert_eq!(
                capabilities().unwrap(),
                Capabilities {
                    effective: 4,
                    permitted: 4,
                    inheritable: 0,
                    bounding: 4
                }
            );
            assert_eq!(
                unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
                1
            );
            assert!(apply_boundary(SETUP).is_err());
            assert_kernel_rejects_regain(SETUP);
            assert_eq!(capabilities().unwrap().effective, 4);
            return;
        }
        child_test("privileges::tests::scanner_capability_drop_is_real_and_cannot_be_reversed");
    }

    #[test]
    fn supervisor_keeps_no_capabilities_and_cannot_restore_them() {
        if std::env::var_os("AEGISX_PRIVILEGE_CHILD").is_some() {
            apply_boundary(SETUP).unwrap();
            drop_to_supervisor().unwrap();
            assert_eq!(
                capabilities().unwrap(),
                Capabilities {
                    effective: 0,
                    permitted: 0,
                    inheritable: 0,
                    bounding: 0
                }
            );
            assert!(apply_boundary(SCANNER).is_err());
            assert_kernel_rejects_regain(SCANNER);
            return;
        }
        child_test("privileges::tests::supervisor_keeps_no_capabilities_and_cannot_restore_them");
    }

    fn child_test(name: &str) {
        let output = std::process::Command::new("unshare")
            .args(["--user", "--map-root-user"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env("AEGISX_PRIVILEGE_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "status={:?} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
