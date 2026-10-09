use super::*;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};
use tempfile::TempDir;

fn state() -> (TempDir, std::path::PathBuf) {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("rate");
    fs::write(&path, []).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    (directory, path)
}

#[test]
fn policy_accepts_only_explicit_nonroot_uid() {
    assert_eq!(
        CollectorPolicy::decode(br#"{"version":1,"authorized_uid":1000}"#),
        Ok(CollectorPolicy {
            authorized_uid: 1000
        })
    );
    for bytes in [
        br#"{"version":true,"authorized_uid":1000}"#.as_slice(),
        br#"{"version":2,"authorized_uid":1000}"#,
        br#"{"version":1,"authorized_uid":0}"#,
        br#"{"version":1,"authorized_uid":4294967295}"#,
        br#"{"version":1,"authorized_uid":true}"#,
        br#"{"version":1,"authorized_uid":1000,"root":"/etc/shadow"}"#,
        br#"{"version":1,"authorized_uid":1000,"authorized_uid":1001}"#,
        b"{}",
    ] {
        assert_eq!(
            CollectorPolicy::decode(bytes),
            Err(AccessFailure::InvalidPolicy)
        );
    }
    assert_eq!(
        CollectorPolicy::decode(&vec![b' '; 1025]),
        Err(AccessFailure::InvalidPolicy)
    );
}

#[test]
fn rate_is_persistent_and_inclusive_at_thirty_seconds() {
    let (_directory, path) = state();
    let boot = Uuid::new_v4();
    let owner = unsafe { libc::getuid() };
    drop(acquire_at(&path, owner, boot, 100_000_000_000).unwrap());
    assert!(matches!(
        acquire_at(&path, owner, boot, 129_999_999_999),
        Err(AccessFailure::RateLimited)
    ));
    drop(acquire_at(&path, owner, boot, 130_000_000_000).unwrap());
    assert!(fs::metadata(&path).unwrap().len() <= 128);
}

#[test]
fn one_guard_prevents_concurrent_collection() {
    let (_directory, path) = state();
    let boot = Uuid::new_v4();
    let owner = unsafe { libc::getuid() };
    let first = acquire_at(&path, owner, boot, 100_000_000_000).unwrap();
    assert!(matches!(
        acquire_at(&path, owner, boot, 140_000_000_000),
        Err(AccessFailure::Busy)
    ));
    drop(first);
    assert!(acquire_at(&path, owner, boot, 140_000_000_000).is_ok());
}

#[test]
fn reboot_resets_rate_but_clock_regression_fails_closed() {
    let (_directory, path) = state();
    let boot = Uuid::new_v4();
    let owner = unsafe { libc::getuid() };
    drop(acquire_at(&path, owner, boot, 100_000_000_000).unwrap());
    assert!(matches!(
        acquire_at(&path, owner, boot, 99_000_000_000),
        Err(AccessFailure::InvalidRateState)
    ));
    assert!(acquire_at(&path, owner, Uuid::new_v4(), 1_000_000_000).is_ok());
}

#[test]
fn corrupt_state_is_not_silently_reset() {
    let (_directory, path) = state();
    let owner = unsafe { libc::getuid() };
    for bytes in [b"broken".as_slice(), &[0; 32], &[0; 33]] {
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            acquire_at(&path, owner, Uuid::new_v4(), 100_000_000_000),
            Err(AccessFailure::InvalidRateState)
        ));
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
}

#[test]
fn a_torn_rate_record_cannot_masquerade_as_a_new_boot() {
    let (_directory, path) = state();
    let owner = unsafe { libc::getuid() };
    let boot = Uuid::new_v4();
    drop(acquire_at(&path, owner, boot, 100_000_000_000).unwrap());
    let mut bytes = fs::read(&path).unwrap();
    bytes[8] ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        acquire_at(&path, owner, boot, 101_000_000_000),
        Err(AccessFailure::InvalidRateState)
    ));
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn unsafe_rate_file_or_directory_is_rejected_without_changes() {
    let (directory, path) = state();
    let owner = unsafe { libc::getuid() };
    let boot = Uuid::new_v4();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(matches!(
        acquire_at(&path, owner, boot, 1),
        Err(AccessFailure::UnsafeFile)
    ));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        acquire_at(&path, owner, boot, 1),
        Err(AccessFailure::UnsafeFile)
    ));
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let alias = directory.path().join("alias");
    symlink(&path, &alias).unwrap();
    assert!(matches!(
        acquire_at(&alias, owner, boot, 1),
        Err(AccessFailure::UnsafeFile)
    ));
    assert!(fs::read(&path).unwrap().is_empty());
}

#[test]
fn production_rate_endpoint_never_creates_user_selected_files() {
    let (_directory, path) = state();
    fs::remove_file(&path).unwrap();
    assert!(matches!(
        acquire_at(&path, unsafe { libc::getuid() }, Uuid::new_v4(), 1),
        Err(AccessFailure::UnsafeFile)
    ));
    assert!(!path.exists());
}

#[test]
fn policy_loading_checks_real_file_metadata_and_bounded_content() {
    let (_directory, path) = state();
    let owner = unsafe { libc::getuid() };
    fs::write(&path, br#"{"version":1,"authorized_uid":1000}"#).unwrap();
    assert_eq!(load_policy_at(&path, owner).unwrap().authorized_uid, 1000);
    assert_eq!(
        load_policy_at(&path, owner.wrapping_add(1)),
        Err(AccessFailure::UnsafeFile)
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(load_policy_at(&path, owner), Err(AccessFailure::UnsafeFile));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&path, vec![b' '; 1025]).unwrap();
    assert_eq!(
        load_policy_at(&path, owner),
        Err(AccessFailure::InvalidPolicy)
    );
}

#[test]
fn aliases_and_special_files_cannot_be_policy_or_rate_files() {
    let (directory, path) = state();
    let owner = unsafe { libc::getuid() };
    let alias = directory.path().join("alias");
    fs::hard_link(&path, &alias).unwrap();
    assert_eq!(load_policy_at(&path, owner), Err(AccessFailure::UnsafeFile));
    assert!(matches!(
        acquire_at(&alias, owner, Uuid::new_v4(), 1),
        Err(AccessFailure::UnsafeFile)
    ));
    fs::remove_file(&alias).unwrap();
    fs::remove_file(&path).unwrap();
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert_eq!(load_policy_at(&path, owner), Err(AccessFailure::UnsafeFile));
    assert!(matches!(
        acquire_at(&path, owner, Uuid::new_v4(), 1),
        Err(AccessFailure::UnsafeFile)
    ));
}
