use super::*;
use std::{
    ffi::OsString,
    fs,
    os::unix::{
        ffi::OsStringExt,
        fs::{PermissionsExt, symlink},
    },
};

#[test]
fn regular_file_hash_and_unchanged_scan() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("demo.service"), b"abc").unwrap();
    let entries = scan_test(root.path(), true).unwrap();
    assert_eq!(
        entries["demo.service"].sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(entries["demo.service"].size_bytes, Some(3));
    assert_eq!(scan_test(root.path(), true).unwrap(), entries);
}

#[test]
fn link_is_hashed_without_reading_target() {
    let root = tempfile::tempdir().unwrap();
    symlink("/dev/null", root.path().join("masked.service")).unwrap();
    let entries = scan_test(root.path(), true).unwrap();
    assert_eq!(entries["masked.service"].kind, "symlink");
    assert_eq!(entries["masked.service"].size_bytes, None);
    assert_ne!(
        entries["masked.service"].sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn root_and_ancestor_symlinks_are_rejected() {
    let base = tempfile::tempdir().unwrap();
    fs::create_dir(base.path().join("real")).unwrap();
    symlink("real", base.path().join("alias")).unwrap();
    assert!(scan_test(&base.path().join("alias"), true).is_err());
    fs::create_dir(base.path().join("real/nested")).unwrap();
    assert!(scan_test(&base.path().join("alias/nested"), true).is_err());
}

#[test]
fn dependency_links_and_dropins_are_observed_but_unrelated_files_are_not() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("multi-user.target.wants")).unwrap();
    fs::create_dir(root.path().join("demo.service.d")).unwrap();
    fs::write(root.path().join("demo.service.d/override.conf"), b"config").unwrap();
    fs::write(root.path().join("README"), b"ignored").unwrap();
    symlink(
        "/nonexistent/demo.service",
        root.path().join("multi-user.target.wants/demo.service"),
    )
    .unwrap();
    let entries = scan_test(root.path(), true).unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.contains_key("demo.service.d/override.conf"));
    assert!(entries.contains_key("multi-user.target.wants/demo.service"));
}

#[test]
fn symlinked_dropin_directory_is_not_followed() {
    let root = tempfile::tempdir().unwrap();
    symlink("/etc", root.path().join("demo.service.d")).unwrap();
    assert_eq!(scan_test(root.path(), true), Err(ScanFailure::UnsafeEntry));
}

#[test]
fn cron_entries_are_immediate_and_regular_only() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("demo"), b"# harmless").unwrap();
    let entries = scan_test(root.path(), false).unwrap();
    assert_eq!(entries.len(), 1);
    symlink("/etc/shadow", root.path().join("unsafe")).unwrap();
    assert_eq!(scan_test(root.path(), false), Err(ScanFailure::UnsafeEntry));
}

#[test]
fn empty_and_missing_roots_are_distinct() {
    let root = tempfile::tempdir().unwrap();
    assert!(scan_test(root.path(), true).unwrap().is_empty());
    assert_eq!(
        scan_test(&root.path().join("absent"), true),
        Err(ScanFailure::MissingRoot)
    );
}

#[test]
fn file_limit_accepts_equality_and_rejects_one_extra_byte() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("demo.service"), vec![b'x'; 262144]).unwrap();
    assert_eq!(
        scan_test(root.path(), true).unwrap()["demo.service"].size_bytes,
        Some(262144)
    );
    fs::write(root.path().join("demo.service"), vec![b'x'; 262145]).unwrap();
    assert_eq!(
        scan_test(root.path(), true),
        Err(ScanFailure::LimitExceeded)
    );
}

#[test]
fn invalid_filename_encoding_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path()
            .join(OsString::from_vec(b"\xff.service".to_vec())),
        b"x",
    )
    .unwrap();
    assert_eq!(
        scan_test(root.path(), true),
        Err(ScanFailure::InvalidEncoding)
    );
}

#[test]
fn unreadable_regular_file_is_not_an_empty_complete_scan() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("demo.service");
    fs::write(&file, b"x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o0)).unwrap();
    assert_eq!(scan_test(root.path(), true), Err(ScanFailure::Unreadable));
}

#[test]
fn fifo_is_rejected_without_opening_it() {
    let root = tempfile::tempdir().unwrap();
    let name = std::ffi::CString::new(
        root.path()
            .join("fifo.service")
            .as_os_str()
            .as_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert_eq!(scan_test(root.path(), true), Err(ScanFailure::UnsafeEntry));
}

#[test]
fn entry_budget_rejects_one_extra_name_including_ignored_names() {
    let root = tempfile::tempdir().unwrap();
    for i in 0..4096 {
        fs::write(root.path().join(format!("ignored-{i}")), b"").unwrap();
    }
    assert!(scan_test(root.path(), true).unwrap().is_empty());
    fs::write(root.path().join("one-more"), b"").unwrap();
    assert_eq!(
        scan_test(root.path(), true),
        Err(ScanFailure::LimitExceeded)
    );
}

#[test]
fn aggregate_read_budget_accepts_equality_and_rejects_excess() {
    let root = tempfile::tempdir().unwrap();
    for i in 0..64 {
        fs::write(root.path().join(format!("{i}.service")), vec![b'x'; 262144]).unwrap();
    }
    assert_eq!(scan_test(root.path(), true).unwrap().len(), 64);
    fs::write(root.path().join("extra.service"), b"x").unwrap();
    assert_eq!(
        scan_test(root.path(), true),
        Err(ScanFailure::LimitExceeded)
    );
}

#[test]
fn elapsed_deadline_suppresses_a_complete_snapshot() {
    let root = tempfile::tempdir().unwrap();
    let mut budget = Budget::new();
    budget.started = Instant::now() - Duration::from_secs(6);
    assert_eq!(
        scan_directory(root.path(), true, &mut budget),
        Err(ScanFailure::ScanTimeout)
    );
}

#[test]
fn expired_budget_is_checked_before_opening_a_scope() {
    let root = tempfile::tempdir().unwrap();
    let mut budget = Budget::new();
    budget.started = Instant::now() - Duration::from_secs(6);
    assert_eq!(
        scan_directory(&root.path().join("missing"), true, &mut budget),
        Err(ScanFailure::ScanTimeout)
    );
}

#[test]
fn metadata_guard_detects_real_replacement_and_modification() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("demo.service");
    fs::write(&path, b"abc").unwrap();
    let original = File::open(&path).unwrap();
    let before = stat_fd(original.as_raw_fd()).unwrap();
    fs::write(&path, b"longer content").unwrap();
    assert!(!stable(&before, &stat_fd(original.as_raw_fd()).unwrap()));
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"abc").unwrap();
    assert!(!stable(
        &before,
        &stat_fd(File::open(&path).unwrap().as_raw_fd()).unwrap()
    ));
}

#[test]
fn format_character_in_filename_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("hidden\u{200b}.service"), b"x").unwrap();
    assert_eq!(
        scan_test(root.path(), true),
        Err(ScanFailure::InvalidEncoding)
    );
}

#[test]
fn real_device_is_rejected_before_open() {
    let root = open_root(Path::new("/dev")).unwrap();
    assert_eq!(
        entry(root.as_raw_fd(), c"null", true, &mut Budget::new()),
        Err(ScanFailure::UnsafeEntry)
    );
}

#[test]
fn real_directory_replacement_fails_the_metadata_guard() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("demo.service.d");
    fs::create_dir(&path).unwrap();
    let original = open_root(&path).unwrap();
    let before = stat_fd(original.as_raw_fd()).unwrap();
    fs::rename(&path, root.path().join("old")).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(!stable(
        &before,
        &stat_fd(open_root(&path).unwrap().as_raw_fd()).unwrap()
    ));
}

#[test]
fn standalone_file_reserves_a_cross_scope_entry_slot() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("crontab"), b"# fixture").unwrap();
    let mut budget = Budget::new();
    budget.enumerated = MAX_ENTRIES;
    assert_eq!(
        scan_single_file(root.path(), c"crontab", &mut budget),
        Err(ScanFailure::LimitExceeded)
    );
}

#[test]
fn missing_standalone_root_reports_missing_not_race() {
    let root = tempfile::tempdir().unwrap();
    assert_eq!(
        scan_single_file(root.path(), c"crontab", &mut Budget::new()),
        Err(ScanFailure::MissingRoot)
    );
}

#[test]
fn shared_deadline_never_leaves_earlier_scope_complete_with_an_invalid_interval() {
    let mut scope = ScopeSnapshot {
        scope_id: "systemd_system",
        family: "systemd",
        root_id: "systemd_system",
        scan_id: Uuid::nil(),
        boot_id: Uuid::nil(),
        started_at: String::new(),
        ended_at: String::new(),
        started_monotonic_ns: 0,
        ended_monotonic_ns: 6_000_000_000,
        collector_policy_version: 1,
        complete: true,
        failure_category: None,
        entries: BTreeMap::new(),
    };
    enforce_response_deadline(&mut scope);
    assert!(!scope.complete);
    assert_eq!(scope.failure_category, Some(ScanFailure::ScanTimeout));
}

#[test]
fn substituted_fifo_is_never_opened_for_reading() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("demo.service");
    fs::write(&path, b"abc").unwrap();
    let directory = open_root(root.path()).unwrap();
    let before = stat_at(directory.as_raw_fd(), c"demo.service").unwrap();
    fs::remove_file(&path).unwrap();
    let raw_name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(raw_name.as_ptr(), 0o600) }, 0);
    let notify_raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    assert!(notify_raw >= 0);
    let notify = unsafe { OwnedFd::from_raw_fd(notify_raw) };
    assert!(
        unsafe { libc::inotify_add_watch(notify.as_raw_fd(), raw_name.as_ptr(), libc::IN_OPEN) }
            >= 0
    );
    assert!(open_verified_regular(directory.as_raw_fd(), c"demo.service", &before).is_err());
    let mut buffer = [0u8; 256];
    let count = unsafe { libc::read(notify.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
    assert_eq!(
        count, -1,
        "a substituted FIFO was opened despite metadata rejection"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EAGAIN)
    );
}
