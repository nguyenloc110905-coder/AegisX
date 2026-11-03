#[path = "support/provenance_oracle.rs"]
mod oracle;
use oracle::kernel_device_from_mountinfo;

#[test]
fn oracle_reports_superblock_device_not_a_userspace_device_guess() {
    let fdinfo = "pos:\t0\nflags:\t0100000\nmnt_id:\t22\nino:\t4031\n";
    let mounts =
        "21 1 0:39 / /tmp rw - tmpfs tmpfs rw\n22 1 0:32 /root / rw - btrfs /dev/vda3 rw\n";
    assert_eq!(kernel_device_from_mountinfo(fdinfo, mounts), Ok((0, 32)));
}

#[test]
fn oracle_rejects_missing_ambiguous_and_malformed_evidence() {
    let valid = "22 1 0:32 /root / rw - btrfs /dev/vda3 rw\n";
    for (fdinfo, mounts) in [
        ("", valid),
        ("mnt_id: invalid", valid),
        ("mnt_id: 0", valid),
        ("mnt_id: 22\nmnt_id: 22", valid),
        ("mnt_id: 22", ""),
        ("mnt_id: 22", "22 1 bad / / rw - btrfs x rw"),
        ("mnt_id: 22", "22 1 0:32"),
        (
            "mnt_id: 22",
            "22 1 0:32 / / rw - btrfs x rw\n22 1 0:32 / / rw - btrfs x rw",
        ),
        ("mnt_id: 22", "22 1 4096:0 / / rw - btrfs x rw"),
        ("mnt_id: 22", "22 1 0:1048576 / / rw - btrfs x rw"),
    ] {
        assert!(
            kernel_device_from_mountinfo(fdinfo, mounts).is_err(),
            "{fdinfo} {mounts}"
        );
    }
}
