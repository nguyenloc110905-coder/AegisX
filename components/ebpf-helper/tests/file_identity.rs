use std::collections::HashSet;

use aegisx_ebpf_helper::file_identity::{FileIdentityError, FileIdentityScope, ext4_file_key};
use aegisx_ebpf_helper::file_writes::FileWriteRecord;
use uuid::Uuid;

fn scope() -> FileIdentityScope {
    FileIdentityScope {
        boot_id: Uuid::from_u128(1),
        session_id: Uuid::from_u128(2),
    }
}

fn record() -> FileWriteRecord {
    FileWriteRecord {
        observed_ns: 400,
        leader_start_ns: 100,
        task_start_ns: 100,
        written_bytes: 8,
        inode: 123,
        filesystem_magic: 0xef53,
        tgid: 42,
        tid: 42,
        dev_major: 8,
        dev_minor: 1,
        inode_generation: 7,
        file_type: 0o100000,
        version: 2,
        reserved: 0,
        filesystem_uuid: [1; 16],
        filesystem_driver: 1,
        identity_reserved: 0,
    }
}

#[test]
fn repeat_writes_and_other_writers_to_same_object_do_not_inflate_file_count() {
    let first = ext4_file_key(scope(), record()).unwrap();
    let second = ext4_file_key(
        scope(),
        FileWriteRecord {
            written_bytes: 4,
            observed_ns: 500,
            tgid: 52,
            tid: 52,
            ..record()
        },
    )
    .unwrap();
    assert_eq!(first, second);
    assert_eq!(HashSet::from([first, second]).len(), 1);
}

#[test]
fn different_inode_generation_device_filesystem_or_capture_scope_stays_separate() {
    let first = ext4_file_key(scope(), record()).unwrap();
    for different in [
        FileWriteRecord {
            inode: 124,
            ..record()
        },
        FileWriteRecord {
            inode_generation: 8,
            ..record()
        },
        FileWriteRecord {
            dev_minor: 2,
            ..record()
        },
        FileWriteRecord {
            filesystem_uuid: [2; 16],
            ..record()
        },
    ] {
        assert_ne!(first, ext4_file_key(scope(), different).unwrap());
    }
    for other_scope in [
        FileIdentityScope {
            boot_id: Uuid::from_u128(3),
            ..scope()
        },
        FileIdentityScope {
            session_id: Uuid::from_u128(4),
            ..scope()
        },
    ] {
        assert_ne!(first, ext4_file_key(other_scope, record()).unwrap());
    }
}

#[test]
fn btrfs_or_missing_evidence_never_becomes_a_distinct_file_key() {
    for (input, error) in [
        (
            FileWriteRecord {
                filesystem_magic: 0x9123683e,
                ..record()
            },
            FileIdentityError::UnsupportedFilesystem,
        ),
        (
            FileWriteRecord {
                version: 1,
                filesystem_uuid: [0; 16],
                filesystem_driver: 0,
                ..record()
            },
            FileIdentityError::LegacyMetadata,
        ),
        (
            FileWriteRecord {
                filesystem_uuid: [0; 16],
                ..record()
            },
            FileIdentityError::MissingUuid,
        ),
        (
            FileWriteRecord {
                inode_generation: 0,
                ..record()
            },
            FileIdentityError::MissingGeneration,
        ),
        (
            FileWriteRecord {
                filesystem_driver: 0,
                ..record()
            },
            FileIdentityError::MissingDriver,
        ),
        (
            FileWriteRecord {
                written_bytes: 0,
                ..record()
            },
            FileIdentityError::Malformed,
        ),
    ] {
        assert_eq!(ext4_file_key(scope(), input), Err(error));
    }
    for invalid in [
        FileIdentityScope {
            boot_id: Uuid::nil(),
            ..scope()
        },
        FileIdentityScope {
            session_id: Uuid::nil(),
            ..scope()
        },
    ] {
        assert_eq!(
            ext4_file_key(invalid, record()),
            Err(FileIdentityError::InvalidScope)
        );
    }
}

#[test]
fn ext2_ext3_magic_collision_cannot_claim_the_ext4_driver_adapter() {
    let input = FileWriteRecord {
        filesystem_driver: 2,
        ..record()
    };
    assert_eq!(
        ext4_file_key(scope(), input),
        Err(FileIdentityError::UnsupportedFilesystem)
    );
}
