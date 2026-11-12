use aegisx_ebpf_helper::file_writes::{FileWriteError, FileWriteRecord, FileWriteScope};

fn valid() -> FileWriteRecord {
    FileWriteRecord {
        observed_ns: 400,
        leader_start_ns: 100,
        task_start_ns: 200,
        written_bytes: 8,
        inode: 123,
        filesystem_magic: 0xef53,
        tgid: 42,
        tid: 43,
        dev_major: 8,
        dev_minor: 1,
        inode_generation: 0,
        file_type: 0o100000,
        version: 1,
        reserved: 0,
    }
}

#[test]
fn positive_completed_write_accepts_worker_threads_and_exact_abi() {
    assert_eq!(std::mem::size_of::<FileWriteRecord>(), 80);
    assert_eq!(std::mem::offset_of!(FileWriteRecord, tgid), 48);
    assert_eq!(std::mem::offset_of!(FileWriteRecord, version), 72);
    assert!(valid().validate().is_ok());
}

#[test]
fn decoder_preserves_hand_encoded_bytes_without_alignment_assumptions() {
    let mut bytes = Vec::new();
    for value in [400_u64, 100, 200, 8, 123, 0xef53] {
        bytes.extend(value.to_ne_bytes());
    }
    for value in [42_u32, 43, 8, 1, 0, 0o100000, 1, 0] {
        bytes.extend(value.to_ne_bytes());
    }
    let mut unaligned = vec![0];
    unaligned.extend(&bytes);
    let decoded = FileWriteRecord::from_ne_bytes(&unaligned[1..]).unwrap();
    assert_eq!(decoded.written_bytes, 8);
    assert_eq!(decoded.tid, 43);
    assert_eq!(decoded.inode, 123);
    assert_eq!(decoded.filesystem_magic, 0xef53);
    for length in [0, 79, 81] {
        assert!(FileWriteRecord::from_ne_bytes(&vec![0; length]).is_err());
    }
    bytes[72..76].copy_from_slice(&2_u32.to_ne_bytes());
    assert!(FileWriteRecord::from_ne_bytes(&bytes).is_err());
}

#[test]
fn empty_error_shaped_or_incomplete_evidence_is_rejected() {
    let r = valid();
    for bad in [
        FileWriteRecord {
            written_bytes: 0,
            ..r
        },
        FileWriteRecord {
            written_bytes: u64::MAX,
            ..r
        },
        FileWriteRecord { inode: 0, ..r },
        FileWriteRecord {
            filesystem_magic: 0,
            ..r
        },
        FileWriteRecord { tgid: 0, ..r },
        FileWriteRecord { tid: u32::MAX, ..r },
        FileWriteRecord {
            leader_start_ns: 0,
            ..r
        },
        FileWriteRecord {
            task_start_ns: 99,
            ..r
        },
        FileWriteRecord {
            observed_ns: 199,
            ..r
        },
        FileWriteRecord {
            observed_ns: u64::MAX,
            ..r
        },
        FileWriteRecord {
            file_type: 0o040000,
            ..r
        },
        FileWriteRecord { version: 2, ..r },
        FileWriteRecord { reserved: 1, ..r },
    ] {
        assert_eq!(bad.validate(), Err(FileWriteError::Malformed));
    }
}

#[test]
fn scope_requires_exact_nonzero_process_incarnation() {
    assert!(
        FileWriteScope {
            tgid: 42,
            leader_start_ns: 100
        }
        .validate()
        .is_ok()
    );
    for scope in [
        FileWriteScope {
            tgid: 0,
            leader_start_ns: 100,
        },
        FileWriteScope {
            tgid: u32::MAX,
            leader_start_ns: 100,
        },
        FileWriteScope {
            tgid: 42,
            leader_start_ns: 0,
        },
        FileWriteScope {
            tgid: 42,
            leader_start_ns: u64::MAX,
        },
    ] {
        assert_eq!(scope.validate(), Err(FileWriteError::InvalidScope));
    }
}

#[test]
fn scope_rejects_pid_reuse_and_other_process_but_accepts_its_threads() {
    let scope = FileWriteScope {
        tgid: 42,
        leader_start_ns: 100,
    };
    assert!(scope.accepts(valid()).is_ok());
    for wrong in [
        FileWriteRecord {
            tgid: 41,
            ..valid()
        },
        FileWriteRecord {
            leader_start_ns: 101,
            ..valid()
        },
        FileWriteRecord {
            reserved: 1,
            ..valid()
        },
    ] {
        assert_eq!(scope.accepts(wrong), Err(FileWriteError::Malformed));
    }
}

#[test]
fn invalid_scope_is_rejected_before_privileged_object_loading() {
    use aegisx_ebpf_helper::file_writes::FileWriteCollector;
    for scope in [
        FileWriteScope {
            tgid: 0,
            leader_start_ns: 1,
        },
        FileWriteScope {
            tgid: 42,
            leader_start_ns: 0,
        },
    ] {
        assert!(matches!(
            FileWriteCollector::load_and_attach(scope),
            Err(FileWriteError::InvalidScope)
        ));
    }
}

#[test]
fn decoder_rejects_device_components_the_kernel_producer_cannot_encode() {
    for record in [
        FileWriteRecord {
            dev_major: 4096,
            ..valid()
        },
        FileWriteRecord {
            dev_minor: 1 << 20,
            ..valid()
        },
    ] {
        assert_eq!(record.validate(), Err(FileWriteError::Malformed));
    }
    assert!(
        FileWriteRecord {
            dev_major: 4095,
            dev_minor: (1 << 20) - 1,
            ..valid()
        }
        .validate()
        .is_ok()
    );
}
