use aegisx_ebpf_helper::credentials::{BpfCredentialRecord, CredentialSnapshot};
use aegisx_ebpf_helper::session::{MAX_UNACKNOWLEDGED, Session, SessionError};
use uuid::Uuid;

#[test]
fn credential_internal_failure_is_local_but_corrupt_records_are_transport_fatal() {
    use aegisx_ebpf_helper::bpf::{CollectorError, credential_failure_category};
    assert_eq!(
        credential_failure_category(&CollectorError::Synchronization),
        Some("capture_failure")
    );
    assert_eq!(
        credential_failure_category(&CollectorError::Counter(
            libbpf_rs::Error::from_raw_os_error(libc::EIO)
        )),
        Some("capture_failure")
    );
    assert_eq!(
        credential_failure_category(&CollectorError::MalformedRecord),
        None
    );
}

#[test]
fn credential_collector_rejects_a_nonfixed_ring_before_attempting_privileged_load() {
    use aegisx_ebpf_helper::bpf::{CollectorError, CredentialCollector};
    assert!(matches!(
        CredentialCollector::load_and_attach(4096),
        Err(CollectorError::InvalidRingSize)
    ));
}

fn record() -> BpfCredentialRecord {
    BpfCredentialRecord {
        entry_ns: 300,
        return_ns: 400,
        leader_start_ns: 100,
        task_start_ns: 200,
        kind: 4,
        tgid: 42,
        tid: 43,
        reserved: 0,
        before: CredentialSnapshot {
            euid: 1000,
            user_namespace_inum: 7,
            ..Default::default()
        },
        after: CredentialSnapshot {
            euid: 0,
            user_namespace_inum: 7,
            ..Default::default()
        },
    }
}

#[test]
fn credential_record_abi_is_128_bytes_and_accepts_a_nonleader_change() {
    assert_eq!(std::mem::size_of::<BpfCredentialRecord>(), 128);
    assert_eq!(std::mem::offset_of!(BpfCredentialRecord, before), 48);
    assert_eq!(std::mem::offset_of!(BpfCredentialRecord, after), 88);
    assert!(record().validate().is_ok());
}

#[test]
fn credential_record_rejects_noop_incomplete_identity_and_invalid_time() {
    let valid = record();
    for invalid in [
        BpfCredentialRecord {
            after: valid.before,
            ..valid
        },
        BpfCredentialRecord { tid: 0, ..valid },
        BpfCredentialRecord {
            tgid: u32::MAX,
            ..valid
        },
        BpfCredentialRecord {
            task_start_ns: 301,
            ..valid
        },
        BpfCredentialRecord {
            entry_ns: 401,
            ..valid
        },
        BpfCredentialRecord {
            return_ns: u64::MAX,
            ..valid
        },
        BpfCredentialRecord {
            reserved: 1,
            ..valid
        },
        BpfCredentialRecord { kind: 1, ..valid },
    ] {
        assert!(invalid.validate().is_err());
    }
}

#[test]
fn credential_native_decoder_checks_length_and_offsets_without_alignment_assumptions() {
    let mut bytes = [0_u8; 128];
    for (offset, value) in [(0, 300_u64), (8, 400), (16, 100), (24, 200)] {
        bytes[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
    }
    for (offset, value) in [
        (32, 4_u32),
        (36, 42),
        (40, 43),
        (52, 1000),
        (80, 7),
        (120, 7),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }
    let parsed = BpfCredentialRecord::from_ne_bytes(&bytes).unwrap();
    assert_eq!(parsed.tid, 43);
    assert_eq!(parsed.before.euid, 1000);
    assert_eq!(parsed.after.euid, 0);
    assert!(BpfCredentialRecord::from_ne_bytes(&bytes[..127]).is_err());
    bytes[44] = 1;
    assert!(BpfCredentialRecord::from_ne_bytes(&bytes).is_err());
}

#[test]
fn credential_sequence_does_not_change_lifecycle_watermark() {
    let mut session = Session::new(Uuid::nil());
    assert_eq!(session.record_lifecycle().unwrap(), 1);
    assert_eq!(session.record_credential().unwrap(), 2);
    assert_eq!(session.last_lifecycle_sequence(), 1);
    assert_eq!(session.last_credential_sequence(), 2);
    assert_eq!(session.unacknowledged(), 2);
    session.acknowledge(1).unwrap();
    assert_eq!(session.unacknowledged(), 1);
    session.acknowledge(2).unwrap();
    assert_eq!(session.unacknowledged(), 0);
}

#[test]
fn ack_bound_covers_both_data_kinds() {
    let mut session = Session::new(Uuid::nil());
    for index in 0..MAX_UNACKNOWLEDGED {
        if index % 2 == 0 {
            session.record_lifecycle()
        } else {
            session.record_credential()
        }
        .unwrap();
    }
    assert_eq!(
        session.record_credential(),
        Err(SessionError::UnacknowledgedLimit)
    );
    assert_eq!(
        session.record_lifecycle(),
        Err(SessionError::UnacknowledgedLimit)
    );
}
