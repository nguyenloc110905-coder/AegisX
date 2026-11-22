use aegisx_ebpf_helper::probe::BpfLifecycleRecord;
use aegisx_ebpf_helper::provenance::decode_provenance_record;

// The enriched record is the 584-byte lifecycle record followed by the 64-byte
// provenance extension (648 total). EXT is where the extension begins.
const RECORD_BYTES: usize = 648;
const EXT: usize = 584;

fn record(kind: u32) -> [u8; RECORD_BYTES] {
    let mut data = [0; RECORD_BYTES];
    data[0..8].copy_from_slice(&2000_u64.to_ne_bytes());
    data[8..16].copy_from_slice(&1000_u64.to_ne_bytes());
    data[16..20].copy_from_slice(&kind.to_ne_bytes());
    data[20..24].copy_from_slice(&42_u32.to_ne_bytes());
    data[24..28].copy_from_slice(&42_u32.to_ne_bytes());
    if kind == 2 {
        for (offset, value) in [
            (EXT, 2_u32),
            (EXT + 4, 1),
            (EXT + 12, 4095),
            (EXT + 16, 1048575),
            (EXT + 20, 32768),
        ] {
            data[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        }
        data[EXT + 24..EXT + 32].copy_from_slice(&u64::MAX.to_ne_bytes());
        data[EXT + 32..EXT + 40].copy_from_slice(&(u32::MAX as u64).to_ne_bytes());
        data[EXT + 40..EXT + 48].copy_from_slice(&0x9123683E_u64.to_ne_bytes());
    }
    data
}

#[test]
fn enriched_decoder_preserves_exact_u64_metadata_and_legacy_layout() {
    assert_eq!(std::mem::size_of::<BpfLifecycleRecord>(), 584);
    let observed = decode_provenance_record(&record(2)).unwrap();
    assert_eq!(observed.lifecycle.pid, 42);
    let metadata = serde_json::to_value(observed.exec_file_provenance.unwrap()).unwrap();
    assert_eq!(
        metadata,
        serde_json::json!({
            "version":2,"state":"available","reason":"none",
            "identity_scope":"kernel_inode_superblock","filesystem_magic":2435016766_u64,
            "capture_method":"sched_process_exec_bprm_file","scope":"final_bprm_file",
            "dev_major":4095,"dev_minor":1048575,"file_type":32768,
            "inode":18446744073709551615_u64,"link_count":4294967295_u64
        })
    );
}

#[test]
fn missing_and_failed_reads_remain_unknown_without_scalar_fields() {
    for reason in [1_u32, 2] {
        let mut data = record(2);
        data[EXT + 4..RECORD_BYTES].fill(0);
        data[EXT + 4..EXT + 8].copy_from_slice(&2_u32.to_ne_bytes());
        data[EXT + 8..EXT + 12].copy_from_slice(&reason.to_ne_bytes());
        let observed = decode_provenance_record(&data).unwrap();
        assert_eq!(observed.lifecycle.pid, 42);
        let metadata = serde_json::to_value(observed.exec_file_provenance.unwrap()).unwrap();
        assert_eq!(metadata["state"], "unknown");
        assert_eq!(
            metadata["reason"],
            if reason == 1 {
                "read_failure"
            } else {
                "missing_file"
            }
        );
        assert!(metadata.get("inode").is_none());
        assert!(metadata.get("dev_major").is_none());
    }
}

#[test]
fn fork_exit_require_zero_extension_not_fake_provenance() {
    for kind in [1, 3] {
        let mut data = record(kind);
        assert!(
            decode_provenance_record(&data)
                .unwrap()
                .exec_file_provenance
                .is_none()
        );
        data[EXT] = 1;
        assert!(decode_provenance_record(&data).is_err());
    }
}

#[test]
fn malformed_extensions_fail_closed_at_every_bounded_field() {
    for (offset, value) in [
        (EXT, 0_u32),
        (EXT, 1),
        (EXT + 4, 0),
        (EXT + 4, 4),
        (EXT + 8, 1),
        (EXT + 12, 4096),
        (EXT + 16, 1048576),
        (EXT + 20, 33261),
        (EXT + 20, 0),
        (EXT + 48, 1),
        (EXT + 60, 1),
    ] {
        let mut data = record(2);
        data[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        assert!(
            decode_provenance_record(&data).is_err(),
            "offset {offset}, value {value}"
        );
    }
    let mut data = record(2);
    data[EXT + 32..EXT + 40].copy_from_slice(&(u32::MAX as u64 + 1).to_ne_bytes());
    assert!(decode_provenance_record(&data).is_err());
    for length in [0, EXT - 1, EXT, RECORD_BYTES - 1, RECORD_BYTES + 1] {
        assert!(decode_provenance_record(&vec![0; length]).is_err());
    }
    let mut data = record(2);
    data[44] = 1;
    assert!(decode_provenance_record(&data).is_err());
}

#[test]
fn unknown_and_unavailable_never_accept_zero_filled_success_or_extra_scalars() {
    for (state, reason, expected) in [(2_u32, 1_u32, "unknown"), (3, 3, "unavailable")] {
        let mut data = record(2);
        data[EXT + 4..RECORD_BYTES].fill(0);
        data[EXT + 4..EXT + 8].copy_from_slice(&state.to_ne_bytes());
        data[EXT + 8..EXT + 12].copy_from_slice(&reason.to_ne_bytes());
        let metadata = serde_json::to_value(
            decode_provenance_record(&data)
                .unwrap()
                .exec_file_provenance
                .unwrap(),
        )
        .unwrap();
        assert_eq!(metadata["state"], expected);
        for offset in [EXT + 12, EXT + 16, EXT + 20, EXT + 24, EXT + 32, EXT + 40] {
            data[offset] = 1;
            assert!(decode_provenance_record(&data).is_err());
            data[offset] = 0;
        }
        data[EXT + 8..EXT + 12].fill(0);
        assert!(decode_provenance_record(&data).is_err());
    }
}
