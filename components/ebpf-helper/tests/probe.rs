use std::mem::{align_of, size_of};

use aegisx_ebpf_helper::bpf::CollectorError;
use aegisx_ebpf_helper::probe::{
    BpfLifecycleRecord, DEFAULT_RING_BYTES, MAX_RING_BYTES, MIN_RING_BYTES, ProbeFacts,
    UnsupportedReason, evaluate_support, parse_kernel_release, validate_ring_size,
};

fn supported_facts() -> ProbeFacts {
    ProbeFacts {
        kernel_major: 6,
        kernel_minor: 12,
        architecture: "x86_64".to_owned(),
        little_endian: true,
        btf_readable: true,
        ring_buffer: true,
        typed_tracepoints: true,
        task_identity_fields: true,
    }
}

#[test]
fn probe_accepts_only_the_approved_platform_contract() {
    assert_eq!(evaluate_support(&supported_facts()), Ok(()));

    let mut facts = supported_facts();
    facts.kernel_major = 5;
    facts.kernel_minor = 7;
    assert_eq!(
        evaluate_support(&facts),
        Err(UnsupportedReason::KernelTooOld)
    );

    let mut facts = supported_facts();
    facts.architecture = "riscv64".to_owned();
    assert_eq!(
        evaluate_support(&facts),
        Err(UnsupportedReason::Architecture)
    );

    let mut facts = supported_facts();
    facts.little_endian = false;
    assert_eq!(evaluate_support(&facts), Err(UnsupportedReason::Endian));

    for (change, expected) in [
        ("btf", UnsupportedReason::KernelBtf),
        ("ring", UnsupportedReason::RingBuffer),
        ("tracepoints", UnsupportedReason::TypedTracepoints),
        ("identity", UnsupportedReason::TaskIdentityFields),
    ] {
        let mut facts = supported_facts();
        match change {
            "btf" => facts.btf_readable = false,
            "ring" => facts.ring_buffer = false,
            "tracepoints" => facts.typed_tracepoints = false,
            "identity" => facts.task_identity_fields = false,
            _ => unreachable!(),
        }
        assert_eq!(evaluate_support(&facts), Err(expected));
    }
}

#[test]
fn kernel_release_parser_is_strict_about_major_and_minor_numbers() {
    assert_eq!(parse_kernel_release("5.8.0-1"), Some((5, 8)));
    assert_eq!(parse_kernel_release("7.1.9-200.fc44.x86_64"), Some((7, 1)));
    assert_eq!(parse_kernel_release("5"), None);
    assert_eq!(parse_kernel_release("linux.6.8"), None);
}

#[test]
fn ring_size_is_bounded_and_power_of_two() {
    assert_eq!(DEFAULT_RING_BYTES, 8 * 1024 * 1024);
    for valid in [MIN_RING_BYTES, DEFAULT_RING_BYTES, MAX_RING_BYTES] {
        assert_eq!(validate_ring_size(valid), Ok(valid));
    }
    for invalid in [0, MIN_RING_BYTES - 1, 3 * 1024 * 1024, MAX_RING_BYTES + 1] {
        assert!(validate_ring_size(invalid).is_err());
    }
}

#[test]
fn rust_record_layout_matches_the_fixed_c_abi() {
    assert_eq!(size_of::<BpfLifecycleRecord>(), 584);
    assert_eq!(align_of::<BpfLifecycleRecord>(), 8);

    let record = BpfLifecycleRecord::default();
    let base = (&raw const record).cast::<u8>() as usize;
    assert_eq!((&raw const record.event_boottime_ns) as usize - base, 0);
    assert_eq!(
        (&raw const record.process_start_boottime_ns) as usize - base,
        8
    );
    assert_eq!((&raw const record.kind) as usize - base, 16);
    assert_eq!((&raw const record.pid) as usize - base, 20);
    assert_eq!((&raw const record.tgid) as usize - base, 24);
    assert_eq!((&raw const record.parent_tgid) as usize - base, 28);
    assert_eq!((&raw const record.uid) as usize - base, 32);
    assert_eq!((&raw const record.exit_code) as usize - base, 36);
    assert_eq!((&raw const record.signal) as usize - base, 40);
    assert_eq!((&raw const record.reserved) as usize - base, 44);
    assert_eq!((&raw const record.comm) as usize - base, 48);
    assert_eq!((&raw const record.executable) as usize - base, 64);
    assert_eq!((&raw const record.cmdline_len) as usize - base, 320);
    assert_eq!((&raw const record.cmdline) as usize - base, 324);
}

#[test]
fn record_decoder_rejects_wrong_size_identity_order_and_reserved_data() {
    assert!(BpfLifecycleRecord::from_ne_bytes(&[0; 583]).is_err());

    let mut bytes = [0_u8; 584];
    bytes[0..8].copy_from_slice(&20_u64.to_ne_bytes());
    bytes[8..16].copy_from_slice(&10_u64.to_ne_bytes());
    bytes[16..20].copy_from_slice(&1_u32.to_ne_bytes());
    bytes[20..24].copy_from_slice(&42_u32.to_ne_bytes());
    bytes[24..28].copy_from_slice(&42_u32.to_ne_bytes());
    assert!(BpfLifecycleRecord::from_ne_bytes(&bytes).is_ok());

    bytes[24..28].copy_from_slice(&43_u32.to_ne_bytes());
    assert!(BpfLifecycleRecord::from_ne_bytes(&bytes).is_err());
    bytes[24..28].copy_from_slice(&42_u32.to_ne_bytes());
    bytes[44..48].copy_from_slice(&1_u32.to_ne_bytes());
    assert!(BpfLifecycleRecord::from_ne_bytes(&bytes).is_err());
}

#[test]
fn collector_failures_map_to_bounded_protocol_categories() {
    let denied = CollectorError::Load(libbpf_rs::Error::from_raw_os_error(libc::EPERM));
    assert_eq!(denied.fatal_category(), "PERMISSION_DENIED");

    let attach = CollectorError::Attach(libbpf_rs::Error::from_raw_os_error(libc::EINVAL));
    assert_eq!(attach.fatal_category(), "BPF_ATTACH_FAILED");

    let load = CollectorError::Load(libbpf_rs::Error::from_raw_os_error(libc::EINVAL));
    assert_eq!(load.fatal_category(), "BPF_LOAD_FAILED");
    assert_eq!(
        CollectorError::MissingMap.fatal_category(),
        "INTERNAL_ERROR"
    );
}
