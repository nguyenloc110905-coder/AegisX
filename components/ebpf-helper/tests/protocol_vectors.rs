use aegisx_ebpf_helper::protocol::{
    ACK, HELLO, ProtocolError, SHUTDOWN_REQUEST, decode_control, decode_packet, encode_packet,
};
use serde::Deserialize;
use serde_json::Value;
use serde_json::json;

#[test]
fn v2_framing_is_explicit_and_v1_rejects_credentials_and_mixed_versions() {
    use aegisx_ebpf_helper::protocol::{
        CREDENTIAL_CHANGE, decode_packet_version, encode_packet_version,
    };
    let snapshot = json!({"ruid":1000,"euid":1000,"suid":1000,"fsuid":1000,
        "rgid":1000,"egid":1000,"sgid":1000,"fsgid":1000,
        "user_namespace_inum":4026531837_u32,"user_namespace_level":0});
    let mut after = snapshot.clone();
    after["euid"] = json!(0);
    let payload = json!({"session_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "sequence":1,"boot_id":"11111111-2222-3333-4444-555555555555",
        "tgid":42,"tid":43,"process_start_time_ns":100,"task_start_time_ns":200,
        "kernel_entry_time_ns":300,"kernel_event_time_ns":400,
        "before":snapshot,"after":after,"observed_fields_version":1,
        "subject_scope":"task","capture_method":"commit_creds_fexit"});
    assert!(encode_packet(CREDENTIAL_CHANGE, &payload).is_err());
    let encoded = encode_packet_version(2, CREDENTIAL_CHANGE, &payload).unwrap();
    assert_eq!(&encoded[..8], b"AGXR\0\x02\0\x08");
    assert!(decode_packet(&encoded).is_err());
    assert_eq!(decode_packet_version(2, &encoded).unwrap().payload, payload);
    assert!(decode_packet_version(1, &encoded).is_err());
    let mut invalid = payload.clone();
    invalid["before"].as_object_mut().unwrap().remove("euid");
    assert!(encode_packet_version(2, CREDENTIAL_CHANGE, &invalid).is_err());
    invalid = payload.clone();
    invalid["after"] = invalid["before"].clone();
    assert!(encode_packet_version(2, CREDENTIAL_CHANGE, &invalid).is_err());
    invalid = payload.clone();
    invalid["argv"] = json!("do not accept extra evidence");
    assert!(encode_packet_version(2, CREDENTIAL_CHANGE, &invalid).is_err());
}

#[derive(Deserialize)]
struct GoldenFile {
    protocol_version: u16,
    vectors: Vec<GoldenVector>,
}

#[derive(Deserialize)]
struct GoldenVector {
    name: String,
    message_type: u16,
    payload: Value,
    packet_hex: String,
}

#[test]
fn v3_vectors_preserve_framing_and_independent_feature_status() {
    use aegisx_ebpf_helper::protocol::{decode_packet_version, encode_packet_version};
    let golden: GoldenFile =
        serde_json::from_str(include_str!("../protocol/golden-v3.json")).unwrap();
    assert_eq!(golden.protocol_version, 3);
    for vector in golden.vectors {
        let packet = hex::decode(vector.packet_hex).unwrap();
        assert_eq!(
            encode_packet_version(3, vector.message_type, &vector.payload).unwrap(),
            packet,
            "{}",
            vector.name
        );
        assert_eq!(
            decode_packet_version(3, &packet).unwrap().payload,
            vector.payload
        );
        assert!(decode_packet_version(1, &packet).is_err());
        assert!(decode_packet_version(2, &packet).is_err());
    }
}

#[test]
fn v3_rejects_false_metadata_and_inconsistent_feature_counters() {
    use aegisx_ebpf_helper::protocol::encode_packet_version;
    let golden: GoldenFile =
        serde_json::from_str(include_str!("../protocol/golden-v3.json")).unwrap();
    let exec = &golden
        .vectors
        .iter()
        .find(|v| v.name == "exec")
        .unwrap()
        .payload;
    for (field, value) in [
        ("version", json!(1)),
        ("inode", json!(true)),
        ("file_type", json!(0o100755)),
        ("filesystem_magic", Value::Null),
        ("identity_scope", json!("userspace_stat")),
        ("extra", json!(1)),
    ] {
        let mut bad = exec.clone();
        bad["exec_file_provenance"][field] = value;
        assert!(encode_packet_version(3, 3, &bad).is_err(), "{field}");
    }
    let mut missing = exec.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("exec_file_provenance");
    assert!(encode_packet_version(3, 3, &missing).is_err());
    for vector in golden
        .vectors
        .iter()
        .filter(|v| [1, 5].contains(&v.message_type))
    {
        for field in ["credentials", "provenance"] {
            let mut bad = vector.payload.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert!(encode_packet_version(3, vector.message_type, &bad).is_err());
        }
        let mut bad = vector.payload.clone();
        bad["provenance"]["extra"] = json!(true);
        assert!(encode_packet_version(3, vector.message_type, &bad).is_err());
    }
    let health = &golden
        .vectors
        .iter()
        .find(|v| v.name == "health_active")
        .unwrap()
        .payload;
    for (field, value) in [
        ("attempted", json!(2)),
        ("available", json!(true)),
        ("unknown", json!(-1)),
    ] {
        let mut bad = health.clone();
        bad["provenance"][field] = value;
        assert!(encode_packet_version(3, 5, &bad).is_err());
    }
    for vector in golden
        .vectors
        .iter()
        .filter(|v| [2, 4].contains(&v.message_type))
    {
        let mut bad = vector.payload.clone();
        bad["exec_file_provenance"] = Value::Null;
        assert!(encode_packet_version(3, vector.message_type, &bad).is_err());
    }
}

#[test]
fn v2_vectors_roundtrip_without_changing_v1_golden_contract() {
    use aegisx_ebpf_helper::protocol::{decode_packet_version, encode_packet_version};
    let golden: GoldenFile =
        serde_json::from_str(include_str!("../protocol/golden-v2.json")).unwrap();
    assert_eq!(golden.protocol_version, 2);
    for vector in golden.vectors {
        let packet = hex::decode(vector.packet_hex).unwrap();
        let decoded = decode_packet_version(2, &packet).unwrap();
        assert_eq!(decoded.message_type, vector.message_type, "{}", vector.name);
        assert_eq!(decoded.payload, vector.payload, "{}", vector.name);
        assert_eq!(
            encode_packet_version(2, vector.message_type, &vector.payload).unwrap(),
            packet,
            "{}",
            vector.name
        );
        assert!(decode_packet(&packet).is_err(), "{}", vector.name);
    }
}

#[test]
fn v2_hello_and_health_reject_unknown_fields_and_inconsistent_coverage() {
    use aegisx_ebpf_helper::protocol::encode_packet_version;
    let golden: GoldenFile =
        serde_json::from_str(include_str!("../protocol/golden-v2.json")).unwrap();
    let hello = golden
        .vectors
        .iter()
        .find(|v| v.name == "hello_credentials_active")
        .unwrap();
    let health = golden
        .vectors
        .iter()
        .find(|v| v.name == "health_components_separate")
        .unwrap();
    for vector in [hello, health] {
        let mut extra = vector.payload.clone();
        extra["untrusted"] = json!(true);
        assert!(encode_packet_version(2, vector.message_type, &extra).is_err());
        let mut inconsistent = vector.payload.clone();
        inconsistent["credentials"]["reason"] = json!("unsupported");
        assert!(encode_packet_version(2, vector.message_type, &inconsistent).is_err());
        let mut missing_reason = vector.payload.clone();
        missing_reason["credentials"]
            .as_object_mut()
            .unwrap()
            .remove("reason");
        assert!(encode_packet_version(2, vector.message_type, &missing_reason).is_err());
    }
    let mut bad = health.payload.clone();
    bad["credentials"]["consumed"] = json!(2);
    assert!(encode_packet_version(2, 5, &bad).is_err());
    bad = health.payload.clone();
    bad["credentials"]["last_credential_sequence"] = json!(3);
    assert!(encode_packet_version(2, 5, &bad).is_err());
}

#[test]
fn rust_accepts_and_reproduces_every_python_v1_golden_vector() {
    let golden: GoldenFile = serde_json::from_str(include_str!("../protocol/golden-v1.json"))
        .expect("golden JSON must parse");
    assert_eq!(golden.protocol_version, 1);

    for vector in golden.vectors {
        let packet = hex::decode(&vector.packet_hex).expect("packet hex must decode");
        let decoded = decode_packet(&packet).unwrap_or_else(|error| {
            panic!("{} failed to decode: {error}", vector.name);
        });
        assert_eq!(decoded.message_type, vector.message_type, "{}", vector.name);
        assert_eq!(decoded.payload, vector.payload, "{}", vector.name);
        assert_eq!(
            encode_packet(vector.message_type, &vector.payload).expect("packet must encode"),
            packet,
            "{}",
            vector.name,
        );
    }
}

#[test]
fn protocol_rejects_malformed_and_noncanonical_packets() {
    let valid = hex::decode(
        "4147585200010065000000357b2273657373696f6e5f6964223a2261616161616161612d626262622d636363632d646464642d656565656565656565656565227d",
    )
    .unwrap();
    for malformed in [
        Vec::new(),
        valid[..11].to_vec(),
        [b"BAD!".as_slice(), &valid[4..]].concat(),
        [valid[..11].as_ref(), &[0xff]].concat(),
    ] {
        assert!(decode_packet(&malformed).is_err());
    }

    let noncanonical = b"{\"session_id\" : \"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\"}";
    let mut packet = Vec::from(*b"AGXR");
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&101_u16.to_be_bytes());
    packet.extend_from_slice(&(noncanonical.len() as u32).to_be_bytes());
    packet.extend_from_slice(noncanonical);
    assert!(decode_packet(&packet).is_err());
}

#[test]
fn control_decoder_rejects_data_messages_and_malformed_controls() {
    let session_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    let hello = encode_packet(HELLO, &json!({"session_id": session_id})).unwrap();
    assert_eq!(decode_control(&hello), Err(ProtocolError::InvalidControl));

    let zero_ack = encode_packet(ACK, &json!({"sequence": 0, "session_id": session_id})).unwrap();
    assert_eq!(
        decode_control(&zero_ack),
        Err(ProtocolError::InvalidControl)
    );

    let unknown_field = encode_packet(
        SHUTDOWN_REQUEST,
        &json!({"extra": true, "session_id": session_id}),
    )
    .unwrap();
    assert_eq!(
        decode_control(&unknown_field),
        Err(ProtocolError::InvalidControl)
    );

    let missing_session = encode_packet(ACK, &json!({"sequence": 1})).unwrap();
    assert_eq!(
        decode_control(&missing_session),
        Err(ProtocolError::InvalidControl)
    );
}
