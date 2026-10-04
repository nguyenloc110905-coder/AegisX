use aegisx_ebpf_helper::protocol::{
    ACK, HELLO, ProtocolError, SHUTDOWN_REQUEST, decode_control, decode_packet, encode_packet,
};
use serde::Deserialize;
use serde_json::Value;
use serde_json::json;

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
