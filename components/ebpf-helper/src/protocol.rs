use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

pub const MAGIC: &[u8; 4] = b"AGXR";
pub const VERSION: u16 = 1;
pub const HEADER_BYTES: usize = 12;
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
pub const MAX_PACKET_BYTES: usize = HEADER_BYTES + MAX_PAYLOAD_BYTES;

pub const HELLO: u16 = 1;
pub const PROCESS_FORK: u16 = 2;
pub const PROCESS_EXEC: u16 = 3;
pub const PROCESS_EXIT: u16 = 4;
pub const HEALTH: u16 = 5;
pub const FATAL: u16 = 6;
pub const SHUTDOWN_ACK: u16 = 7;
pub const ACK: u16 = 100;
pub const SHUTDOWN_REQUEST: u16 = 101;

const KNOWN_MESSAGE_TYPES: [u16; 9] = [
    HELLO,
    PROCESS_FORK,
    PROCESS_EXEC,
    PROCESS_EXIT,
    HEALTH,
    FATAL,
    SHUTDOWN_ACK,
    ACK,
    SHUTDOWN_REQUEST,
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("packet header is invalid")]
    InvalidHeader,
    #[error("message type is unknown")]
    UnknownMessageType,
    #[error("payload exceeds protocol bound")]
    OversizedPayload,
    #[error("packet length does not match header")]
    LengthMismatch,
    #[error("payload is not canonical JSON object data")]
    InvalidPayload,
    #[error("control payload is invalid")]
    InvalidControl,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WirePacket {
    pub message_type: u16,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    Acknowledge { session_id: Uuid, sequence: u64 },
    Shutdown { session_id: Uuid },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckPayload {
    session_id: Uuid,
    sequence: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShutdownPayload {
    session_id: Uuid,
}

fn is_known(message_type: u16) -> bool {
    KNOWN_MESSAGE_TYPES.contains(&message_type)
}

fn canonical_payload(payload: &Value) -> Result<Vec<u8>, ProtocolError> {
    if !payload.is_object() {
        return Err(ProtocolError::InvalidPayload);
    }
    let encoded = serde_json::to_vec(payload).map_err(|_| ProtocolError::InvalidPayload)?;
    if encoded.len() > MAX_PAYLOAD_BYTES {
        return Err(ProtocolError::OversizedPayload);
    }
    Ok(encoded)
}

pub fn encode_packet(message_type: u16, payload: &Value) -> Result<Vec<u8>, ProtocolError> {
    if !is_known(message_type) {
        return Err(ProtocolError::UnknownMessageType);
    }
    let payload = canonical_payload(payload)?;
    let mut packet = Vec::with_capacity(HEADER_BYTES + payload.len());
    packet.extend_from_slice(MAGIC);
    packet.extend_from_slice(&VERSION.to_be_bytes());
    packet.extend_from_slice(&message_type.to_be_bytes());
    packet.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    packet.extend_from_slice(&payload);
    Ok(packet)
}

pub fn decode_packet(packet: &[u8]) -> Result<WirePacket, ProtocolError> {
    if packet.len() < HEADER_BYTES || &packet[..4] != MAGIC {
        return Err(ProtocolError::InvalidHeader);
    }
    let version = u16::from_be_bytes([packet[4], packet[5]]);
    if version != VERSION {
        return Err(ProtocolError::InvalidHeader);
    }
    let message_type = u16::from_be_bytes([packet[6], packet[7]]);
    if !is_known(message_type) {
        return Err(ProtocolError::UnknownMessageType);
    }
    let payload_len = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]) as usize;
    if payload_len > MAX_PAYLOAD_BYTES {
        return Err(ProtocolError::OversizedPayload);
    }
    if packet.len() != HEADER_BYTES + payload_len {
        return Err(ProtocolError::LengthMismatch);
    }
    let raw_payload = &packet[HEADER_BYTES..];
    let payload: Value =
        serde_json::from_slice(raw_payload).map_err(|_| ProtocolError::InvalidPayload)?;
    if canonical_payload(&payload)? != raw_payload {
        return Err(ProtocolError::InvalidPayload);
    }
    Ok(WirePacket {
        message_type,
        payload,
    })
}

pub fn decode_control(packet: &[u8]) -> Result<ControlMessage, ProtocolError> {
    let decoded = decode_packet(packet)?;
    match decoded.message_type {
        ACK => {
            let payload: AckPayload = serde_json::from_value(decoded.payload)
                .map_err(|_| ProtocolError::InvalidControl)?;
            if payload.sequence == 0 {
                return Err(ProtocolError::InvalidControl);
            }
            Ok(ControlMessage::Acknowledge {
                session_id: payload.session_id,
                sequence: payload.sequence,
            })
        }
        SHUTDOWN_REQUEST => {
            let payload: ShutdownPayload = serde_json::from_value(decoded.payload)
                .map_err(|_| ProtocolError::InvalidControl)?;
            Ok(ControlMessage::Shutdown {
                session_id: payload.session_id,
            })
        }
        _ => Err(ProtocolError::InvalidControl),
    }
}
