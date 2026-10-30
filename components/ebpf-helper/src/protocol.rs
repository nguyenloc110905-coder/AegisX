use serde::{Deserialize, Serialize};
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
pub const CREDENTIAL_CHANGE: u16 = 8;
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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CredentialStartup {
    requested: bool,
    state: String,
    reason: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HelloV2<C = CredentialStartup> {
    boot_id: Uuid,
    session_id: Uuid,
    helper_version: String,
    protocol_version: u16,
    supported_hooks: Vec<String>,
    credentials: C,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CredentialHealthV2 {
    state: String,
    reason: Option<String>,
    produced: u64,
    consumed: u64,
    lost: u64,
    last_credential_sequence: u64,
    ring_size: u64,
    capture_errors: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HealthV2<C = CredentialHealthV2> {
    boot_id: Uuid,
    session_id: Uuid,
    sequence: u64,
    produced: u64,
    consumed: u64,
    lost: u64,
    last_lifecycle_sequence: u64,
    heartbeat_boottime_ns: u64,
    ring_size: u64,
    credentials: C,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvenanceStatus {
    requested: bool,
    state: String,
    capture_mode: String,
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvenanceHealth {
    requested: bool,
    state: String,
    capture_mode: String,
    reason: Option<String>,
    attempted: u64,
    available: u64,
    unknown: u64,
}

fn valid_provenance_status(requested: bool, state: &str, mode: &str, reason: Option<&str>) -> bool {
    requested
        && matches!(
            (state, mode, reason),
            ("active", "enriched", None)
                | (
                    "unavailable",
                    "legacy",
                    Some("unsupported" | "permission_denied" | "start_failure")
                )
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileContext {
    version: u32,
    state: String,
    capture_method: String,
    scope: String,
    identity_scope: String,
    reason: String,
    dev_major: Option<u32>,
    dev_minor: Option<u32>,
    inode: Option<u64>,
    file_type: Option<u32>,
    link_count: Option<u32>,
    filesystem_magic: Option<u64>,
}

fn validate_file_context(payload: &Value) -> Result<(), ProtocolError> {
    let context: FileContext =
        serde_json::from_value(payload.clone()).map_err(|_| ProtocolError::InvalidPayload)?;
    if context.version != 2
        || context.capture_method != "sched_process_exec_bprm_file"
        || context.scope != "final_bprm_file"
        || context.identity_scope != "kernel_inode_superblock"
    {
        return Err(ProtocolError::InvalidPayload);
    }
    let valid = match (context.state.as_str(), context.reason.as_str()) {
        ("available", "none") => {
            context.dev_major.is_some_and(|v| v <= 4095)
                && context.dev_minor.is_some_and(|v| v <= 1048575)
                && context.inode.is_some()
                && context.link_count.is_some()
                && context.filesystem_magic.is_some()
                && context.file_type.is_some_and(|v| {
                    matches!(
                        v,
                        0x1000 | 0x2000 | 0x4000 | 0x6000 | 0x8000 | 0xa000 | 0xc000
                    )
                })
        }
        ("unknown", "read_failure" | "missing_file") | ("unavailable", "feature_unavailable") => [
            "dev_major",
            "dev_minor",
            "inode",
            "file_type",
            "link_count",
            "filesystem_magic",
        ]
        .iter()
        .all(|key| payload.get(key).is_none()),
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(ProtocolError::InvalidPayload)
    }
}

fn validate_v3_payload(message_type: u16, payload: &Value) -> Result<(), ProtocolError> {
    if message_type == PROCESS_EXEC {
        return validate_file_context(
            payload
                .get("exec_file_provenance")
                .ok_or(ProtocolError::InvalidPayload)?,
        );
    }
    if [PROCESS_FORK, PROCESS_EXIT].contains(&message_type)
        && payload.get("exec_file_provenance").is_some()
    {
        return Err(ProtocolError::InvalidPayload);
    }
    if ![HELLO, HEALTH].contains(&message_type) {
        return validate_versioned_payload(2, message_type, payload);
    }
    let status = payload
        .get("provenance")
        .ok_or(ProtocolError::InvalidPayload)?;
    if status.get("reason").is_none() || payload.get("credentials").is_none() {
        return Err(ProtocolError::InvalidPayload);
    }
    let mut base = payload.clone();
    base.as_object_mut()
        .ok_or(ProtocolError::InvalidPayload)?
        .remove("provenance");
    if message_type == HELLO {
        let status: ProvenanceStatus =
            serde_json::from_value(status.clone()).map_err(|_| ProtocolError::InvalidPayload)?;
        let hello: HelloV2<Option<CredentialStartup>> =
            serde_json::from_value(base.clone()).map_err(|_| ProtocolError::InvalidPayload)?;
        if !valid_provenance_status(
            status.requested,
            &status.state,
            &status.capture_mode,
            status.reason.as_deref(),
        ) || hello.protocol_version != 3
            || hello.helper_version.is_empty()
            || hello.helper_version.len() > 32
            || hello.supported_hooks.len() != 3
            || [
                "sched_process_fork",
                "sched_process_exec",
                "sched_process_exit",
            ]
            .iter()
            .any(|hook| !hello.supported_hooks.iter().any(|v| v == hook))
        {
            return Err(ProtocolError::InvalidPayload);
        }
        base["protocol_version"] = serde_json::json!(2);
        if hello.credentials.is_some() {
            validate_versioned_payload(2, HELLO, &base)?;
        }
    } else {
        let status: ProvenanceHealth =
            serde_json::from_value(status.clone()).map_err(|_| ProtocolError::InvalidPayload)?;
        let health: HealthV2<Option<CredentialHealthV2>> =
            serde_json::from_value(base.clone()).map_err(|_| ProtocolError::InvalidPayload)?;
        if !valid_provenance_status(
            status.requested,
            &status.state,
            &status.capture_mode,
            status.reason.as_deref(),
        ) || status.available.checked_add(status.unknown) != Some(status.attempted)
            || (status.capture_mode == "legacy" && status.attempted != 0)
            || status.attempted > health.consumed
            || health.sequence == 0
            || health.consumed > health.produced
            || health.last_lifecycle_sequence >= health.sequence
            || !(1024 * 1024..=64 * 1024 * 1024).contains(&health.ring_size)
            || !health.ring_size.is_power_of_two()
        {
            return Err(ProtocolError::InvalidPayload);
        }
        if health.credentials.is_some() {
            validate_versioned_payload(2, HEALTH, &base)?;
        }
    }
    Ok(())
}

fn valid_coverage(state: &str, reason: Option<&str>, startup: bool) -> bool {
    match (state, reason) {
        ("active", None) => true,
        ("unavailable", Some("unsupported" | "permission_denied" | "start_failure")) => true,
        ("failed", Some("capture_failure" | "record_loss")) => !startup,
        _ => false,
    }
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
    encode_packet_version(VERSION, message_type, payload)
}

pub fn encode_packet_version(
    version: u16,
    message_type: u16,
    payload: &Value,
) -> Result<Vec<u8>, ProtocolError> {
    if ![1, 2, 3].contains(&version) {
        return Err(ProtocolError::InvalidHeader);
    }
    if !is_known(message_type) && !(version >= 2 && message_type == CREDENTIAL_CHANGE) {
        return Err(ProtocolError::UnknownMessageType);
    }
    validate_versioned_payload(version, message_type, payload)?;
    let payload = canonical_payload(payload)?;
    let mut packet = Vec::with_capacity(HEADER_BYTES + payload.len());
    packet.extend_from_slice(MAGIC);
    packet.extend_from_slice(&version.to_be_bytes());
    packet.extend_from_slice(&message_type.to_be_bytes());
    packet.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    packet.extend_from_slice(&payload);
    Ok(packet)
}

pub fn decode_packet(packet: &[u8]) -> Result<WirePacket, ProtocolError> {
    decode_packet_version(VERSION, packet)
}

pub fn decode_packet_version(
    expected_version: u16,
    packet: &[u8],
) -> Result<WirePacket, ProtocolError> {
    if packet.len() < HEADER_BYTES || &packet[..4] != MAGIC {
        return Err(ProtocolError::InvalidHeader);
    }
    let version = u16::from_be_bytes([packet[4], packet[5]]);
    if version != expected_version || ![1, 2, 3].contains(&version) {
        return Err(ProtocolError::InvalidHeader);
    }
    let message_type = u16::from_be_bytes([packet[6], packet[7]]);
    if !is_known(message_type) && !(version >= 2 && message_type == CREDENTIAL_CHANGE) {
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
    validate_versioned_payload(version, message_type, &payload)?;
    Ok(WirePacket {
        message_type,
        payload,
    })
}

pub fn decode_control(packet: &[u8]) -> Result<ControlMessage, ProtocolError> {
    decode_control_version(VERSION, packet)
}

pub fn decode_control_version(
    version: u16,
    packet: &[u8],
) -> Result<ControlMessage, ProtocolError> {
    let decoded = decode_packet_version(version, packet)?;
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

fn validate_versioned_payload(
    version: u16,
    message_type: u16,
    payload: &Value,
) -> Result<(), ProtocolError> {
    if version == 3 {
        return validate_v3_payload(message_type, payload);
    }
    if version == 2
        && [HELLO, HEALTH].contains(&message_type)
        && payload
            .get("credentials")
            .and_then(|credentials| credentials.get("reason"))
            .is_none()
    {
        return Err(ProtocolError::InvalidPayload);
    }
    if version == 2 && message_type == HELLO {
        let hello: HelloV2 =
            serde_json::from_value(payload.clone()).map_err(|_| ProtocolError::InvalidPayload)?;
        if hello.protocol_version != 2
            || !hello.credentials.requested
            || hello.helper_version.is_empty()
            || hello.helper_version.len() > 64
            || hello.supported_hooks
                != [
                    "sched_process_fork",
                    "sched_process_exec",
                    "sched_process_exit",
                ]
            || !valid_coverage(
                &hello.credentials.state,
                hello.credentials.reason.as_deref(),
                true,
            )
        {
            return Err(ProtocolError::InvalidPayload);
        }
    }
    if version == 2 && message_type == HEALTH {
        let health: HealthV2 =
            serde_json::from_value(payload.clone()).map_err(|_| ProtocolError::InvalidPayload)?;
        let credentials = &health.credentials;
        if health.sequence == 0
            || health.consumed > health.produced
            || health.last_lifecycle_sequence >= health.sequence
            || credentials.consumed > credentials.produced
            || credentials.last_credential_sequence >= health.sequence
            || credentials.ring_size != crate::bpf::CREDENTIAL_RING_BYTES
            || !valid_coverage(&credentials.state, credentials.reason.as_deref(), false)
            || (credentials.state == "active"
                && (credentials.lost > 0 || credentials.capture_errors > 0))
            || (credentials.state == "unavailable"
                && (credentials.produced != 0
                    || credentials.consumed != 0
                    || credentials.lost != 0
                    || credentials.capture_errors != 0
                    || credentials.last_credential_sequence != 0))
        {
            return Err(ProtocolError::InvalidPayload);
        }
    }
    if version == 2 && message_type == CREDENTIAL_CHANGE {
        let record: crate::credentials::CredentialPayload =
            serde_json::from_value(payload.clone()).map_err(|_| ProtocolError::InvalidPayload)?;
        record
            .validate()
            .map_err(|_| ProtocolError::InvalidPayload)?;
    }
    Ok(())
}
