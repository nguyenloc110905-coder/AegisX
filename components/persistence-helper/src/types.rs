use serde::Serialize;
use std::collections::BTreeMap;
use uuid::Uuid;

pub const MAX_ENTRIES: usize = 4096;
pub const MAX_FILE_BYTES: usize = 256 * 1024;
pub const MAX_READ_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Fingerprint {
    pub kind: &'static str,
    pub sha256: String,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScanFailure {
    MissingRoot,
    Unreadable,
    UnsafeEntry,
    ScanRace,
    LimitExceeded,
    ScanTimeout,
    InvalidEncoding,
    InternalError,
}

#[derive(Debug, Serialize)]
pub struct ScopeSnapshot {
    pub scope_id: &'static str,
    pub family: &'static str,
    pub root_id: &'static str,
    pub scan_id: Uuid,
    pub boot_id: Uuid,
    pub started_at: String,
    pub ended_at: String,
    pub started_monotonic_ns: u64,
    pub ended_monotonic_ns: u64,
    pub collector_policy_version: u8,
    pub complete: bool,
    pub failure_category: Option<ScanFailure>,
    pub entries: BTreeMap<String, Fingerprint>,
}

#[derive(Debug, Serialize)]
pub struct SnapshotResponse {
    pub protocol_version: u8,
    pub helper_version: &'static str,
    pub session_id: Uuid,
    pub scopes: Vec<ScopeSnapshot>,
}
