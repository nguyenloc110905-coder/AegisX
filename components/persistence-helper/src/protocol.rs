use crate::types::{MAX_RESPONSE_BYTES, ScanFailure, SnapshotResponse};

pub fn encode_snapshot(response: &SnapshotResponse) -> Result<Vec<u8>, ScanFailure> {
    let bytes = serde_json::to_vec(response).map_err(|_| ScanFailure::InternalError)?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(ScanFailure::LimitExceeded);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Fingerprint, ScopeSnapshot};
    use std::collections::BTreeMap;
    use uuid::Uuid;

    fn response(entries: BTreeMap<String, Fingerprint>) -> SnapshotResponse {
        SnapshotResponse {
            protocol_version: 1,
            helper_version: "0.1.0",
            session_id: Uuid::nil(),
            scopes: vec![ScopeSnapshot {
                scope_id: "systemd_system",
                root_id: "systemd_system",
                family: "systemd",
                scan_id: Uuid::nil(),
                boot_id: Uuid::nil(),
                started_at: String::new(),
                ended_at: String::new(),
                started_monotonic_ns: 0,
                ended_monotonic_ns: 0,
                collector_policy_version: 1,
                complete: true,
                failure_category: None,
                entries,
            }],
        }
    }

    #[test]
    fn encoding_contains_hashes_but_no_raw_configuration() {
        let bytes = encode_snapshot(&response(BTreeMap::new())).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["protocol_version"], 1);
        assert!(value["scopes"][0].get("raw_content").is_none());
    }

    #[test]
    fn oversized_response_is_rejected_not_truncated() {
        let entries = (0..4096)
            .map(|i| {
                (
                    format!("{i}{}", "x".repeat(4090)),
                    Fingerprint {
                        kind: "regular",
                        sha256: "a".repeat(64),
                        mode: Some(420),
                        uid: Some(0),
                        gid: Some(0),
                        size_bytes: Some(0),
                    },
                )
            })
            .collect();
        assert_eq!(
            encode_snapshot(&response(entries)),
            Err(ScanFailure::LimitExceeded)
        );
    }
}
