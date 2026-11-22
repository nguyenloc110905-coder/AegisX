//! Bounded file-object observations at successful exec, not a file trust identity.

use serde::Serialize;

use crate::probe::{BpfLifecycleRecord, InvalidRecord};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProvenanceStartupStatus {
    pub requested: bool,
    pub state: &'static str,
    pub capture_mode: &'static str,
    pub reason: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExecFileProvenance {
    pub version: u32,
    pub state: &'static str,
    pub capture_method: &'static str,
    pub scope: &'static str,
    pub identity_scope: &'static str,
    pub reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dev_major: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dev_minor: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_type: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inode: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filesystem_magic: Option<u64>,
}

impl ExecFileProvenance {
    pub fn unavailable() -> Self {
        Self {
            version: 2,
            state: "unavailable",
            capture_method: "sched_process_exec_bprm_file",
            scope: "final_bprm_file",
            identity_scope: "kernel_inode_superblock",
            reason: "feature_unavailable",
            dev_major: None,
            dev_minor: None,
            file_type: None,
            inode: None,
            link_count: None,
            filesystem_magic: None,
        }
    }
}

#[derive(Clone)]
pub struct ObservedLifecycleRecord {
    pub lifecycle: BpfLifecycleRecord,
    pub exec_file_provenance: Option<ExecFileProvenance>,
}

pub fn decode_provenance_record(data: &[u8]) -> Result<ObservedLifecycleRecord, InvalidRecord> {
    if data.len() != 648 {
        return Err(InvalidRecord);
    }
    let lifecycle = BpfLifecycleRecord::from_ne_bytes(&data[..584])?;
    let extension = &data[584..];
    if lifecycle.kind != 2 {
        if extension.iter().any(|byte| *byte != 0) {
            return Err(InvalidRecord);
        }
        return Ok(ObservedLifecycleRecord {
            lifecycle,
            exec_file_provenance: None,
        });
    }
    let u32_at = |offset: usize| {
        u32::from_ne_bytes(
            extension[offset..offset + 4]
                .try_into()
                .expect("fixed slice"),
        )
    };
    let u64_at = |offset: usize| {
        u64::from_ne_bytes(
            extension[offset..offset + 8]
                .try_into()
                .expect("fixed slice"),
        )
    };
    if u32_at(0) != 2 || extension[48..].iter().any(|byte| *byte != 0) {
        return Err(InvalidRecord);
    }
    let mut metadata = ExecFileProvenance::unavailable();
    match (u32_at(4), u32_at(8)) {
        (1, 0) => {
            let (major, minor, file_type, links) = (u32_at(12), u32_at(16), u32_at(20), u64_at(32));
            if major > 4095
                || minor > 1048575
                || links > u32::MAX as u64
                || !matches!(
                    file_type,
                    0x1000 | 0x2000 | 0x4000 | 0x6000 | 0x8000 | 0xa000 | 0xc000
                )
            {
                return Err(InvalidRecord);
            }
            metadata.state = "available";
            metadata.reason = "none";
            metadata.dev_major = Some(major);
            metadata.dev_minor = Some(minor);
            metadata.file_type = Some(file_type);
            metadata.inode = Some(u64_at(24));
            metadata.link_count = Some(links as u32);
            metadata.filesystem_magic = Some(u64_at(40));
        }
        (2, reason @ (1 | 2)) => {
            metadata.state = "unknown";
            metadata.reason = if reason == 1 {
                "read_failure"
            } else {
                "missing_file"
            };
        }
        (3, 3) => {}
        _ => return Err(InvalidRecord),
    }
    if metadata.state != "available" && extension[12..48].iter().any(|byte| *byte != 0) {
        return Err(InvalidRecord);
    }
    Ok(ObservedLifecycleRecord {
        lifecycle,
        exec_file_provenance: Some(metadata),
    })
}
