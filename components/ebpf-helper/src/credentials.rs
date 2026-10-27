//! Task-scoped scalar evidence, separate from the process-leader lifecycle ABI.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialPayload {
    pub session_id: Uuid,
    pub sequence: u64,
    pub boot_id: Uuid,
    pub tgid: u32,
    pub tid: u32,
    pub process_start_time_ns: u64,
    pub task_start_time_ns: u64,
    pub kernel_entry_time_ns: u64,
    pub kernel_event_time_ns: u64,
    pub before: CredentialSnapshot,
    pub after: CredentialSnapshot,
    pub observed_fields_version: u32,
    pub subject_scope: String,
    pub capture_method: String,
}

impl CredentialPayload {
    pub fn validate(&self) -> Result<(), InvalidCredentialRecord> {
        if self.sequence == 0
            || self.observed_fields_version != 1
            || self.subject_scope != "task"
            || self.capture_method != "commit_creds_fexit"
        {
            return Err(InvalidCredentialRecord);
        }
        BpfCredentialRecord {
            entry_ns: self.kernel_entry_time_ns,
            return_ns: self.kernel_event_time_ns,
            leader_start_ns: self.process_start_time_ns,
            task_start_ns: self.task_start_time_ns,
            kind: 4,
            tgid: self.tgid,
            tid: self.tid,
            reserved: 0,
            before: self.before,
            after: self.after,
        }
        .validate()
    }
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSnapshot {
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
    pub user_namespace_inum: u32,
    pub user_namespace_level: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BpfCredentialRecord {
    pub entry_ns: u64,
    pub return_ns: u64,
    pub leader_start_ns: u64,
    pub task_start_ns: u64,
    pub kind: u32,
    pub tgid: u32,
    pub tid: u32,
    pub reserved: u32,
    pub before: CredentialSnapshot,
    pub after: CredentialSnapshot,
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("credential record is incomplete, unchanged or invalid")]
pub struct InvalidCredentialRecord;

impl BpfCredentialRecord {
    pub fn from_ne_bytes(data: &[u8]) -> Result<Self, InvalidCredentialRecord> {
        let data: &[u8; 128] = data.try_into().map_err(|_| InvalidCredentialRecord)?;
        let read_u32 =
            |offset: usize| u32::from_ne_bytes(data[offset..offset + 4].try_into().unwrap());
        let read_u64 =
            |offset: usize| u64::from_ne_bytes(data[offset..offset + 8].try_into().unwrap());
        let snapshot = |offset| CredentialSnapshot {
            ruid: read_u32(offset),
            euid: read_u32(offset + 4),
            suid: read_u32(offset + 8),
            fsuid: read_u32(offset + 12),
            rgid: read_u32(offset + 16),
            egid: read_u32(offset + 20),
            sgid: read_u32(offset + 24),
            fsgid: read_u32(offset + 28),
            user_namespace_inum: read_u32(offset + 32),
            user_namespace_level: read_u32(offset + 36),
        };
        let record = Self {
            entry_ns: read_u64(0),
            return_ns: read_u64(8),
            leader_start_ns: read_u64(16),
            task_start_ns: read_u64(24),
            kind: read_u32(32),
            tgid: read_u32(36),
            tid: read_u32(40),
            reserved: read_u32(44),
            before: snapshot(48),
            after: snapshot(88),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), InvalidCredentialRecord> {
        if self.kind != 4
            || self.reserved != 0
            || self.tgid == 0
            || self.tid == 0
            || self.tgid > i32::MAX as u32
            || self.tid > i32::MAX as u32
            || self.leader_start_ns > self.entry_ns
            || self.task_start_ns > self.entry_ns
            || self.entry_ns > self.return_ns
            || self.return_ns > i64::MAX as u64
            || self.before == self.after
            || [self.before, self.after].iter().any(|snapshot| {
                snapshot.user_namespace_inum == 0 || snapshot.user_namespace_level > i32::MAX as u32
            })
        {
            return Err(InvalidCredentialRecord);
        }
        Ok(())
    }
}

const _: () = assert!(std::mem::size_of::<BpfCredentialRecord>() == 128);
