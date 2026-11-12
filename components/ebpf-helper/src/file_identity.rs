//! Optional filesystem-specific identity, separate from raw write observations.
use crate::file_writes::FileWriteRecord;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Copy, Debug)]
pub struct FileIdentityScope {
    pub boot_id: Uuid,
    pub session_id: Uuid,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct Ext4FileKey {
    boot_id: Uuid,
    session_id: Uuid,
    dev_major: u32,
    dev_minor: u32,
    filesystem_uuid: [u8; 16],
    inode: u64,
    generation: u32,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FileIdentityError {
    #[error("invalid raw file metadata")]
    Malformed,
    #[error("boot and collector-session identity required")]
    InvalidScope,
    #[error("legacy record contains no filesystem UUID")]
    LegacyMetadata,
    #[error("filesystem has no supported identity adapter")]
    UnsupportedFilesystem,
    #[error("filesystem UUID unavailable")]
    MissingUuid,
    #[error("inode generation unavailable")]
    MissingGeneration,
    #[error("filesystem driver evidence unavailable")]
    MissingDriver,
}

pub fn ext4_file_key(
    scope: FileIdentityScope,
    record: FileWriteRecord,
) -> Result<Ext4FileKey, FileIdentityError> {
    if scope.boot_id.is_nil() || scope.session_id.is_nil() {
        return Err(FileIdentityError::InvalidScope);
    }
    record
        .validate()
        .map_err(|_| FileIdentityError::Malformed)?;
    if record.version != 2 {
        return Err(FileIdentityError::LegacyMetadata);
    }
    if record.filesystem_driver == 0 {
        return Err(FileIdentityError::MissingDriver);
    }
    if record.filesystem_driver != 1 || record.filesystem_magic != 0xef53 {
        return Err(FileIdentityError::UnsupportedFilesystem);
    }
    if record.filesystem_uuid == [0; 16] {
        return Err(FileIdentityError::MissingUuid);
    }
    if record.inode_generation == 0 {
        return Err(FileIdentityError::MissingGeneration);
    }
    Ok(Ext4FileKey {
        boot_id: scope.boot_id,
        session_id: scope.session_id,
        dev_major: record.dev_major,
        dev_minor: record.dev_minor,
        filesystem_uuid: record.filesystem_uuid,
        inode: record.inode,
        generation: record.inode_generation,
    })
}
