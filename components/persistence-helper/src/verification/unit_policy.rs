//! Release-controlled compatibility, never a distro-name or caller allowlist.
use super::{VerifyError, process};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::File, os::fd::AsRawFd};

pub const OVERRIDE: &str = "/usr/lib/systemd/system/service.d/10-timeout-abort.conf";
pub const DIGEST: &str = "ae6b234f92bc22f1201a7572b59b454c9809f33c80d13f361b9674e1801acc37";

pub fn profile_for(paths: &[String]) -> Result<&'static str, VerifyError> {
    match paths {
        [] => Ok("systemd-strict-v1"),
        [path] if path == OVERRIDE => Ok("fedora-stop-abort-v1"),
        _ => Err(VerifyError("UNSUPPORTED_UNIT_POLICY")),
    }
}

/// JSON preserves bool/int/string distinctions; validate exact property names/types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EffectiveService(pub BTreeMap<String, serde_json::Value>);

impl EffectiveService {
    pub fn expected(profile: &str) -> Result<Self, VerifyError> {
        let stop = match profile {
            "systemd-strict-v1" => "kill",
            "fedora-stop-abort-v1" => "abort",
            _ => return Err(VerifyError("UNSUPPORTED_UNIT_POLICY")),
        };
        let value = serde_json::json!({
            "Type":"exec", "Restart":"no", "KillMode":"control-group", "SendSIGKILL":true,
            "KillSignal":9, "FinalKillSignal":9, "WatchdogSignal":9,
            "TimeoutStartFailureMode":"kill", "TimeoutStopFailureMode":stop,
            "TimeoutStartUSec":8000000, "RuntimeMaxUSec":8000000,
            "TimeoutStopUSec":1000, "TimeoutAbortUSec":1000, "LimitCORE":0,"LimitCORESoft":0
        });
        serde_json::from_value(value).map_err(|_| VerifyError("INCOMPATIBLE_EFFECTIVE_UNIT"))
    }
    pub fn validate(&self, profile: &str) -> Result<(), VerifyError> {
        if *self != Self::expected(profile)? {
            return Err(VerifyError("INCOMPATIBLE_EFFECTIVE_UNIT"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileIdentity {
    pub dev: u64,
    pub inode: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub size: i64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}
impl FileIdentity {
    fn read(file: &File) -> Result<Self, VerifyError> {
        let s = process::metadata(file.as_raw_fd())?;
        let identity = Self {
            dev: s.st_dev,
            inode: s.st_ino,
            mode: s.st_mode,
            uid: s.st_uid,
            gid: s.st_gid,
            nlink: s.st_nlink,
            size: s.st_size,
            mtime_ns: s.st_mtime as i128 * 1_000_000_000 + s.st_mtime_nsec as i128,
            ctime_ns: s.st_ctime as i128 * 1_000_000_000 + s.st_ctime_nsec as i128,
        };
        if identity.mode != libc::S_IFREG | 0o644
            || identity.uid != 0
            || identity.gid != 0
            || identity.nlink != 1
            || !(0..=4096).contains(&identity.size)
        {
            return Err(VerifyError("UNTRUSTED_UNIT_POLICY_FILE"));
        }
        Ok(identity)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OverrideEvidence {
    pub path: &'static str,
    pub sha256: String,
    #[serde(flatten)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyEvidence {
    pub id: &'static str,
    pub version: u32,
    pub drop_ins: Vec<OverrideEvidence>,
    pub effective: EffectiveService,
}

pub struct UnitPolicy {
    pub evidence: PolicyEvidence,
    pinned: Option<File>,
}

fn open_override() -> Result<File, VerifyError> {
    // Walk literal components by directory FD. No arbitrary manager-returned path is opened.
    let mut parent = process::open_at(libc::AT_FDCWD, c"/", libc::O_PATH | libc::O_DIRECTORY)?;
    for component in [c"usr", c"lib", c"systemd", c"system", c"service.d"] {
        let details = process::metadata(parent.as_raw_fd())?;
        if details.st_uid != 0 || details.st_mode & 0o022 != 0 {
            return Err(VerifyError("UNTRUSTED_UNIT_POLICY_FILE"));
        }
        parent = process::open_at(
            parent.as_raw_fd(),
            component,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
    }
    let details = process::metadata(parent.as_raw_fd())?;
    if details.st_uid != 0 || details.st_mode & 0o022 != 0 {
        return Err(VerifyError("UNTRUSTED_UNIT_POLICY_FILE"));
    }
    process::open_at(
        parent.as_raw_fd(),
        c"10-timeout-abort.conf",
        libc::O_RDONLY | libc::O_NOFOLLOW,
    )
    .map(File::from)
}

fn inspect(file: &File) -> Result<OverrideEvidence, VerifyError> {
    let before = FileIdentity::read(file)?;
    let mut bytes = Vec::new();
    // pread avoids a shared/reused offset and keeps each hash bounded.
    use std::os::unix::fs::FileExt;
    let mut buffer = [0; 4097];
    let mut offset = 0;
    while offset < buffer.len() {
        let count = file
            .read_at(&mut buffer[offset..], offset as u64)
            .map_err(|_| VerifyError("UNTRUSTED_UNIT_POLICY_FILE"))?;
        if count == 0 {
            break;
        }
        offset += count;
    }
    bytes.extend_from_slice(&buffer[..offset]);
    let digest = format!("{:x}", Sha256::digest(&bytes));
    if bytes.len() > 4096 || digest != DIGEST || FileIdentity::read(file)? != before {
        return Err(VerifyError("UNTRUSTED_UNIT_POLICY_FILE"));
    }
    Ok(OverrideEvidence {
        path: OVERRIDE,
        sha256: digest,
        identity: before,
    })
}

impl UnitPolicy {
    pub fn capture(paths: &[String], effective: EffectiveService) -> Result<Self, VerifyError> {
        let id = profile_for(paths)?;
        effective.validate(id)?;
        let (pinned, drop_ins) = if paths.is_empty() {
            (None, vec![])
        } else {
            let file = open_override()?;
            let evidence = inspect(&file)?;
            let current = open_override()?;
            if inspect(&current)? != evidence {
                return Err(VerifyError("UNIT_POLICY_CHANGED"));
            }
            (Some(file), vec![evidence])
        };
        Ok(Self {
            evidence: PolicyEvidence {
                id,
                version: 1,
                drop_ins,
                effective,
            },
            pinned,
        })
    }
    pub fn recheck(
        &self,
        paths: &[String],
        effective: EffectiveService,
    ) -> Result<(), VerifyError> {
        if profile_for(paths)? != self.evidence.id || effective != self.evidence.effective {
            return Err(VerifyError("UNIT_POLICY_CHANGED"));
        }
        self.recheck_file()
    }
    pub fn recheck_file(&self) -> Result<(), VerifyError> {
        if let Some(file) = &self.pinned
            && (inspect(file)? != self.evidence.drop_ins[0]
                || inspect(&open_override()?)? != self.evidence.drop_ins[0])
        {
            return Err(VerifyError("UNIT_POLICY_CHANGED"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn literal_path_and_retained_pin_reject_symlinks_and_replacements() {
        if let Some(root) = std::env::var_os("AEGISX_POLICY_ROOT_FIXTURE") {
            use std::os::unix::{ffi::OsStrExt, fs::symlink};
            let root = std::ffi::CString::new(root.as_bytes()).unwrap();
            assert_eq!(unsafe { libc::chroot(root.as_ptr()) }, 0);
            assert_eq!(unsafe { libc::chdir(c"/".as_ptr()) }, 0);
            let paths = vec![OVERRIDE.to_owned()];
            let effective = EffectiveService::expected("fedora-stop-abort-v1").unwrap();
            let policy = UnitPolicy::capture(&paths, effective.clone()).unwrap();
            policy.recheck(&paths, effective.clone()).unwrap();
            assert!(policy.recheck(&[], effective.clone()).is_err());

            let content = include_bytes!("../../tests/fixtures/10-timeout-abort.conf");
            let replacement = "/usr/lib/systemd/system/service.d/replacement";
            std::fs::write(replacement, content).unwrap();
            std::fs::set_permissions(replacement, std::fs::Permissions::from_mode(0o644)).unwrap();
            std::fs::rename(replacement, OVERRIDE).unwrap();
            // Same bytes/owner/mode are insufficient: the retained object changed.
            assert!(policy.recheck_file().is_err());
            let current = UnitPolicy::capture(&paths, effective.clone()).unwrap();
            assert_ne!(
                policy.evidence.drop_ins[0].identity.inode,
                current.evidence.drop_ins[0].identity.inode
            );
            current.recheck_file().unwrap();

            let mut changed = content.to_vec();
            changed[0] = b'!';
            std::fs::write(OVERRIDE, changed).unwrap();
            assert!(current.recheck_file().is_err());
            assert!(UnitPolicy::capture(&paths, effective.clone()).is_err());
            std::fs::write(OVERRIDE, content).unwrap();
            std::fs::rename(OVERRIDE, "/owned.conf").unwrap();
            symlink("/owned.conf", OVERRIDE).unwrap();
            assert!(UnitPolicy::capture(&paths, effective.clone()).is_err());
            std::fs::remove_file(OVERRIDE).unwrap();
            std::fs::rename("/owned.conf", OVERRIDE).unwrap();

            let directory = "/usr/lib/systemd/system/service.d";
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(UnitPolicy::capture(&paths, effective.clone()).is_err());
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::rename(directory, "/owned.d").unwrap();
            symlink("/owned.d", directory).unwrap();
            assert!(UnitPolicy::capture(&paths, effective).is_err());
            // Do not unwind a test harness into a changed root. Parent owns cleanup.
            unsafe { libc::_exit(0) }
        }
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("usr/lib/systemd/system/service.d");
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join("10-timeout-abort.conf");
        std::fs::write(
            &file,
            include_bytes!("../../tests/fixtures/10-timeout-abort.conf"),
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let result = std::process::Command::new("timeout")
            .args(["5s", "unshare", "--user", "--map-root-user"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "verification::unit_policy::tests::literal_path_and_retained_pin_reject_symlinks_and_replacements", "--nocapture"])
            .env("AEGISX_POLICY_ROOT_FIXTURE", root.path()).output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn real_file_hash_metadata_and_mutation_are_checked() {
        if std::env::var_os("AEGISX_POLICY_FILE_FIXTURE").is_some() {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("owned.conf");
            std::fs::write(
                &path,
                include_bytes!("../../tests/fixtures/10-timeout-abort.conf"),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let file = File::open(&path).unwrap();
            let evidence = inspect(&file).unwrap();
            assert_eq!(evidence.sha256, DIGEST);
            assert_eq!(evidence.identity.size, 596);
            assert_eq!(evidence.identity.uid, 0);
            assert_eq!(inspect(&file).unwrap(), evidence); // pread does not leave EOF state.
            std::fs::hard_link(&path, root.path().join("alias")).unwrap();
            assert!(inspect(&file).is_err());
            std::fs::remove_file(root.path().join("alias")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert!(inspect(&file).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let mut changed = include_bytes!("../../tests/fixtures/10-timeout-abort.conf").to_vec();
            changed[0] = b'!';
            std::fs::write(&path, changed).unwrap();
            assert!(inspect(&file).is_err());
            std::fs::write(&path, vec![b' '; 4097]).unwrap();
            assert!(inspect(&file).is_err());
            return;
        }
        let result = std::process::Command::new("unshare")
            .args(["--user", "--map-root-user"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "verification::unit_policy::tests::real_file_hash_metadata_and_mutation_are_checked", "--nocapture"])
            .env("AEGISX_POLICY_FILE_FIXTURE", "1").output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
