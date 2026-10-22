//! One-shot acceptance acquisition. Never a replacement for full sandbox proof.
mod filter;
pub mod manager;
pub(crate) mod process;
pub mod session;
pub mod unit_policy;

#[derive(Debug)]
pub struct VerifyError(pub &'static str);

use manager::{Manager, UnitRecord};
use process::{PinnedProcess, ProcRoot};
use std::{
    fs::File,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::{Duration, Instant},
};

const VERIFIER: &std::ffi::CStr = c"/usr/libexec/aegisx/aegisx-persistence-verify";
const COLLECTOR: &std::ffi::CStr = c"/usr/libexec/aegisx/aegisx-persistence-helper";

fn boottime() -> Result<u64, VerifyError> {
    let mut value: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0
        || value.tv_sec < 0
        || value.tv_nsec < 0
    {
        return Err(VerifyError("CLOCK_UNAVAILABLE"));
    }
    (value.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(value.tv_nsec as u64))
        .ok_or(VerifyError("CLOCK_UNAVAILABLE"))
}
fn invoking_identity() -> bool {
    let (mut real, mut effective, mut saved) = (0, 0, 0);
    if unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) } != 0
        || (real, effective, saved) != (0, 0, 0)
    {
        return false;
    }
    (unsafe { libc::getresgid(&mut real, &mut effective, &mut saved) }) == 0
        && (real, effective, saved) == (0, 0, 0)
}
fn startup() -> Result<(File, String, File, String), VerifyError> {
    crate::dumpability::disable_core_dumps()
        .map_err(|_| VerifyError("NON_DUMPABLE_GUARD_FAILED"))?;
    if !cfg!(all(target_arch = "x86_64", target_os = "linux"))
        || !invoking_identity()
        || std::env::args_os().count() != 1
    {
        return Err(VerifyError("INVALID_ENTRYPOINT"));
    }
    if process::names(
        process::open_at(
            libc::AT_FDCWD,
            c"/proc/self/task",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?,
        2,
    )? != [unsafe { libc::getpid() }.to_string()]
    {
        return Err(VerifyError("MULTITHREADED_VERIFIER"));
    }
    if std::env::vars_os().any(|(key, value)| {
        !matches!(
            (key.to_str(), value.to_str()),
            (Some("PATH"), Some("/usr/bin:/bin")) | (Some("LC_ALL"), Some("C"))
        )
    }) {
        return Err(VerifyError("UNSANITIZED_ENVIRONMENT"));
    }
    let (verifier, verifier_hash) = process::fixed_executable(VERIFIER)?;
    let own = process::open_at(libc::AT_FDCWD, c"/proc/self/exe", libc::O_PATH)?;
    let expected = process::metadata(verifier.as_raw_fd())?;
    let actual = process::metadata(own.as_raw_fd())?;
    if (expected.st_dev, expected.st_ino) != (actual.st_dev, actual.st_ino) {
        return Err(VerifyError("UNTRUSTED_RUNNING_EXECUTABLE"));
    }
    drop(own);
    let dir = process::open_at(
        libc::AT_FDCWD,
        c"/proc/self/fd",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )?;
    let own_directory = dir.as_raw_fd().to_string();
    let own_image = verifier.as_raw_fd().to_string();
    if process::names(dir, 128)?.iter().any(|name| {
        !["0", "1", "2", own_directory.as_str(), own_image.as_str()].contains(&name.as_str())
    }) {
        return Err(VerifyError("UNEXPECTED_INHERITED_DESCRIPTOR"));
    }
    for fd in [0, 1] {
        if process::metadata(fd)?.st_mode & libc::S_IFMT != libc::S_IFIFO {
            return Err(VerifyError("PRIVATE_PIPES_REQUIRED"));
        }
    }
    crate::privileges::drop_to_verifier()
        .map_err(|_| VerifyError("VERIFIER_CAPABILITY_DROP_FAILED"))?;
    crate::dumpability::require_non_dumpable()
        .map_err(|_| VerifyError("NON_DUMPABLE_GUARD_FAILED"))?;
    let (collector, collector_hash) = process::fixed_executable(COLLECTOR)?;
    Ok((verifier, verifier_hash, collector, collector_hash))
}

struct Acquisition {
    manager: Manager,
    initial: Vec<UnitRecord>,
    collector: File,
    collector_hash: String,
    _verifier: File,
    verifier_hash: String,
    boot: String,
    started: u64,
    deadline: Instant,
    pinned: Option<(UnitRecord, PinnedProcess, PinnedProcess)>,
    failure: &'static str,
    host_namespaces: process::HostNamespaces,
    ticks_per_second: u64,
    observation_cutoff: Option<u64>,
    unit_policy: Option<unit_policy::UnitPolicy>,
}
impl Acquisition {
    fn observe_inner(&mut self) -> Result<serde_json::Value, VerifyError> {
        let start = Instant::now();
        let selected = self.manager.select_fresh(&self.initial)?;
        let unit_policy = unit_policy::UnitPolicy::capture(
            &selected.drop_ins,
            self.manager.effective(&selected)?,
        )?;
        let procfs = ProcRoot::open()?;
        let group = format!("0::{}\n", selected.cgroup);
        let source_before = process::fixed_sources()?;
        let supervisor =
            PinnedProcess::capture(&procfs, selected.main_pid, &group, &self.collector)?;
        supervisor.verify_role(false)?;
        self.observation_cutoff = Some(supervisor.request_cutoff(self.ticks_per_second)?);
        let child = supervisor.scanner_pid()?;
        let scanner = PinnedProcess::capture(&procfs, child, &group, &self.collector)?;
        scanner.verify_role(true)?;
        let namespace = |links: &[(String, String)], kind: &str| -> Result<String, VerifyError> {
            links
                .iter()
                .find(|(name, _)| name == kind)
                .map(|(_, value)| value.clone())
                .ok_or(VerifyError("MISSING_NAMESPACE"))
        };
        for name in ["user", "pid", "mnt", "net"] {
            let parent = namespace(supervisor.namespace_links(), name)?;
            let child = namespace(scanner.namespace_links(), name)?;
            let host = namespace(&self.host_namespaces.links, name)?;
            let valid = match name {
                "user" => parent == host && child == host,
                "pid" => parent == host && child != host,
                _ => parent == child && child != host,
            };
            if !valid {
                return Err(VerifyError("NAMESPACE_PROFILE_MISMATCH"));
            }
        }
        if scanner.parent_pid()? != selected.main_pid {
            return Err(VerifyError("UNRELATED_SCANNER"));
        }
        let private_view = scanner.root_view()?;
        let scanner_mountinfo = scanner.mountinfo()?;
        let supervisor_mountinfo = supervisor.mountinfo()?;
        let admission = supervisor.admission_identity()?;
        let source_after = process::fixed_sources()?;
        if source_before != source_after {
            return Err(VerifyError("SOURCE_CHANGED_DURING_ACQUISITION"));
        }
        if self.manager.select_fresh(&self.initial)? != selected
            || start.elapsed() > Duration::from_millis(1500)
        {
            return Err(VerifyError("INVOCATION_CHANGED_OR_OBSERVATION_LATE"));
        }
        if !supervisor.alive()? || !scanner.alive()? {
            return Err(VerifyError("SELECTED_PROCESS_EXITED"));
        }
        unit_policy.recheck(&selected.drop_ins, self.manager.effective(&selected)?)?;
        let observed = boottime()?;
        let report = serde_json::json!({"version":2,"profile_version":2,"outcome":"ACQUIRED","acquisition_only":true,
            "unit_policy":unit_policy.evidence,
            "boot_id":self.boot,"started_boottime_ns":self.started,"observed_boottime_ns":observed,"selected":selected,
            "collector_sha256":self.collector_hash,"verifier_sha256":self.verifier_hash,
            "supervisor":supervisor.evidence(),"scanner":scanner.evidence(),"private_view":private_view,
            "scanner_mountinfo":scanner_mountinfo,"supervisor_mountinfo":supervisor_mountinfo,
            "admission":admission,"sources_before":source_before,"sources_after":source_after,"host_namespaces":self.host_namespaces.links});
        self.pinned = Some((selected, supervisor, scanner));
        self.unit_policy = Some(unit_policy);
        Ok(report)
    }
    fn finish_inner(&mut self) -> Result<(), VerifyError> {
        let (selected, supervisor, scanner) = self
            .pinned
            .as_ref()
            .ok_or(VerifyError("NO_PINNED_INVOCATION"))?;
        while supervisor.alive()? || scanner.alive()? {
            if Instant::now() >= self.deadline {
                return Err(VerifyError("COLLECTOR_CLEANUP_UNCONFIRMED"));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let policy = self
            .unit_policy
            .as_ref()
            .ok_or(VerifyError("NO_PINNED_UNIT_POLICY"))?;
        policy.recheck_file()?;
        for unit in self.manager.inventory()? {
            if unit.name == selected.name {
                if unit.invocation != selected.invocation || unit.fragment != selected.fragment {
                    return Err(VerifyError("INVOCATION_REPLACED"));
                }
                policy.recheck(&unit.drop_ins, self.manager.effective(&unit)?)?;
            }
        }
        let (current_collector, digest) = process::fixed_executable(COLLECTOR)?;
        let (current_verifier, own_digest) = process::fixed_executable(VERIFIER)?;
        let old_collector = process::metadata(self.collector.as_raw_fd())?;
        let new_collector = process::metadata(current_collector.as_raw_fd())?;
        let old_verifier = process::metadata(self._verifier.as_raw_fd())?;
        let new_verifier = process::metadata(current_verifier.as_raw_fd())?;
        if digest != self.collector_hash
            || own_digest != self.verifier_hash
            || (old_collector.st_dev, old_collector.st_ino)
                != (new_collector.st_dev, new_collector.st_ino)
            || (old_verifier.st_dev, old_verifier.st_ino)
                != (new_verifier.st_dev, new_verifier.st_ino)
        {
            return Err(VerifyError("INSTALLED_RELEASE_CHANGED"));
        }
        Ok(())
    }
}
impl session::Backend for Acquisition {
    fn observation_cutoff(&self) -> Option<u64> {
        self.observation_cutoff
    }
    fn observe(&mut self) -> Result<serde_json::Value, session::SessionError> {
        self.observe_inner().map_err(|error| {
            self.failure = error.0;
            session::SessionError
        })
    }
    fn finish(&mut self) -> Result<(), session::SessionError> {
        self.finish_inner().map_err(|error| {
            self.failure = error.0;
            session::SessionError
        })
    }
}

pub fn run() -> ! {
    let started = Instant::now();
    let bounds = libc::rlimit {
        rlim_cur: 128 * 1024 * 1024,
        rlim_max: 128 * 1024 * 1024,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_AS, &bounds) } != 0 {
        unsafe {
            libc::_exit(2);
        }
    }
    let origin = boottime();
    if crate::watchdog::arm(Duration::from_secs(12)).is_err() {
        unsafe {
            libc::_exit(2);
        }
    }
    let prepared = startup();
    let Ok((verifier, verifier_hash, collector, collector_hash)) = prepared else {
        eprintln!("persistence verifier requires its fixed installed privileged entrypoint");
        unsafe {
            libc::_exit(2);
        }
    };
    let preparation = (|| -> Result<_, VerifyError> {
        let started_ns = origin?;
        let policy = crate::access::CollectorPolicy::load_fixed()
            .map_err(|_| VerifyError("UNTRUSTED_COLLECTOR_POLICY"))?;
        if policy.authorized_uid == 0 {
            return Err(VerifyError("INVALID_AUTHORIZED_UID"));
        }
        let manager = Manager::open()?;
        let ticks_per_second = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) })
            .ok()
            .filter(|value| *value > 0)
            .ok_or(VerifyError("PROCESS_CLOCK_UNAVAILABLE"))?;
        let host_namespaces = process::host_namespaces()?;
        manager.check_socket()?;
        let initial = manager.inventory()?;
        let boot_raw = process::read_at(libc::AT_FDCWD, c"/proc/sys/kernel/random/boot_id", 38)?;
        let boot = uuid::Uuid::parse_str(boot_raw.trim())
            .map_err(|_| VerifyError("INVALID_BOOT_ID"))?
            .to_string();
        let duplicate = |fd| -> Result<OwnedFd, VerifyError> {
            let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
            if raw < 0 {
                Err(VerifyError("PRIVATE_PIPE_UNAVAILABLE"))
            } else {
                Ok(unsafe { OwnedFd::from_raw_fd(raw) })
            }
        };
        let input = duplicate(0)?;
        let output = duplicate(1)?;
        let deadline = started + Duration::from_secs(12);
        let channel = session::Channel::new(input, output, deadline)
            .map_err(|_| VerifyError("PRIVATE_PIPE_UNAVAILABLE"))?;
        if process::names(
            process::open_at(
                libc::AT_FDCWD,
                c"/proc/self/task",
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )?,
            2,
        )? != [unsafe { libc::getpid() }.to_string()]
        {
            return Err(VerifyError("MULTITHREADED_VERIFIER"));
        }
        filter::install(manager.fd()?, channel.output_fd(), 2)?;
        Ok((
            channel,
            Acquisition {
                manager,
                initial,
                collector,
                collector_hash,
                _verifier: verifier,
                verifier_hash,
                boot,
                started: started_ns,
                deadline,
                pinned: None,
                failure: "INVALID_CONTROL_CHANNEL",
                host_namespaces,
                ticks_per_second,
                observation_cutoff: None,
                unit_policy: None,
            },
        ))
    })();
    let (channel, mut acquisition) = match preparation {
        Ok(value) => value,
        Err(error) => {
            eprintln!("persistence verifier initialization refused: {}", error.0);
            unsafe {
                libc::_exit(2);
            }
        }
    };
    match session::serve(channel, &mut acquisition) {
        Ok(()) => unsafe { libc::_exit(0) },
        Err(_) => {
            eprintln!(
                "persistence verification incomplete: {}",
                acquisition.failure
            );
            unsafe { libc::_exit(3) }
        }
    }
}
