//! VM-only, single-thread feasibility proof. Never run on the daily host.
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use aegisx_ebpf_helper::bpf::ProcessCollector;
use aegisx_ebpf_helper::file_identity::{FileIdentityScope, ext4_file_key};
use aegisx_ebpf_helper::file_writes::{FileWriteCollector, FileWriteScope};
use aegisx_ebpf_helper::security::{drop_process_capabilities, harden_after_initialization};
use uuid::Uuid;

struct FixtureChild(Child);

impl Drop for FixtureChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn bounded_line(output: &mut ChildStdout, timeout: Duration, limit: usize) -> String {
    let deadline = Instant::now() + timeout;
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "fixture output deadline exceeded");
        let mut poll = libc::pollfd {
            fd: output.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll points to one initialized live-descriptor entry.
        let ready = unsafe { libc::poll(&mut poll, 1, remaining.as_millis().min(1000) as i32) };
        if ready < 0 {
            assert_eq!(
                std::io::Error::last_os_error().kind(),
                std::io::ErrorKind::Interrupted
            );
            continue;
        }
        if ready == 0 {
            continue;
        }
        let mut byte = [0_u8];
        assert_eq!(
            output.read(&mut byte).unwrap(),
            1,
            "fixture closed output unexpectedly"
        );
        bytes.push(byte[0]);
        assert!(bytes.len() <= limit, "fixture output exceeded bound");
        if byte[0] == b'\n' {
            return String::from_utf8(bytes).unwrap();
        }
    }
}

fn main() {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let pressure = arguments == ["--native-pressure"];
    let identity = arguments == ["--native-identity"];
    assert!(
        arguments == ["--native"] || pressure || identity,
        "explicit --native, --native-pressure or --native-identity required; VM-only program"
    );
    assert_ne!(
        unsafe { libc::getuid() },
        0,
        "application must not run as root"
    );
    assert_ne!(
        unsafe { libc::geteuid() },
        0,
        "effective UID must not be root"
    );
    let expected = std::env::var("AEGISX_FILE_WRITE_VM_ID").expect("explicit VM machine identity");
    assert_eq!(expected.len(), 32);
    assert_eq!(
        fs::read_to_string("/etc/machine-id").unwrap().trim(),
        expected
    );
    assert!(
        Command::new("/usr/bin/systemd-detect-virt")
            .arg("--vm")
            .status()
            .unwrap()
            .success()
    );
    let marker = "/etc/aegisx-file-write-lab";
    let metadata = fs::symlink_metadata(marker).unwrap();
    assert!(
        metadata.is_file()
            && metadata.uid() == 0
            && metadata.mode() & 0o022 == 0
            && metadata.len() <= 4096
    );
    let receipt = fs::read_to_string(marker).unwrap();
    for field in [
        "purpose=file-write-native-proof",
        "approved_by=user",
        "disposable=true",
        &format!("machine_id={expected}"),
    ] {
        assert!(receipt.lines().any(|line| line == field));
    }
    let oracle = "/opt/aegisx-file-write-lab/oracle.py";
    for directory in ["/opt", "/opt/aegisx-file-write-lab"] {
        let metadata = fs::symlink_metadata(directory).unwrap();
        assert!(metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0);
    }
    let metadata = fs::symlink_metadata(oracle).unwrap();
    assert!(metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0);
    assert!(
        fs::read(oracle).unwrap()
            == include_bytes!("../../../labs/file-operation-oracle/oracle.py"),
        "installed oracle differs from the source embedded in this executable"
    );
    let expected_filesystem_uuid: Option<Uuid> = if identity {
        Some(
            std::env::var("AEGISX_FILE_WRITE_FILESYSTEM_UUID")
                .expect("independent VM filesystem UUID oracle required")
                .parse()
                .unwrap(),
        )
    } else {
        None
    };

    let mut lifecycle = ProcessCollector::load_and_attach(1024 * 1024).unwrap();
    let mut child = FixtureChild(
        Command::new("/usr/bin/python3")
            .env_clear()
            .args([
                "-I",
                "-B",
                "-c",
                r#"
import json, os, signal, sys, tempfile
sys.path.insert(0, '/opt/aegisx-file-write-lab')
from oracle import run_oracle
signal.alarm(15)
# Resolve Python's writable-tempdir probe before the measured interval.
# That probe itself performs a genuine four-byte write to a different file.
tempfile.gettempdir()
print('READY', flush=True)
assert sys.stdin.readline() == 'GO\n'
if sys.argv[1] == 'identity':
    with tempfile.TemporaryDirectory(prefix='aegisx-write-identity-') as scratch:
        original = os.path.join(scratch, 'first')
        renamed = os.path.join(scratch, 'renamed')
        alias = os.path.join(scratch, 'alias')
        fd = os.open(original, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        try:
            assert os.write(fd, b'ABCDEFGH') == 8
            first = os.fstat(fd).st_ino
            os.rename(original, renamed)
            assert os.write(fd, b'IJKL') == 4
            os.link(renamed, alias)
            alias_fd = os.open(alias, os.O_WRONLY | os.O_APPEND)
            try:
                assert os.fstat(alias_fd).st_ino == first
                assert os.write(alias_fd, b'MN') == 2
            finally:
                os.close(alias_fd)
            assert os.fstat(fd).st_nlink == 2 and os.fstat(fd).st_size == 14
            second_fd = os.open(os.path.join(scratch, 'second'), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                assert os.write(second_fd, b'Z') == 1
                second = os.fstat(second_fd).st_ino
                assert first != second and os.fstat(second_fd).st_size == 1
            finally:
                os.close(second_fd)
        finally:
            os.close(fd)
    result = dict(inode=first, second_inode=second, scratch_removed=not os.path.exists(scratch))
elif sys.argv[1] == 'pressure':
    with tempfile.TemporaryDirectory(prefix='aegisx-write-pressure-') as scratch:
        fd = os.open(os.path.join(scratch, 'dummy'), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            for _ in range(1100):
                assert os.write(fd, b'x') == 1
            inode = os.fstat(fd).st_ino
            assert os.fstat(fd).st_size == 1100
        finally:
            os.close(fd)
    result = dict(inode=inode, completed_writes=1100, scratch_removed=not os.path.exists(scratch))
else:
    result = run_oracle()
print(json.dumps(result), flush=True)
"#,
            ])
        .arg(if pressure { "pressure" } else if identity { "identity" } else { "basic" })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = child.0.stdout.take().unwrap();
    let ready = bounded_line(&mut output, Duration::from_secs(5), 64);
    assert_eq!(ready, "READY\n");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut start = None;
    while start.is_none() && Instant::now() < deadline {
        for record in lifecycle.consume(64).unwrap() {
            if record.pid == child.0.id() && record.kind == 1 {
                start = Some(record.process_start_boottime_ns);
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let scope = FileWriteScope {
        tgid: child.0.id(),
        leader_start_ns: start.expect("verified fork"),
    };
    let mut writes = FileWriteCollector::load_and_attach(scope).unwrap();
    drop(lifecycle);
    harden_after_initialization().unwrap();
    drop_process_capabilities().unwrap();
    let status = fs::read_to_string("/proc/self/status").unwrap();
    for field in [
        "CapEff:\t0000000000000000",
        "CapPrm:\t0000000000000000",
        "CapInh:\t0000000000000000",
        "CapAmb:\t0000000000000000",
        "NoNewPrivs:\t1",
    ] {
        assert!(status.lines().any(|line| line == field));
    }
    child.0.stdin.take().unwrap().write_all(b"GO\n").unwrap();
    let text = bounded_line(&mut output, Duration::from_secs(20), 65536);
    let deadline = Instant::now() + Duration::from_secs(5);
    let exit = loop {
        if let Some(exit) = child.0.try_wait().unwrap() {
            break exit;
        }
        assert!(Instant::now() < deadline, "fixture exit deadline exceeded");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(exit.success());
    let oracle: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(oracle["scratch_removed"], true);
    let inode = if identity {
        oracle["inode"].as_u64().unwrap()
    } else if pressure {
        assert_eq!(oracle["completed_writes"], 1100);
        oracle["inode"].as_u64().unwrap()
    } else {
        assert_eq!(oracle["schema_version"], 1);
        assert_eq!(oracle["kind"], "userspace_file_operation_oracle");
        assert_eq!(oracle["actor_pid"], scope.tgid);
        assert_eq!(oracle["collector_verified"], false);
        assert_eq!(oracle["cases"].as_array().unwrap().len(), 7);
        let operations: Vec<_> = oracle["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| case["operation"].as_str().unwrap())
            .collect();
        assert_eq!(
            operations,
            [
                "write",
                "pwrite",
                "writev",
                "rejected_write",
                "rename",
                "truncate",
                "mmap"
            ]
        );
        assert_eq!(oracle["cases"][0]["returned_bytes"], 8);
        assert_eq!(oracle["cases"][1]["returned_bytes"], 4);
        assert_eq!(oracle["cases"][2]["returned_bytes"], 6);
        assert_eq!(oracle["cases"][3]["errno"], 9);
        assert!(
            oracle["cases"]
                .as_array()
                .unwrap()
                .iter()
                .all(|case| case["verified"] == true)
        );
        oracle["cases"][0]["userspace_inode"].as_u64().unwrap()
    };
    let mut records = Vec::new();
    loop {
        let batch = writes.consume(64).unwrap();
        if batch.is_empty() {
            break;
        }
        records.extend(batch);
    }
    assert_eq!(
        records.len(),
        if pressure {
            1024
        } else if identity {
            4
        } else {
            2
        },
        "writev/mmap/rename/truncate/rejected write are not positive vfs_write"
    );
    for record in &records {
        scope.accepts(*record).unwrap();
        assert_eq!(
            record.inode,
            if identity && record.written_bytes == 1 {
                oracle["second_inode"].as_u64().unwrap()
            } else {
                inode
            },
            "controlled single-file inode, not a universal file identity"
        );
        assert_eq!(
            record.filesystem_magic, 0xef53,
            "this particular proof requires ext4"
        );
    }
    let mut sizes: Vec<_> = records.iter().map(|record| record.written_bytes).collect();
    sizes.sort_unstable();
    if pressure {
        assert!(sizes.iter().all(|bytes| *bytes == 1));
    } else if identity {
        assert_eq!(sizes, [1, 2, 4, 8]);
    } else {
        assert_eq!(sizes, [4, 8]);
    }
    let counters = writes.counters().unwrap();
    assert_eq!(
        counters.produced,
        if pressure {
            1024
        } else if identity {
            4
        } else {
            2
        }
    );
    assert_eq!(counters.ring_lost, 0);
    assert_eq!(counters.read_errors, 0);
    if pressure {
        assert!(counters.selected >= 1100);
        assert!(counters.limit_suppressed >= 76);
        assert_eq!(counters.limit_suppressed, counters.selected - 1024);
    } else {
        assert_eq!(counters.limit_suppressed, 0);
    }
    sizes.dedup();
    let distinct_file_keys = if let Some(expected_uuid) = expected_filesystem_uuid {
        let scope = FileIdentityScope {
            boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .unwrap()
                .trim()
                .parse()
                .unwrap(),
            session_id: Uuid::new_v4(),
        };
        let mut all = HashSet::new();
        let mut aliases = HashSet::new();
        for record in &records {
            assert_eq!(record.version, 2);
            assert_eq!(Uuid::from_bytes(record.filesystem_uuid), expected_uuid);
            let key = ext4_file_key(scope, *record).unwrap();
            all.insert(key);
            if record.inode == inode {
                aliases.insert(key);
            }
        }
        assert_eq!(
            aliases.len(),
            1,
            "rename/hardlink must not inflate file count"
        );
        assert_eq!(
            all.len(),
            2,
            "separate controlled file must remain distinct"
        );
        Some(all.len())
    } else {
        None
    };
    println!(
        "{}",
        serde_json::json!({
            "proof": if pressure { "file_write_admission_limit" } else if identity { "ext4_file_identity" } else { "synchronous_write_feasibility" },
            "native_verified": true,
            "captured_records": records.len(), "written_bytes": sizes,
            "reported_ring_lost": counters.ring_lost, "read_errors": counters.read_errors,
            "limit_suppressed": counters.limit_suppressed, "selected": counters.selected,
            "oracle_cases": if pressure || identity { 0 } else { 7 },
            "distinct_file_keys": distinct_file_keys,
            "application_uid": unsafe { libc::getuid() }, "capabilities_dropped": true,
            "oracle_source_matches_embedded": true,
            "not_ransomware_detection": true
        })
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn child(code: &str) -> FixtureChild {
        FixtureChild(
            Command::new("/usr/bin/python3")
                .args(["-I", "-c", code])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    #[test]
    fn complete_fixture_line_is_read_without_native_privileges() {
        let mut fixture = child("print('READY', flush=True)");
        let mut output = fixture.0.stdout.take().unwrap();
        assert_eq!(
            bounded_line(&mut output, Duration::from_secs(2), 64),
            "READY\n"
        );
    }

    #[test]
    fn stalled_fixture_times_out_and_is_killed_and_reaped() {
        let mut fixture = child("import time; time.sleep(3)");
        let pid = fixture.0.id() as i32;
        let mut output = fixture.0.stdout.take().unwrap();
        let begin = Instant::now();
        assert!(
            catch_unwind(AssertUnwindSafe(|| bounded_line(
                &mut output,
                Duration::from_millis(50),
                64
            )))
            .is_err()
        );
        drop(fixture);
        assert!(begin.elapsed() < Duration::from_secs(2));
        let mut status = 0;
        // SAFETY: pid names only our spawned fixture and status is writable.
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    fn oversized_output_is_rejected_before_it_can_grow_without_bound() {
        let mut fixture = child("print('X' * 100, flush=True)");
        let mut output = fixture.0.stdout.take().unwrap();
        assert!(
            catch_unwind(AssertUnwindSafe(|| bounded_line(
                &mut output,
                Duration::from_secs(2),
                64
            )))
            .is_err()
        );
    }
}
