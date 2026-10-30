//! Opt-in native feasibility gate. Never invoke on the daily host.
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;
use std::time::{Duration, Instant};

use aegisx_ebpf_helper::bpf::ProcessCollector;
use aegisx_ebpf_helper::security::harden_after_initialization;

#[path = "support/provenance_oracle.rs"]
mod oracle;

#[test]
#[ignore = "requires explicitly authorized disposable VM and exact-cap test binary"]
fn native_kernel_context_matches_preexec_oracles_for_elf_and_shebang() {
    assert_ne!(
        unsafe { libc::getuid() },
        0,
        "never root Rust/Python application"
    );
    let expected = std::env::var("AEGISX_NATIVE_PROVENANCE_VM_ID").expect("explicit VM identity");
    assert_eq!(expected.len(), 32);
    assert_eq!(
        fs::read_to_string("/etc/machine-id").unwrap().trim(),
        expected
    );
    assert!(
        Command::new("/usr/bin/systemd-detect-virt")
            .arg("--vm")
            .output()
            .unwrap()
            .status
            .success()
    );
    let authorization = "/etc/aegisx-exec-provenance-lab";
    let info = fs::symlink_metadata(authorization).unwrap();
    assert!(info.is_file() && info.uid() == 0 && info.mode() & 0o022 == 0 && info.len() <= 4096);
    let receipt = fs::read_to_string(authorization).unwrap();
    for field in [
        "purpose=exec-provenance-native-proof",
        "approved_by=user",
        "disposable=true",
    ] {
        assert!(receipt.lines().any(|line| line == field));
    }
    assert!(
        receipt
            .lines()
            .any(|line| line == format!("machine_id={expected}"))
    );

    let held = File::open("/usr/bin/true").unwrap();
    let ground = held.metadata().unwrap();
    let kernel_device = oracle::kernel_device_for_fd(&held).unwrap();
    let filesystem_magic = oracle::magic_for_fd(&held).unwrap();
    let script = std::env::temp_dir().join(format!("aegisx-provenance-{}", uuid::Uuid::new_v4()));
    let mut output = File::options()
        .write(true)
        .create_new(true)
        .open(&script)
        .unwrap();
    std::io::Write::write_all(&mut output, b"#!/usr/bin/true\n").unwrap();
    output
        .set_permissions(fs::Permissions::from_mode(0o700))
        .unwrap();
    drop(output);
    let held_script = File::open(&script).unwrap();
    let script_ground = held_script.metadata().unwrap();
    assert_ne!(
        (script_ground.dev(), script_ground.ino()),
        (ground.dev(), ground.ino())
    );

    let (mut collector, status) =
        ProcessCollector::load_with_provenance(8 * 1024 * 1024, true).unwrap();
    assert_eq!(
        status.unwrap().state,
        "active",
        "fallback is not native acceptance"
    );
    harden_after_initialization().unwrap();
    let mut targets = Vec::new();
    for executable in [std::path::Path::new("/usr/bin/true"), script.as_path()] {
        let mut child = Command::new(executable).spawn().unwrap();
        targets.push((child.id(), executable.to_str().unwrap().to_owned()));
        assert!(child.wait().unwrap().success());
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut matched = std::collections::HashSet::new();
    while matched.len() < 2 && Instant::now() < deadline {
        for observed in collector.consume_observed(64).unwrap() {
            if observed.lifecycle.kind != 2 {
                continue;
            }
            let Some((_, expected_path)) = targets
                .iter()
                .find(|(pid, _)| *pid == observed.lifecycle.pid)
            else {
                continue;
            };
            assert!(
                matched.insert(observed.lifecycle.pid),
                "duplicate exec hook"
            );
            let metadata = observed.exec_file_provenance.unwrap();
            assert_eq!(metadata.version, 2);
            assert_eq!(metadata.identity_scope, "kernel_inode_superblock");
            assert_eq!(metadata.state, "available");
            assert_eq!(metadata.inode, Some(ground.ino()));
            assert_eq!(metadata.dev_major, Some(kernel_device.0));
            assert_eq!(metadata.dev_minor, Some(kernel_device.1));
            assert_eq!(metadata.filesystem_magic, Some(filesystem_magic));
            assert_eq!(metadata.link_count, Some(ground.nlink() as u32));
            assert_eq!(metadata.file_type, Some(32768));
            let end = observed
                .lifecycle
                .executable
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(256);
            assert_eq!(
                std::str::from_utf8(&observed.lifecycle.executable[..end]).unwrap(),
                expected_path
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let (_, _, lost) = collector.counters().unwrap();
    assert_eq!(lost, 0);
    fs::remove_file(script).unwrap();
    assert_eq!(
        matched.len(),
        2,
        "both pre-exec kernel-context oracles must match"
    );
    println!(
        "{}",
        serde_json::json!({
            "native_context_verified": true, "matches": matched.len(), "reported_lost": lost,
            "identity_scope":"kernel_inode_superblock", "filesystem_magic":filesystem_magic,
            "kernel_device":[kernel_device.0,kernel_device.1],
            "userspace_device":[libc::major(ground.dev()),libc::minor(ground.dev())],
            "inode":ground.ino(), "script_is_not_captured_file":true
        })
    );
}
