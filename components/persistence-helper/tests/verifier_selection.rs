use aegisx_persistence_helper::verification::manager::{Manager, UnitRecord, choose_fresh};

fn unit() -> UnitRecord {
    UnitRecord {
        name: "aegisx-persistence@0-1000-local.service".into(),
        fragment: "/etc/systemd/system/aegisx-persistence@.service".into(),
        drop_ins: vec![],
        main_pid: 42,
        invocation: [1; 16],
        cgroup: "/system.slice/aegisx-persistence@0-1000-local.service".into(),
        active: "active".into(),
    }
}

#[test]
fn selects_one_fresh_owned_invocation_not_a_stale_pid() {
    let selected = choose_fresh(&[], &[unit()]).unwrap();
    assert_eq!(selected.main_pid, 42);
    assert_eq!(selected.invocation, [1; 16]);
    assert!(choose_fresh(&[unit()], &[unit()]).is_err());
    let mut restarted = unit();
    restarted.invocation = [2; 16];
    assert_eq!(
        choose_fresh(&[unit()], &[restarted]).unwrap().invocation,
        [2; 16]
    );
}

#[test]
fn reviewed_override_is_only_eligible_for_later_pinned_policy_validation() {
    let mut record = unit();
    record
        .drop_ins
        .push("/usr/lib/systemd/system/service.d/10-timeout-abort.conf".into());
    assert_eq!(choose_fresh(&[], &[record]).unwrap().main_pid, 42);
}

#[test]
fn zero_multiple_foreign_overridden_or_malformed_units_are_not_selected() {
    assert!(choose_fresh(&[], &[]).is_err());
    assert!(choose_fresh(&[], &[unit(), unit()]).is_err());
    for damage in 0..8 {
        let mut record = unit();
        match damage {
            0 => record.name = "ssh.service".into(),
            1 => record.fragment = "/tmp/foreign.service".into(),
            2 => record
                .drop_ins
                .push("/usr/lib/systemd/system/service.d/timeout.conf".into()),
            3 => record.main_pid = 0,
            4 => record.invocation = [0; 16],
            5 => record.cgroup = "/user.slice/foreign".into(),
            6 => record.active = "failed".into(),
            _ => record.name = "aegisx-persistence@bad/name.service".into(),
        }
        assert!(choose_fresh(&[], &[record]).is_err(), "damage={damage}");
    }
}

#[test]
fn cgroup_suffix_and_duplicate_inventory_cannot_hide_an_unrelated_process() {
    let mut record = unit();
    record.cgroup.push_str(".other");
    assert!(choose_fresh(&[], &[record]).is_err());
    assert!(choose_fresh(&[unit(), unit()], &[unit()]).is_err());
}

#[test]
#[ignore = "read-only integration requires a host systemd system manager"]
fn actual_runtime_soname_queries_the_host_manager_without_headers_or_subprocesses() {
    let manager = Manager::open().unwrap();
    let units = manager.inventory().unwrap();
    assert!(units.len() <= 256);
    assert!(
        units
            .iter()
            .all(|unit| unit.name.starts_with("aegisx-persistence@"))
    );
}
