use aegisx_persistence_helper::verification::unit_policy::{EffectiveService, profile_for};

#[test]
fn only_empty_or_exact_reviewed_drop_ins_select_a_profile() {
    assert_eq!(profile_for(&[]).unwrap(), "systemd-strict-v1");
    assert_eq!(
        profile_for(&["/usr/lib/systemd/system/service.d/10-timeout-abort.conf".into()]).unwrap(),
        "fedora-stop-abort-v1"
    );
    for paths in [
        vec!["/tmp/10-timeout-abort.conf".into()],
        vec!["/usr/lib/systemd/system/service.d/10-timeout-abort.conf".into(); 2],
        vec!["/usr/lib/systemd/system/service.d/unknown.conf".into()],
    ] {
        assert!(profile_for(&paths).is_err());
    }
}

#[test]
fn effective_abort_cannot_change_signals_deadlines_or_types() {
    let mut values = serde_json::json!({
        "Type":"exec", "Restart":"no", "KillMode":"control-group", "SendSIGKILL":true,
        "KillSignal":9, "FinalKillSignal":9, "WatchdogSignal":9,
        "TimeoutStartFailureMode":"kill", "TimeoutStopFailureMode":"abort",
        "TimeoutStartUSec":8000000, "RuntimeMaxUSec":8000000,
        "TimeoutStopUSec":1000, "TimeoutAbortUSec":1000, "LimitCORE":0,"LimitCORESoft":0
    });
    let valid: EffectiveService = serde_json::from_value(values.clone()).unwrap();
    valid.validate("fedora-stop-abort-v1").unwrap();
    assert!(valid.validate("systemd-strict-v1").is_err());
    for (key, wrong) in [
        ("WatchdogSignal", serde_json::json!(6)),
        ("TimeoutAbortUSec", serde_json::json!(90000000)),
        ("SendSIGKILL", serde_json::json!(1)),
        ("LimitCORE", serde_json::json!(true)),
        ("KillSignal", serde_json::json!(9.0)),
    ] {
        let old = values[key].clone();
        values[key] = wrong;
        let bad: EffectiveService = serde_json::from_value(values.clone()).unwrap();
        assert!(bad.validate("fedora-stop-abort-v1").is_err(), "{key}");
        values[key] = old;
    }
}
