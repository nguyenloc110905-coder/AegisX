#[test]
fn ordinary_invocation_cannot_start_a_collector_or_accept_path_arguments() {
    for args in [vec![], vec!["/etc/shadow"]] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_aegisx-persistence-helper"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            "persistence helper requires the fixed activated root service and exact setup capabilities\n"
        );
    }
}
