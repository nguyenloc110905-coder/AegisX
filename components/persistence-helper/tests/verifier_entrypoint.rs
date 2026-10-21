#[test]
fn ordinary_caller_and_arbitrary_selectors_are_refused_without_report() {
    for args in [vec![], vec!["1"], vec!["/etc/shadow"], vec!["--help"]] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_aegisx-persistence-verify"))
            .args(args)
            .env("AEGISX_VERIFY_PID", "1")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(
            output.stderr,
            b"persistence verifier requires its fixed installed privileged entrypoint\n"
        );
    }
}
