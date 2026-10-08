//! Unprivileged, fixed-root metadata inspection for development acceptance only.
fn main() {
    let result = aegisx_persistence_helper::scanner::scan_fixed_scopes()
        .and_then(|snapshot| aegisx_persistence_helper::protocol::encode_snapshot(&snapshot));
    match result {
        Ok(bytes) => println!("{}", String::from_utf8(bytes).expect("JSON encoding")),
        Err(category) => {
            eprintln!("snapshot unavailable: {category:?}");
            std::process::exit(2);
        }
    }
}
