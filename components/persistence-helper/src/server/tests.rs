use super::*;
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};
use uuid::Uuid;

fn framed(raw: &[u8]) -> Vec<u8> {
    let mut bytes = (raw.len() as u32).to_be_bytes().to_vec();
    bytes.extend(raw);
    bytes
}

fn exchange(raw: &[u8], uid: u32) -> (Result<(), TransportFailure>, usize, Vec<u8>) {
    let (mut client, helper) = UnixStream::pair().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let called = Arc::clone(&calls);
    let task = thread::spawn(move || {
        handle_connection(helper, uid, move || {
            called.fetch_add(1, Ordering::SeqCst);
            Ok(SnapshotResponse {
                protocol_version: 1,
                helper_version: "0.1.0",
                session_id: Uuid::new_v4(),
                scopes: vec![],
            })
        })
    });
    client.write_all(raw).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut response = Vec::new();
    if let Err(error) = client.read_to_end(&mut response) {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
    (task.join().unwrap(), calls.load(Ordering::SeqCst), response)
}

#[test]
fn authenticated_snapshot_is_evaluated_once() {
    let (result, calls, response) = exchange(
        &framed(br#"{"protocol_version":1,"operation":"snapshot"}"#),
        unsafe { libc::getuid() },
    );
    assert_eq!(result, Ok(()));
    assert_eq!(calls, 1);
    assert_eq!(
        u32::from_be_bytes(response[..4].try_into().unwrap()) as usize,
        response.len() - 4
    );
    assert!(
        serde_json::from_slice::<serde_json::Value>(&response[4..])
            .unwrap()
            .get("scopes")
            .is_some()
    );
}

#[test]
fn wrong_kernel_peer_uid_cannot_trigger_scan() {
    let (result, calls, response) = exchange(
        &framed(br#"{"protocol_version":1,"operation":"snapshot"}"#),
        u32::MAX,
    );
    assert_eq!(result, Err(TransportFailure::UntrustedPeer));
    assert_eq!(calls, 0);
    assert!(response.is_empty());
}

#[test]
fn status_never_scans_or_exposes_policy_uid() {
    let (result, calls, response) = exchange(
        &framed(br#"{"protocol_version":1,"operation":"status"}"#),
        unsafe { libc::getuid() },
    );
    assert_eq!(result, Ok(()));
    assert_eq!(calls, 0);
    let payload: serde_json::Value = serde_json::from_slice(&response[4..]).unwrap();
    assert_eq!(
        payload,
        serde_json::json!({"protocol_version":1, "helper_version":"0.1.0", "operation":"status"})
    );
}

#[test]
fn invalid_requests_never_scan() {
    for request in [
        br#"{"protocol_version":2,"operation":"snapshot"}"#.as_slice(),
        br#"{"protocol_version":true,"operation":"snapshot"}"#,
        br#"{"protocol_version":1,"operation":"shell"}"#,
        br#"{"protocol_version":1,"operation":"snapshot","root":"/etc/shadow"}"#,
        br#"{"protocol_version":1,"operation":"snapshot","operation":"status"}"#,
        b"not-json",
    ] {
        let (result, calls, response) = exchange(&framed(request), unsafe { libc::getuid() });
        assert_eq!(result, Err(TransportFailure::InvalidRequest));
        assert_eq!(calls, 0);
        assert!(response.is_empty());
    }
}

#[test]
fn invalid_frames_never_allocate_or_scan() {
    for raw in [
        vec![0, 0],
        0_u32.to_be_bytes().to_vec(),
        1025_u32.to_be_bytes().to_vec(),
        framed(b"{}"),
    ]
    .iter()
    {
        let (result, calls, _) = exchange(raw, unsafe { libc::getuid() });
        assert!(matches!(
            result,
            Err(TransportFailure::InvalidFrame | TransportFailure::InvalidRequest)
        ));
        assert_eq!(calls, 0);
    }
}

#[test]
fn pipelined_duplicate_requests_do_not_trigger_two_scans() {
    let request = framed(br#"{"protocol_version":1,"operation":"snapshot"}"#);
    let doubled = [request.as_slice(), request.as_slice()].concat();
    let (result, calls, _) = exchange(&doubled, unsafe { libc::getuid() });
    assert_eq!(result, Err(TransportFailure::InvalidFrame));
    assert_eq!(calls, 0);
}
