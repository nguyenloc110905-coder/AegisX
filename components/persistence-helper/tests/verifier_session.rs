use aegisx_persistence_helper::verification::session::{Backend, Channel, SessionError, serve};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

struct Fixture {
    observed: bool,
}
impl Backend for Fixture {
    fn observe(&mut self) -> Result<Value, SessionError> {
        self.observed = true;
        Ok(json!({"fixture": "bounded acquisition only"}))
    }
    fn finish(&mut self) -> Result<(), SessionError> {
        if self.observed {
            Ok(())
        } else {
            Err(SessionError)
        }
    }
}

fn read_frame(stream: &mut UnixStream) -> Value {
    let mut header = [0; 4];
    stream.read_exact(&mut header).unwrap();
    let mut bytes = vec![0; u32::from_be_bytes(header) as usize];
    stream.read_exact(&mut bytes).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
fn write_raw(stream: &mut UnixStream, bytes: &[u8]) {
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(bytes).unwrap();
}

#[test]
fn real_private_channel_requires_observe_then_finish_with_native_nonce() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        let channel = Channel::new(
            server.try_clone().unwrap().into(),
            server.into(),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        let mut fixture = Fixture { observed: false };
        serve(channel, &mut fixture)
    });
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let ready = read_frame(&mut client);
    assert_eq!(ready["phase"], "READY");
    let nonce = ready["nonce"].as_str().unwrap();
    assert_eq!(nonce.len(), 32);
    write_raw(
        &mut client,
        serde_json::to_vec(&json!({"version":1,"operation":"OBSERVE","nonce":nonce}))
            .unwrap()
            .as_slice(),
    );
    let observed = read_frame(&mut client);
    assert_eq!(observed["phase"], "OBSERVED");
    assert_eq!(observed["evidence"]["fixture"], "bounded acquisition only");
    write_raw(
        &mut client,
        serde_json::to_vec(&json!({"version":1,"operation":"FINISH","nonce":nonce}))
            .unwrap()
            .as_slice(),
    );
    client.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(read_frame(&mut client)["phase"], "FINISHED");
    assert!(thread.join().unwrap().is_ok());
}

#[test]
fn selectors_duplicate_fields_wrong_nonce_or_wrong_phase_never_reach_observation() {
    for (index, raw) in [
        br#"{"version":1,"operation":"OBSERVE","nonce":"wrong"}"#.as_slice(),
        br#"{"version":1,"version":1,"operation":"OBSERVE","nonce":"wrong"}"#,
        br#"{"version":1,"operation":"FINISH","nonce":"wrong"}"#,
        br#"{"version":true,"operation":"OBSERVE","nonce":"wrong"}"#,
        br#"{"version":1,"operation":"OBSERVE","nonce":"wrong","pid":1}"#,
    ]
    .into_iter()
    .enumerate()
    {
        let (mut client, server) = UnixStream::pair().unwrap();
        let thread = std::thread::spawn(move || {
            let channel = Channel::new(
                server.try_clone().unwrap().into(),
                server.into(),
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            let mut fixture = Fixture { observed: false };
            let result = serve(channel, &mut fixture);
            (result.is_err(), fixture.observed)
        });
        let ready = read_frame(&mut client);
        let raw = String::from_utf8(raw.to_vec()).unwrap();
        let payload = if index == 0 {
            raw
        } else {
            raw.replace("wrong", ready["nonce"].as_str().unwrap())
        };
        write_raw(&mut client, payload.as_bytes());
        assert_eq!(thread.join().unwrap(), (true, false));
    }
}

#[test]
fn silent_partial_and_oversized_controls_have_one_absolute_deadline() {
    for bytes in [
        &b""[..],
        &b"\x00\x00\x00\x00"[..],
        &b"\x00\x00\x00\x10{"[..],
        &b"\x00\x00\x10\x01"[..],
    ] {
        let (mut client, server) = UnixStream::pair().unwrap();
        let thread = std::thread::spawn(move || {
            let started = Instant::now();
            let channel = Channel::new(
                server.try_clone().unwrap().into(),
                server.into(),
                started + Duration::from_millis(60),
            )
            .unwrap();
            let mut fixture = Fixture { observed: false };
            assert!(serve(channel, &mut fixture).is_err());
            assert!(!fixture.observed);
            assert!(started.elapsed() < Duration::from_secs(1));
        });
        read_frame(&mut client);
        client.write_all(bytes).unwrap();
        thread.join().unwrap();
    }
}

#[test]
fn exact_control_bound_is_accepted_but_repeated_observe_is_not_a_finish() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        let channel = Channel::new(
            server.try_clone().unwrap().into(),
            server.into(),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        serve(channel, &mut Fixture { observed: false })
    });
    let nonce = read_frame(&mut client)["nonce"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut bytes =
        serde_json::to_vec(&json!({"version":1,"operation":"OBSERVE","nonce":nonce})).unwrap();
    bytes.resize(4096, b' ');
    write_raw(&mut client, &bytes);
    assert_eq!(read_frame(&mut client)["phase"], "OBSERVED");
    write_raw(&mut client, &bytes);
    assert!(thread.join().unwrap().is_err());
}

struct LargeFixture(usize);
impl Backend for LargeFixture {
    fn observe(&mut self) -> Result<Value, SessionError> {
        Ok(json!({"bounded_fixture":"x".repeat(self.0)}))
    }
    fn finish(&mut self) -> Result<(), SessionError> {
        Ok(())
    }
}

#[test]
fn report_overflow_and_output_backpressure_cannot_block_session() {
    for size in [512 * 1024, 4 * 1024 * 1024] {
        let (mut client, server) = UnixStream::pair().unwrap();
        let thread = std::thread::spawn(move || {
            let started = Instant::now();
            let channel = Channel::new(
                server.try_clone().unwrap().into(),
                server.into(),
                started + Duration::from_millis(200),
            )
            .unwrap();
            let result = serve(channel, &mut LargeFixture(size));
            assert!(result.is_err());
            assert!(started.elapsed() < Duration::from_secs(2));
        });
        let nonce = read_frame(&mut client)["nonce"]
            .as_str()
            .unwrap()
            .to_owned();
        write_raw(
            &mut client,
            &serde_json::to_vec(&json!({"version":1,"operation":"OBSERVE","nonce":nonce})).unwrap(),
        );
        // Intentionally stop reading. Only the owned thread/FDs participate.
        thread.join().unwrap();
    }
}

struct SlowFixture;
impl Backend for SlowFixture {
    fn observe(&mut self) -> Result<Value, SessionError> {
        std::thread::sleep(Duration::from_millis(1600));
        Ok(json!({"late":true}))
    }
    fn finish(&mut self) -> Result<(), SessionError> {
        Ok(())
    }
}

#[test]
fn observation_budget_includes_backend_work_and_report_delivery() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        let channel = Channel::new(
            server.try_clone().unwrap().into(),
            server.into(),
            Instant::now() + Duration::from_secs(4),
        )
        .unwrap();
        serve(channel, &mut SlowFixture)
    });
    let ready = read_frame(&mut client);
    write_raw(
        &mut client,
        &serde_json::to_vec(&json!({"version":1,"operation":"OBSERVE","nonce":ready["nonce"]}))
            .unwrap(),
    );
    let mut byte = [0];
    assert_eq!(
        client.read(&mut byte).unwrap(),
        0,
        "late OBSERVED must not be emitted"
    );
    assert!(thread.join().unwrap().is_err());
}

#[test]
fn trailing_controls_after_finish_are_rejected() {
    for trailing in [vec![0], 4097_u32.to_be_bytes().to_vec()] {
        let (mut client, server) = UnixStream::pair().unwrap();
        let thread = std::thread::spawn(move || {
            let channel = Channel::new(
                server.try_clone().unwrap().into(),
                server.into(),
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            serve(channel, &mut Fixture { observed: false })
        });
        let ready = read_frame(&mut client);
        write_raw(
            &mut client,
            &serde_json::to_vec(&json!({"version":1,"operation":"OBSERVE","nonce":ready["nonce"]}))
                .unwrap(),
        );
        read_frame(&mut client);
        let payload =
            serde_json::to_vec(&json!({"version":1,"operation":"FINISH","nonce":ready["nonce"]}))
                .unwrap();
        let mut combined = (payload.len() as u32).to_be_bytes().to_vec();
        combined.extend(payload);
        combined.extend(trailing);
        client.write_all(&combined).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(
            thread.join().unwrap().is_err(),
            "trailing control bytes accepted"
        );
    }
}

#[test]
fn observation_output_cannot_use_the_longer_finish_deadline() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        let started = Instant::now();
        let channel = Channel::new(
            server.try_clone().unwrap().into(),
            server.into(),
            started + Duration::from_secs(4),
        )
        .unwrap();
        assert!(serve(channel, &mut LargeFixture(512 * 1024)).is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
    });
    let ready = read_frame(&mut client);
    write_raw(
        &mut client,
        &serde_json::to_vec(&json!({"version":1,"operation":"OBSERVE","nonce":ready["nonce"]}))
            .unwrap(),
    );
    // No reader: OBSERVED must fail at its phase bound, not the 4-second session bound.
    thread.join().unwrap();
}

struct ExpiredFixture;
impl Backend for ExpiredFixture {
    fn observe(&mut self) -> Result<Value, SessionError> {
        Ok(json!({"fixture":true}))
    }
    fn observation_cutoff(&self) -> Option<u64> {
        Some(0)
    }
    fn finish(&mut self) -> Result<(), SessionError> {
        panic!("expired acquisition reached FINISH")
    }
}

#[test]
fn expired_collector_clock_cutoff_refuses_even_a_fast_report() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let thread = std::thread::spawn(move || {
        let channel = Channel::new(
            server.try_clone().unwrap().into(),
            server.into(),
            Instant::now() + Duration::from_secs(4),
        )
        .unwrap();
        serve(channel, &mut ExpiredFixture)
    });
    let ready = read_frame(&mut client);
    write_raw(
        &mut client,
        &serde_json::to_vec(&json!({"version":1,"operation":"OBSERVE","nonce":ready["nonce"]}))
            .unwrap(),
    );
    let mut byte = [0];
    assert_eq!(client.read(&mut byte).unwrap(), 0);
    assert!(thread.join().unwrap().is_err());
}
