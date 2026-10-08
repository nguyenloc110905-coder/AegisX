use super::*;
use std::{
    io::{Read, Write},
    thread,
};

#[test]
fn a_silent_peer_has_a_real_deadline() {
    let (_client, mut helper) = UnixStream::pair().unwrap();
    let mut output = [0_u8; 4];
    let start = Instant::now();
    let result = read_before_deadline(&mut helper, &mut output, start + Duration::from_millis(10));
    assert_eq!(result, Err(TransportFailure::Timeout));
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_dripping_peer_cannot_reset_the_request_deadline() {
    let (mut client, mut helper) = UnixStream::pair().unwrap();
    let sender = thread::spawn(move || {
        for _ in 0..4 {
            thread::sleep(Duration::from_millis(8));
            if client.write_all(&[0]).is_err() {
                break;
            }
        }
    });
    let mut output = [0_u8; 4];
    let result = read_before_deadline(
        &mut helper,
        &mut output,
        Instant::now() + Duration::from_millis(12),
    );
    assert_eq!(result, Err(TransportFailure::Timeout));
    drop(helper);
    sender.join().unwrap();
}

#[test]
fn slow_response_reader_cannot_extend_the_write_deadline() {
    let (mut client, mut helper) = UnixStream::pair().unwrap();
    let size: libc::c_int = 4096;
    assert_eq!(
        unsafe {
            libc::setsockopt(
                helper.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of_val(&size) as libc::socklen_t,
            )
        },
        0
    );
    let reader = thread::spawn(move || {
        let mut buffer = [0_u8; 1024];
        while let Ok(size) = client.read(&mut buffer) {
            if size == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
    });
    let start = Instant::now();
    let result = write_before_deadline(
        &mut helper,
        &vec![0_u8; 1024 * 1024],
        start + Duration::from_millis(20),
    );
    assert_eq!(result, Err(TransportFailure::Timeout));
    assert!(start.elapsed() < Duration::from_secs(1));
    drop(helper);
    reader.join().unwrap();
}
