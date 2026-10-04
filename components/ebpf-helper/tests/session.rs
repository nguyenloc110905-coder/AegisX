use aegisx_ebpf_helper::session::{MAX_UNACKNOWLEDGED, Session, SessionError};
use uuid::Uuid;

#[test]
fn acknowledgement_is_monotonic_bounded_and_cumulative() {
    let mut session = Session::new(Uuid::nil());
    let first = session.record_lifecycle().unwrap();
    let second = session.record_lifecycle().unwrap();
    let health = session.next_sequence().unwrap();

    assert_eq!((first, second, health), (1, 2, 3));
    assert_eq!(session.unacknowledged(), 2);
    session.acknowledge(2).unwrap();
    assert_eq!(session.unacknowledged(), 0);
    assert_eq!(session.acknowledge(2), Err(SessionError::NonMonotonicAck));
    assert_eq!(session.acknowledge(4), Err(SessionError::AckBeyondSent));
}

#[test]
fn lifecycle_queue_fails_closed_at_ten_thousand_records() {
    let mut session = Session::new(Uuid::nil());
    for _ in 0..MAX_UNACKNOWLEDGED {
        session.record_lifecycle().unwrap();
    }
    assert_eq!(
        session.record_lifecycle(),
        Err(SessionError::UnacknowledgedLimit)
    );
}

#[test]
fn sequence_overflow_fails_closed() {
    let mut session = Session::with_next_sequence_for_test(Uuid::nil(), u64::MAX);
    assert_eq!(session.next_sequence().unwrap(), u64::MAX);
    assert_eq!(session.next_sequence(), Err(SessionError::SequenceOverflow));
}

#[test]
fn control_messages_require_the_active_session() {
    let session_id = Uuid::new_v4();
    let mut session = Session::new(session_id);
    session.next_sequence().unwrap();

    assert_eq!(
        session.validate_control_session(Uuid::new_v4()),
        Err(SessionError::SessionMismatch)
    );
    assert!(session.validate_control_session(session_id).is_ok());
}
