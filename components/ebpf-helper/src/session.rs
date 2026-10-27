use std::collections::VecDeque;

use thiserror::Error;
use uuid::Uuid;

pub const MAX_UNACKNOWLEDGED: usize = 10_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("sequence counter overflowed")]
    SequenceOverflow,
    #[error("unacknowledged data limit reached")]
    UnacknowledgedLimit,
    #[error("acknowledgement is not monotonic")]
    NonMonotonicAck,
    #[error("acknowledgement exceeds sent sequence")]
    AckBeyondSent,
    #[error("control message session does not match")]
    SessionMismatch,
}

pub struct Session {
    session_id: Uuid,
    next_sequence: u64,
    last_sent: u64,
    last_acknowledged: u64,
    last_lifecycle_sequence: u64,
    last_credential_sequence: u64,
    unacknowledged_data: VecDeque<u64>,
}

impl Session {
    pub fn new(session_id: Uuid) -> Self {
        Self::with_next_sequence_for_test(session_id, 1)
    }

    #[doc(hidden)]
    pub fn with_next_sequence_for_test(session_id: Uuid, next_sequence: u64) -> Self {
        Self {
            session_id,
            next_sequence,
            last_sent: next_sequence.saturating_sub(1),
            last_acknowledged: next_sequence.saturating_sub(1),
            last_lifecycle_sequence: 0,
            last_credential_sequence: 0,
            unacknowledged_data: VecDeque::new(),
        }
    }

    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    pub fn next_sequence(&mut self) -> Result<u64, SessionError> {
        let sequence = self.next_sequence;
        if sequence == 0 {
            return Err(SessionError::SequenceOverflow);
        }
        self.next_sequence = sequence.checked_add(1).unwrap_or(0);
        self.last_sent = sequence;
        Ok(sequence)
    }

    pub fn record_lifecycle(&mut self) -> Result<u64, SessionError> {
        let sequence = self.record_data()?;
        self.last_lifecycle_sequence = sequence;
        Ok(sequence)
    }

    pub fn record_credential(&mut self) -> Result<u64, SessionError> {
        let sequence = self.record_data()?;
        self.last_credential_sequence = sequence;
        Ok(sequence)
    }

    fn record_data(&mut self) -> Result<u64, SessionError> {
        if self.unacknowledged_data.len() >= MAX_UNACKNOWLEDGED {
            return Err(SessionError::UnacknowledgedLimit);
        }
        let sequence = self.next_sequence()?;
        self.unacknowledged_data.push_back(sequence);
        Ok(sequence)
    }

    pub fn acknowledge(&mut self, sequence: u64) -> Result<(), SessionError> {
        if sequence <= self.last_acknowledged {
            return Err(SessionError::NonMonotonicAck);
        }
        if sequence > self.last_sent {
            return Err(SessionError::AckBeyondSent);
        }
        self.last_acknowledged = sequence;
        while self
            .unacknowledged_data
            .front()
            .is_some_and(|queued| *queued <= sequence)
        {
            self.unacknowledged_data.pop_front();
        }
        Ok(())
    }

    pub fn validate_control_session(&self, session_id: Uuid) -> Result<(), SessionError> {
        if session_id != self.session_id {
            return Err(SessionError::SessionMismatch);
        }
        Ok(())
    }

    pub fn unacknowledged(&self) -> usize {
        self.unacknowledged_data.len()
    }

    pub fn last_lifecycle_sequence(&self) -> u64 {
        self.last_lifecycle_sequence
    }

    pub fn last_credential_sequence(&self) -> u64 {
        self.last_credential_sequence
    }
}
