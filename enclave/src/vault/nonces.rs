//! The numbers of the envelopes a node of the send role used.
//!
//! An envelope of `vault/handoff` carries a number and an end. A node of the send role sends
//! the request of an envelope once: it marks the number before it sends, and an envelope
//! whose number is marked sends nothing. A number is kept for 60 seconds from its mark, twice
//! the time an envelope can be used in, and it is marked only while the end of its envelope
//! has not passed. The end is judged by the node time the number is marked at, under the one
//! lock of this table, and node time does not decrease. So a call that comes to mark a number
//! after the table dropped it finds the end of the envelope passed: no envelope sends two
//! requests.
//!
//! The table never drops a number before that time. When it is full, a further envelope is
//! refused and no number is forgotten: a forgotten number is an envelope that can be sent
//! again.

use std::collections::{HashSet, VecDeque};

use credential_enclave_protocol::limits::{SEND_NONCES_MAX, SEND_NONCE_KEPT_MS};

use crate::state::{lock, NodeLock};

#[derive(Default)]
struct Marked {
    numbers: HashSet<[u8; 16]>,
    /// The numbers in the order of their marks, each with the node time of its mark.
    order: VecDeque<([u8; 16], u64)>,
}

impl Marked {
    /// Drops the numbers whose time passed at `now_ms`.
    fn drop_passed(&mut self, now_ms: u64) {
        while let Some((oldest, marked_ms)) = self.order.front().copied() {
            if now_ms < marked_ms.saturating_add(SEND_NONCE_KEPT_MS) {
                break;
            }
            self.numbers.remove(&oldest);
            self.order.pop_front();
        }
    }
}

/// The table of the used numbers.
#[derive(Default)]
pub struct UsedNonces(NodeLock<Marked>);

/// Why a number was not marked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceRefusal {
    /// The end of the envelope has passed, or lies further ahead than an envelope can end.
    OutOfTime,
    /// The number is marked: its envelope was used before.
    Used,
    /// The table holds as many numbers as it keeps.
    Full,
}

impl UsedNonces {
    /// Marks the number of an envelope that ends at `not_after_ms`. `now` gives the node
    /// time, and it is read under the lock of the table.
    pub fn mark(
        &self,
        nonce: [u8; 16],
        not_after_ms: u64,
        now: impl FnOnce() -> u64,
    ) -> Result<(), NonceRefusal> {
        let mut marked = lock(&self.0);
        let now_ms = now();
        let ahead_ms = not_after_ms.saturating_sub(now_ms);
        if ahead_ms == 0 || ahead_ms > SEND_NONCE_KEPT_MS {
            return Err(NonceRefusal::OutOfTime);
        }
        marked.drop_passed(now_ms);
        if marked.numbers.contains(&nonce) {
            return Err(NonceRefusal::Used);
        }
        if marked.numbers.len() >= SEND_NONCES_MAX {
            return Err(NonceRefusal::Full);
        }
        marked.numbers.insert(nonce);
        marked.order.push_back((nonce, now_ms));
        Ok(())
    }

    /// Drops the numbers whose time passed at `now_ms`.
    pub fn sweep(&self, now_ms: u64) {
        lock(&self.0).drop_passed(now_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_marked_once_and_only_while_its_envelope_has_not_ended() {
        let nonces = UsedNonces::default();
        let now = 1_800_000_000_000u64;
        assert_eq!(nonces.mark([1; 16], now + 30_000, || now), Ok(()));
        assert_eq!(
            nonces.mark([1; 16], now + 30_000, || now + 1),
            Err(NonceRefusal::Used)
        );
        // An envelope whose end passed, and one that ends further ahead than an envelope can.
        assert_eq!(
            nonces.mark([2; 16], now, || now),
            Err(NonceRefusal::OutOfTime)
        );
        assert_eq!(
            nonces.mark([2; 16], now + 60_001, || now),
            Err(NonceRefusal::OutOfTime)
        );
        // The number is still marked when its envelope ends, and the end has passed when the
        // table drops it.
        assert_eq!(
            nonces.mark([1; 16], now + 30_000, || now + 29_999),
            Err(NonceRefusal::Used)
        );
        nonces.sweep(now + 60_000);
        assert_eq!(
            nonces.mark([1; 16], now + 30_000, || now + 60_000),
            Err(NonceRefusal::OutOfTime)
        );
    }
}
