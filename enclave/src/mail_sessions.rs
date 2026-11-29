//! The signed-in IMAP connections a node keeps between the reads of a record.
//!
//! A read of a mailbox opens a connection to the IMAP server and signs in with the mail
//! application password of its record. A caller that reads a mailbox sends several reads
//! within a short time, so when a read ends, the node keeps that connection for the next read
//! of the same record, which then neither opens a connection nor signs in. What is kept is
//! the TLS connection the server accepted the password for: a kept connection holds no byte
//! of the password.
//!
//! - A connection is kept under the key, the `id` and the SHA-256 of the `ct` of the record
//!   it was signed in with ([`SessionKey`]), and under the delegation its call ran under. It
//!   is handed to a read of that record under that delegation and to no other: a record whose
//!   password was replaced signs in anew.
//! - A read takes a kept connection only after its own record is stored and the setting of
//!   its key is read (`crate::api::mail`): a kept connection is no way to a mailbox without a
//!   record.
//! - A kept connection ends [`SESSION_IDLE_MS`] after its last read, and is not handed to a
//!   read [`SESSION_LOGIN_MS`] after its sign-in. So every read takes place within 300
//!   seconds of the moment the service accepted the password, however closely reads follow
//!   each other: a password its user withdrew at the service is of no use to the node after
//!   that time.
//! - The connections of a key end when the delegation of the key is erased, the connection of
//!   a record ends when the service refuses its password, and all of them end when the node
//!   begins to end.
//!
//! A record keeps one connection, and a node keeps [`KEPT_SESSIONS`] of them: at the bound,
//! the connection that has carried no read for the longest time ends for the one that comes.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use credential_enclave_protocol::record::Record;
use sha2::{Digest, Sha256};

use crate::mail::ImapSession;
use crate::state::{lock, NodeLock};

/// How long a connection that carries no read is kept: 30 seconds.
pub const SESSION_IDLE_MS: u64 = 30_000;
/// How long after its sign-in a connection is handed to a read: 300 seconds.
pub const SESSION_LOGIN_MS: u64 = 300_000;
/// The connections a node keeps at the same time.
pub const KEPT_SESSIONS: usize = 1_024;

/// The record a connection was signed in with: its `key_id`, its `id`, and the SHA-256 of its
/// `ct`. A record that opens under the user key of the key has the plaintext its ciphertext
/// holds, so two reads with the same key carry the same mail application password.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SessionKey {
    key_id: String,
    record_id: String,
    ciphertext: [u8; 32],
}

impl SessionKey {
    /// The key of `record`.
    pub fn of(record: &Record) -> SessionKey {
        SessionKey {
            key_id: record.key_id.clone(),
            record_id: record.id.clone(),
            ciphertext: Sha256::digest(record.ct.as_bytes()).into(),
        }
    }
}

/// A connection that carries no read.
struct Kept {
    /// The name of this stay of the connection: the task that ends an idle connection ends
    /// the stay it was started for and no later one.
    stay: u64,
    session: ImapSession,
    /// The delegation the read that kept the connection ran under.
    delegation: u64,
    /// The node time at which the connection came back from its last read.
    idle_ms: u64,
}

/// The connections a node keeps, by the record of each.
///
/// The lock is held around a change of the table and around nothing else. A connection that
/// leaves the table is ended after the lock is free, and no byte of a server is read under
/// it.
#[derive(Default)]
pub struct MailSessions {
    kept: NodeLock<HashMap<SessionKey, Kept>>,
    stays: AtomicU64,
}

/// True when a connection that came back at `idle_ms` and signed in at `login_ms` can carry
/// a read at `now_ms`.
fn carries(idle_ms: u64, login_ms: u64, now_ms: u64) -> bool {
    now_ms < idle_ms.saturating_add(SESSION_IDLE_MS)
        && now_ms < login_ms.saturating_add(SESSION_LOGIN_MS)
}

impl MailSessions {
    /// Takes the kept connection of the record `key` for a read that runs under the
    /// delegation `delegation`. The connection leaves the kept ones in every case. `None`,
    /// and the connection ends, when it was kept under another delegation, when its idle time
    /// passed, or when its sign-in is older than the time a sign-in carries reads.
    pub fn take(&self, key: &SessionKey, delegation: u64, now_ms: u64) -> Option<ImapSession> {
        let kept = lock(&self.kept).remove(key)?;
        let usable =
            kept.delegation == delegation && carries(kept.idle_ms, kept.session.login_ms(), now_ms);
        match usable {
            true => Some(kept.session),
            false => {
                kept.session.end();
                None
            }
        }
    }

    /// Keeps the connection a read gives back, for the next read of the record `key` under
    /// the delegation `delegation`. A connection whose sign-in is older than the time a
    /// sign-in carries reads is ended. A connection the record already keeps (two reads of
    /// the record ran at the same time) stays when its sign-in is the later one.
    ///
    /// The connection ends without a further read when its idle time passed or its sign-in
    /// became too old: a task started here ends this stay then.
    pub fn keep(
        self: &Arc<Self>,
        key: SessionKey,
        delegation: u64,
        session: ImapSession,
        now_ms: u64,
    ) {
        let login_ms = session.login_ms();
        if !carries(now_ms, login_ms, now_ms) {
            session.end();
            return;
        }
        let stay = self.stays.fetch_add(1, Ordering::Relaxed);
        // The connections that end here are ended after the lock is free.
        let mut ended = Vec::new();
        let kept = {
            let mut table = lock(&self.kept);
            let other_stays = table.get(&key).is_some_and(|other| {
                other.delegation == delegation && other.session.login_ms() >= login_ms
            });
            if other_stays {
                ended.push(session);
                false
            } else {
                if table.len() >= KEPT_SESSIONS && !table.contains_key(&key) {
                    let longest_idle = table
                        .iter()
                        .min_by_key(|(_, other)| other.idle_ms)
                        .map(|(key, _)| key.clone());
                    ended.extend(
                        longest_idle
                            .and_then(|key| table.remove(&key))
                            .map(|other| other.session),
                    );
                }
                let replaced = table.insert(
                    key.clone(),
                    Kept {
                        stay,
                        session,
                        delegation,
                        idle_ms: now_ms,
                    },
                );
                ended.extend(replaced.map(|other| other.session));
                true
            }
        };
        ended.into_iter().for_each(ImapSession::end);
        if !kept {
            return;
        }
        let login_left = login_ms
            .saturating_add(SESSION_LOGIN_MS)
            .saturating_sub(now_ms);
        let sessions = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(SESSION_IDLE_MS.min(login_left))).await;
            sessions.end_stay(&key, stay);
        });
    }

    /// Ends the stay `stay` of the connection of `key`, when the connection still is in that
    /// stay: no read took it since.
    fn end_stay(&self, key: &SessionKey, stay: u64) {
        let ended = {
            let mut table = lock(&self.kept);
            match table.get(key) {
                Some(kept) if kept.stay == stay => table.remove(key),
                _ => None,
            }
        };
        if let Some(kept) = ended {
            kept.session.end();
        }
    }

    /// Ends the kept connection of the record `key`, when there is one: the service refused
    /// the mail application password of the record.
    pub fn end(&self, key: &SessionKey) {
        let ended = lock(&self.kept).remove(key);
        if let Some(kept) = ended {
            kept.session.end();
        }
    }

    /// Ends the kept connections of the records of `key_id`: its delegation is gone.
    pub fn end_key(&self, key_id: &str) {
        self.end_where(|key| key.key_id == key_id);
    }

    /// Ends every kept connection: the node begins to end.
    pub fn end_all(&self) {
        self.end_where(|_| true);
    }

    fn end_where(&self, ends: impl Fn(&SessionKey) -> bool) {
        let ended: Vec<Kept> = {
            let mut table = lock(&self.kept);
            let keys: Vec<SessionKey> = table.keys().filter(|key| ends(key)).cloned().collect();
            keys.iter().filter_map(|key| table.remove(key)).collect()
        };
        for kept in ended {
            kept.session.end();
        }
    }

    /// Ends the connections whose time passed at `now_ms`.
    pub fn sweep(&self, now_ms: u64) {
        let ended: Vec<Kept> = {
            let mut table = lock(&self.kept);
            let passed: Vec<SessionKey> = table
                .iter()
                .filter(|(_, kept)| !carries(kept.idle_ms, kept.session.login_ms(), now_ms))
                .map(|(key, _)| key.clone())
                .collect();
            passed.iter().filter_map(|key| table.remove(key)).collect()
        };
        for kept in ended {
            kept.session.end();
        }
    }

    /// The connections the node keeps at this moment.
    #[cfg(test)]
    pub fn count(&self) -> usize {
        lock(&self.kept).len()
    }
}
