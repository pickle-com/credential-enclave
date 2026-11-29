//! The planned termination: what the host program does between the termination signal and the
//! end of the node.
//!
//! A planned termination does not fail what a user is doing. A call the node is in the middle
//! of when it ends is cut: its caller reads a connection that ended without a response and
//! does not know whether its request reached the provider. And a user who is passing the
//! consent screen of a provider comes back to the node that began the authorization. So, on
//! the termination signal (SIGTERM), the host program
//!
//! 1. answers `/readyz` with 503 from then on (`status.rs`). A caller sends calls to a node
//!    whose pod is ready, so no new call comes to the pod;
//! 2. sends `POST /v4/close` to the node ([`Wait::begin`]). A closed node takes no new call
//!    that uses a credential and begins no authorization;
//! 3. reads the `health` call of the node every 500 milliseconds until `slots_in_use` and
//!    `pending_authorizations` are both 0, and goes on at once when they are. The wait ends
//!    660 seconds after the signal at the latest: the longer of the longest time limit of one
//!    call (600 seconds, a `forward` that answers as a stream) and the time an authorization
//!    can be finished in (600 seconds), and 60 seconds for a call that arrived at their end;
//! 4. takes no further connection ([`InboundDoor::close`]) and waits up to 60 seconds for the
//!    connections it relays to end: the last part of a response may still be on its way to
//!    its caller;
//! 5. ends the node (`main.rs`) and exits with the status 0.
//!
//! The termination grace period of the pod is longer than the sum of the two limits (720
//! seconds). A node that does not answer is asked again until the limit of step 3: its calls
//! may be going on all the same.
//!
//! A node does not move its delegations to another node when it ends. They are at the two
//! other nodes of the assignment of each account, and the node that starts in the place of
//! this one takes them over from those two.

use std::time::Duration;

use hyper::Method;
use tokio::time::Instant;

use crate::http;
use crate::log;
use crate::relay::{InboundDoor, NodeConnector, Pipes};
use crate::status::node_health;
use crate::watch::EnclaveWatch;

/// The longest wait for the calls and the authorizations of the node, from the termination
/// signal.
pub const CALLS_WAIT: Duration = Duration::from_secs(660);
/// The longest wait for the connections the inbound relay holds, from the moment it takes no
/// further connection.
pub const CALLERS_WAIT: Duration = Duration::from_secs(60);
/// The longest time from the termination signal to the end of the two waits.
pub const WAIT_LONGEST: Duration = Duration::from_secs(720);
const _: () = assert!(WAIT_LONGEST.as_secs() == CALLS_WAIT.as_secs() + CALLERS_WAIT.as_secs());

/// Pause between two looks at the node.
const POLL_PAUSE: Duration = Duration::from_millis(500);
/// Pause between two looks at the connections of the callers. The relay takes no further
/// connection then, and the connections it holds end within milliseconds when nothing but
/// answers `closing` is on its way: the node ends as soon as they have ended.
const CALLERS_POLL_PAUSE: Duration = Duration::from_millis(20);
/// Longest round trip of the `close` call.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// What a node is in the middle of: its calls that use a credential and the authorizations it
/// began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InProgress {
    pub calls: u64,
    pub authorizations: u64,
}

impl InProgress {
    fn none(&self) -> bool {
        self.calls == 0 && self.authorizations == 0
    }
}

/// How the wait of a planned termination ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The node is closed and is in the middle of nothing, the inbound relay takes no further
    /// connection, and every connection it held has ended.
    Finished,
    /// The node did not say within [`CALLS_WAIT`] that it is in the middle of nothing.
    Left {
        /// Whether the node took the `close` call.
        closed: bool,
        /// What the node was in the middle of at its last answer, `None` when it gave no
        /// answer after the close.
        last: Option<InProgress>,
    },
    /// The node is in the middle of nothing, and connections the inbound relay held when it
    /// closed its listener are still open [`CALLERS_WAIT`] later.
    CallersLeft {
        /// The number of these connections.
        callers: usize,
    },
    /// The watch confirmed that the node ended on its own: nothing is in progress in a node
    /// that is gone.
    NodeEnded,
}

impl Outcome {
    /// The line of the log that names the outcome.
    pub fn line(&self) -> String {
        match self {
            Outcome::Finished => "shutdown: every response has left".to_string(),
            Outcome::Left { closed, last } => format!(
                "shutdown: the wait ended at its limit of {} s: the node {}, {}",
                CALLS_WAIT.as_secs(),
                match closed {
                    true => "is closed",
                    false => "did not take the close call",
                },
                match last {
                    Some(last) => format!(
                        "{} calls and {} authorizations in progress at its last answer",
                        last.calls, last.authorizations
                    ),
                    None => "no answer about what it is in the middle of".to_string(),
                },
            ),
            Outcome::CallersLeft { callers } => format!(
                "shutdown: {callers} connections of callers are still open {} s after the last \
                 call ended",
                CALLERS_WAIT.as_secs()
            ),
            Outcome::NodeEnded => {
                "shutdown: the node ended on its own, nothing is left to wait for".to_string()
            }
        }
    }
}

/// Calls `POST /v4/close` of the node. True when the node answered with the status 200.
async fn close(node: &dyn NodeConnector) -> bool {
    let call = http::node_call(node, Method::POST, "/v4/close", Some(b"{}".to_vec()));
    matches!(
        tokio::time::timeout(CLOSE_TIMEOUT, call).await,
        Ok(Some(reply)) if reply.status == 200
    )
}

/// What the node is in the middle of at this moment, `None` when it gives no answer.
async fn in_progress(node: &dyn NodeConnector) -> Option<InProgress> {
    let health = node_health(node).await?;
    Some(InProgress {
        calls: health.slots_in_use,
        authorizations: health.pending_authorizations,
    })
}

/// The wait of one planned termination. It begins with the termination signal, and its limits
/// count from there.
pub struct Wait<'a> {
    node: &'a dyn NodeConnector,
    callers: &'a Pipes,
    /// The door of the inbound relay that holds `callers`.
    door: &'a InboundDoor,
    /// The moment of the termination signal.
    started: Instant,
    /// Whether the node took the `close` call.
    closed: bool,
}

impl<'a> Wait<'a> {
    /// Step 2, at the termination signal: closes the node, in one attempt. A node that does
    /// not take the call is asked again by [`Wait::finish`].
    pub async fn begin(
        node: &'a dyn NodeConnector,
        callers: &'a Pipes,
        door: &'a InboundDoor,
    ) -> Wait<'a> {
        let started = Instant::now();
        log(&format!(
            "shutdown: closing the node, then waiting {} s at the most for its calls and \
             authorizations and {} s for the connections of its callers",
            CALLS_WAIT.as_secs(),
            CALLERS_WAIT.as_secs()
        ));
        let mut wait = Wait {
            node,
            callers,
            door,
            started,
            closed: false,
        };
        wait.close().await;
        wait
    }

    fn elapsed_ms(&self) -> u128 {
        self.started.elapsed().as_millis()
    }

    /// One attempt to close a node that is not closed yet, within the limit of the calls.
    async fn close(&mut self) {
        self.closed = tokio::time::timeout_at(self.started + CALLS_WAIT, close(self.node))
            .await
            .unwrap_or(false);
        if self.closed {
            log(&format!(
                "shutdown: the node is closed after {} ms",
                self.elapsed_ms()
            ));
        }
    }

    /// Steps 3 and 4: waits until the node is in the middle of nothing, for [`CALLS_WAIT`] at
    /// the most from the termination signal, then closes the door of the inbound relay and
    /// waits for the connections the relay holds, for [`CALLERS_WAIT`] at the most.
    pub async fn finish(mut self) -> Outcome {
        let mut last: Option<InProgress> = None;
        // Set when the closed node is first in the middle of nothing and the relay has closed
        // its listener: the limit of the wait for the connections the relay holds.
        let mut ended: Option<Instant> = None;
        loop {
            // The limit of the wait that is going on. No call to the node outlasts it.
            let limit = ended.unwrap_or(self.started + CALLS_WAIT);
            if !self.closed {
                self.close().await;
            }
            // A closed node that was in the middle of nothing once takes nothing new: it is
            // not asked again.
            if self.closed && ended.is_none() {
                let answer = tokio::time::timeout_at(limit, in_progress(self.node))
                    .await
                    .unwrap_or(None);
                match answer {
                    Some(now) if now.none() => {
                        // The relay closes its listener within the wait for the handshakes
                        // the kernel had answered. A relay that does not is not waited for
                        // past the limit of the calls.
                        let _ = tokio::time::timeout_at(limit, self.door.close()).await;
                        ended = Some(Instant::now() + CALLERS_WAIT);
                        log(&format!(
                            "shutdown: nothing in progress after {} ms, the inbound relay takes \
                             no further connection, {} connections of callers are open",
                            self.elapsed_ms(),
                            self.callers.held()
                        ));
                    }
                    Some(now) if last != Some(now) => log(&format!(
                        "shutdown: {} calls and {} authorizations in progress after {} ms",
                        now.calls,
                        now.authorizations,
                        self.elapsed_ms()
                    )),
                    _ => {}
                }
                last = answer.or(last);
            }
            let now = Instant::now();
            match ended {
                Some(limit) => {
                    let left = self.callers.held();
                    if left == 0 {
                        log(&format!(
                            "shutdown: the connections of the callers have ended after {} ms",
                            self.elapsed_ms()
                        ));
                        return Outcome::Finished;
                    }
                    if now >= limit {
                        return Outcome::CallersLeft { callers: left };
                    }
                    tokio::time::sleep_until((now + CALLERS_POLL_PAUSE).min(limit)).await;
                }
                None => {
                    if now >= limit {
                        return Outcome::Left {
                            closed: self.closed,
                            last,
                        };
                    }
                    tokio::time::sleep_until((now + POLL_PAUSE).min(limit)).await;
                }
            }
        }
    }

    /// [`Wait::finish`], unless the watch confirms first that the node ended on its own: a
    /// node that is gone is in the middle of nothing.
    pub async fn finish_unless_ended(self, watch: &EnclaveWatch) -> Outcome {
        tokio::select! {
            outcome = self.finish() => outcome,
            _ = watch.wait_ended() => Outcome::NodeEnded,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::relay::{inbound_door, DoorOrder};
    use crate::testing::{health_body, Behavior, FakeNode, Health};

    /// A node whose `close` call is counted and whose `health` call states `calls` and
    /// `authorizations`.
    fn node(
        closed: Arc<AtomicBool>,
        calls: Arc<AtomicU64>,
        authorizations: Arc<AtomicU64>,
    ) -> Arc<FakeNode> {
        FakeNode::answering(move |call| match call.path.as_str() {
            "/v4/close" => {
                closed.store(true, Ordering::SeqCst);
                (
                    200,
                    r#"{"closing":true,"slots_in_use":0,"pending_authorizations":0}"#.to_string(),
                )
            }
            _ => (
                200,
                health_body(&Health {
                    ready: false,
                    closing: closed.load(Ordering::SeqCst),
                    slots_in_use: calls.load(Ordering::SeqCst),
                    pending_authorizations: authorizations.load(Ordering::SeqCst),
                    ..Health::default()
                }),
            ),
        })
    }

    /// A relay that closes its listener when it is told to, as `relay::serve` does.
    fn relay_of(mut order: DoorOrder) {
        tokio::spawn(async move {
            order.told_to_close().await;
            drop(order);
        });
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_as_soon_as_the_closed_node_is_in_the_middle_of_nothing() {
        let closed = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicU64::new(3));
        let authorizations = Arc::new(AtomicU64::new(1));
        let node = node(closed.clone(), calls.clone(), authorizations.clone());
        let callers = Pipes::new(16);
        let (door, order) = inbound_door();
        relay_of(order);

        let started = Instant::now();
        let wait = Wait::begin(node.as_ref(), &callers, &door).await;
        assert!(closed.load(Ordering::SeqCst));
        assert_eq!(node.calls()[0].path, "/v4/close");
        assert_eq!(node.calls()[0].method, "POST");
        let finishing = async { wait.finish().await };
        let changing = async {
            // The calls end after 40 seconds, the authorization after 100.
            tokio::time::sleep(Duration::from_secs(40)).await;
            calls.store(0, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(60)).await;
            authorizations.store(0, Ordering::SeqCst);
        };
        let (outcome, ()) = tokio::join!(finishing, changing);
        assert_eq!(outcome, Outcome::Finished);
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_secs(100) && waited < Duration::from_secs(102),
            "{waited:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_the_node_ends_at_660_seconds() {
        let closed = Arc::new(AtomicBool::new(false));
        let node = node(
            closed,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(2)),
        );
        let callers = Pipes::new(16);
        let (door, order) = inbound_door();
        relay_of(order);
        let started = Instant::now();
        let outcome = Wait::begin(node.as_ref(), &callers, &door)
            .await
            .finish()
            .await;
        assert_eq!(
            outcome,
            Outcome::Left {
                closed: true,
                last: Some(InProgress {
                    calls: 0,
                    authorizations: 2
                })
            }
        );
        assert_eq!(started.elapsed(), CALLS_WAIT);
        assert!(outcome.line().contains("0 calls and 2 authorizations"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_does_not_answer_is_asked_until_the_limit() {
        let node = FakeNode::new(Behavior::Unreachable);
        let callers = Pipes::new(16);
        let (door, order) = inbound_door();
        relay_of(order);
        let started = Instant::now();
        let outcome = Wait::begin(node.as_ref(), &callers, &door)
            .await
            .finish()
            .await;
        assert_eq!(
            outcome,
            Outcome::Left {
                closed: false,
                last: None
            }
        );
        assert_eq!(started.elapsed(), CALLS_WAIT);
    }

    #[tokio::test(start_paused = true)]
    async fn connections_of_callers_are_waited_for_up_to_60_seconds() {
        let node = node(
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        );
        let callers = Pipes::new(16);
        let (door, order) = inbound_door();
        relay_of(order);
        // One connection of a caller that does not end.
        let held = callers.admit().unwrap();
        let started = Instant::now();
        let outcome = Wait::begin(node.as_ref(), &callers, &door)
            .await
            .finish()
            .await;
        assert_eq!(outcome, Outcome::CallersLeft { callers: 1 });
        let waited = started.elapsed();
        assert!(
            waited >= CALLERS_WAIT && waited < CALLERS_WAIT + Duration::from_secs(1),
            "{waited:?}"
        );
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_ended_on_its_own_is_not_waited_for() {
        let node = FakeNode::new(Behavior::Unreachable);
        let callers = Pipes::new(16);
        let (door, order) = inbound_door();
        relay_of(order);
        let watch = EnclaveWatch::new();
        let wait = Wait::begin(node.as_ref(), &callers, &door).await;
        let ending = async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            watch.end();
        };
        let (outcome, ()) = tokio::join!(wait.finish_unless_ended(&watch), ending);
        assert_eq!(outcome, Outcome::NodeEnded);
    }
}
