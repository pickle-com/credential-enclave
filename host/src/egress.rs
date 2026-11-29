//! The egress relay: the way of a node inside an enclave to the hosts it connects to.
//!
//! An enclave has no network. The node opens a vsock connection to port 8443 of the parent
//! instance, and the relay serves it in four steps:
//!
//! 1. It reads the first line, `CONNECT {host}:{port}\n`. `host` is a DNS name of at most 253
//!    characters made of lower-case letters, digits, `.` and `-`, and `port` a decimal number
//!    from 1 to 65,535. For any other line it answers `ERR\n` and closes.
//! 2. It resolves the name. When none of the addresses is an internet address
//!    ([`is_internet_address`]), it answers `ERR\n` and closes.
//! 3. It connects with TCP to an internet address of step 2. The name is not resolved a second
//!    time. When no connection opens, it answers `ERR\n` and closes.
//! 4. It answers `OK\n` and moves the bytes in both directions from then on.
//!
//! The relay does not open TLS: TLS ends inside the node, and the relay sees ciphertext. Which
//! host a node sends a credential to is decided by the node program, and the node verifies the
//! certificate of that host. So a relay that resolved a name to another address would reach a
//! server that cannot present the certificate of that host.
//!
//! The rule of the internet address keeps the network of the operator: a node of the send
//! role sends a request to a host any account can name, and without the rule an account could
//! reach a service that answers only inside that network. The rule is here and not in the node
//! because a name is resolved outside the enclave. It is the same for every role: what a node
//! of the call role and of the reserve role connects to (the log store, the hosts of a
//! definition release, the mail service) resolves to internet addresses.
//!
//! A development node (the env `local`) opens its connections itself, so its pod has no
//! egress relay.
//!
//! The relay holds at most [`relay::EGRESS_PIPES`] connections of the node at once: a
//! connection above that is answered `ERR\n` without a connection to its host. A connection it
//! holds ends within the limits of a pipe ([`relay::pipe`]).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpSocket;

use crate::relay::{self, AcceptFailure, BoxFuture, Pipes, Stream, VsockListener};

/// The vsock port of the egress relay.
pub const EGRESS_PORT: u32 = 8443;

/// Longest DNS name.
const HOST_LIMIT_BYTES: usize = 253;
/// Longest first line without its line end: `CONNECT `, a DNS name, `:` and a port.
const CONNECT_LINE_LIMIT_BYTES: usize = 8 + HOST_LIMIT_BYTES + 1 + 5;
/// Longest wait for the first line.
const CONNECT_LINE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait for the name lookup and the TCP connection to a host.
const HOST_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const REPLY_OK: &[u8] = b"OK\n";
const REPLY_ERR: &[u8] = b"ERR\n";

/// True for a DNS name in the form a node writes one: lower-case letters, digits, `-` and `.`,
/// at most 253 characters, with no empty label.
fn is_host_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= HOST_LIMIT_BYTES
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
        })
}

/// Reads the target of a first line (without its line end). The line is exactly
/// `CONNECT {host}:{port}`: one space, a DNS name in lower case, and a port from 1 to 65,535 in
/// decimal without a sign and without a leading zero.
pub fn parse_connect(line: &[u8]) -> Option<(&str, u16)> {
    let line = std::str::from_utf8(line).ok()?;
    let target = line.strip_prefix("CONNECT ")?;
    let (host, port) = target.rsplit_once(':')?;
    if !is_host_name(host) {
        return None;
    }
    let canonical = (1..=5).contains(&port.len())
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && !port.starts_with('0');
    if !canonical {
        return None;
    }
    Some((host, port.parse().ok()?))
}

/// True for an IPv4 address outside these ranges: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
/// `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`,
/// `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24` and `224.0.0.0/3`.
fn is_internet_v4(address: Ipv4Addr) -> bool {
    let [first, second, third, _] = address.octets();
    let outside = match first {
        // "This network", private use, loopback.
        0 | 10 | 127 => true,
        // The shared address space of carrier-grade NAT.
        100 => (64..=127).contains(&second),
        // Link local: the instance metadata service is here.
        169 => second == 254,
        // Private use.
        172 => (16..=31).contains(&second),
        // Protocol assignments, documentation, private use.
        192 => matches!((second, third), (0, 0) | (0, 2)) || second == 168,
        // Benchmarking, documentation.
        198 => matches!(second, 18 | 19) || (second, third) == (51, 100),
        // Documentation.
        203 => (second, third) == (0, 113),
        // Multicast, reserved, broadcast.
        224..=255 => true,
        _ => false,
    };
    !outside
}

/// True for an IPv6 address inside `2000::/3` and outside these ranges: `2001::/23`,
/// `2001:db8::/32` and `2002::/16`.
fn is_internet_v6(address: Ipv6Addr) -> bool {
    let [first, second, ..] = address.segments();
    let global_unicast = first & 0xe000 == 0x2000;
    // 2001::/23 is 2001:0000:: to 2001:01ff::.
    let protocol_assignments = first == 0x2001 && second & 0xfe00 == 0;
    let documentation = first == 0x2001 && second == 0x0db8;
    let six_to_four = first == 0x2002;
    global_unicast && !protocol_assignments && !documentation && !six_to_four
}

/// True for an internet address: an address the relay connects to.
pub fn is_internet_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_internet_v4(v4),
        IpAddr::V6(v6) => is_internet_v6(v6),
    }
}

/// Why no connection to a host was opened.
#[derive(Debug)]
pub enum ConnectFailure {
    /// The name resolved, and none of its addresses is an internet address.
    NotInternet,
    /// The name lookup or the connection failed.
    Io(io::Error),
}

impl From<io::Error> for ConnectFailure {
    fn from(error: io::Error) -> ConnectFailure {
        ConnectFailure::Io(error)
    }
}

/// Opens connections to hosts.
pub trait Outbound: Send + Sync + 'static {
    /// Opens a byte pipe to `host:port`, at an internet address of that name.
    fn connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Stream, ConnectFailure>>;
}

/// TCP connections with the name lookup of the parent instance.
pub struct TcpOutbound;

impl Outbound for TcpOutbound {
    fn connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Stream, ConnectFailure>> {
        Box::pin(async move {
            // The name is looked up as the name it is, from the root: the search list of the
            // pod would try it as a name inside the cluster first.
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((format!("{host}."), port))
                .await?
                .collect();
            // The relay connects to an address it checked: the name is not looked up again.
            let admitted: Vec<SocketAddr> = resolved
                .iter()
                .copied()
                .filter(|address| is_internet_address(address.ip()))
                .collect();
            if admitted.is_empty() && !resolved.is_empty() {
                return Err(ConnectFailure::NotInternet);
            }
            let mut last_error = io::Error::from(io::ErrorKind::NotFound);
            for address in admitted {
                let socket = if address.is_ipv4() {
                    TcpSocket::new_v4()
                } else {
                    TcpSocket::new_v6()
                };
                let connected = match socket {
                    Ok(socket) => socket.connect(address).await,
                    Err(error) => Err(error),
                };
                match connected {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        return Ok(Box::new(stream) as Stream);
                    }
                    Err(error) => last_error = error,
                }
            }
            Err(ConnectFailure::Io(last_error))
        })
    }
}

/// What the relay did with one connection of the node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The bytes were relayed until both sides ended.
    Relayed,
    /// The first line was not a `CONNECT` line, was too long or did not arrive in time.
    Malformed,
    /// The name of the target resolved to no internet address.
    NotInternet(String),
    /// The host could not be reached: the host and the failure of the name lookup or of the
    /// connection.
    Unreachable(String, String),
    /// The relay held [`relay::EGRESS_PIPES`] connections of the node: the target was not
    /// dialed.
    OverLimit,
}

impl Outcome {
    /// The values of the `outcome` label of `credential_enclave_host_egress_relays_total`, in
    /// the order of the variants.
    pub const LABELS: [&'static str; 5] = [
        "relayed",
        "malformed",
        "not_internet",
        "unreachable",
        "over_limit",
    ];

    /// The position of the outcome in [`Outcome::LABELS`].
    fn index(&self) -> usize {
        match self {
            Outcome::Relayed => 0,
            Outcome::Malformed => 1,
            Outcome::NotInternet(_) => 2,
            Outcome::Unreachable(..) => 3,
            Outcome::OverLimit => 4,
        }
    }
}

/// The counts of the egress relay since the host program started, and the connections it
/// holds. The relay writes them and the status server reads them for `/metrics`.
#[derive(Debug)]
pub struct EgressCounters {
    /// Failed accepts by class, in the order of [`AcceptFailure::ALL`].
    accept_errors: [AtomicU64; 3],
    /// Served connections of the node by outcome, in the order of [`Outcome::LABELS`].
    relays: [AtomicU64; 5],
    /// The connections of the node the relay holds, at most [`relay::EGRESS_PIPES`]: those it
    /// opens a connection for and those whose bytes it moves.
    pipes: Arc<Pipes>,
}

impl Default for EgressCounters {
    fn default() -> EgressCounters {
        EgressCounters::holding(relay::EGRESS_PIPES)
    }
}

impl EgressCounters {
    /// The counts of a relay that holds at most `limit` connections of the node at once.
    pub fn holding(limit: usize) -> EgressCounters {
        EgressCounters {
            accept_errors: Default::default(),
            relays: Default::default(),
            pipes: Pipes::new(limit),
        }
    }

    fn count_accept_error(&self, failure: AcceptFailure) {
        // One counter per class, in the order of the classes.
        if let Some(count) = self.accept_errors.get(failure as usize) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn count_relay(&self, outcome: &Outcome) {
        // One counter per outcome, in the order of the labels.
        if let Some(count) = self.relays.get(outcome.index()) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The failed accepts by class: the value of the `cause` label and the count.
    pub fn accept_errors(&self) -> [(&'static str, u64); 3] {
        let mut classes = AcceptFailure::ALL.iter().zip(&self.accept_errors);
        std::array::from_fn(|_| {
            classes.next().map_or(("", 0), |(class, count)| {
                (class.label(), count.load(Ordering::Relaxed))
            })
        })
    }

    /// The served connections by outcome: the value of the `outcome` label and the count.
    pub fn relays(&self) -> [(&'static str, u64); 5] {
        let mut outcomes = Outcome::LABELS.iter().zip(&self.relays);
        std::array::from_fn(|_| {
            outcomes.next().map_or(("", 0), |(label, count)| {
                (*label, count.load(Ordering::Relaxed))
            })
        })
    }

    /// The connections of the node the relay holds, and how its pipes ended.
    pub fn pipes(&self) -> &Pipes {
        &self.pipes
    }
}

/// Reads the first line, one byte at a time: the bytes after the line belong to the connection
/// to the host and stay in the stream.
async fn read_connect_line<S>(stream: &mut S) -> Option<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut line = Vec::with_capacity(64);
    loop {
        let byte = stream.read_u8().await.ok()?;
        if byte == b'\n' {
            return Some(line);
        }
        if line.len() == CONNECT_LINE_LIMIT_BYTES {
            return None;
        }
        line.push(byte);
    }
}

async fn refuse<S>(mut inbound: S, outcome: Outcome) -> Outcome
where
    S: AsyncWrite + Unpin,
{
    let _ = inbound.write_all(REPLY_ERR).await;
    let _ = inbound.shutdown().await;
    outcome
}

/// Serves one connection of the node: reads the `CONNECT` line, takes a place among the
/// connections the relay holds, opens the connection to an internet address of the host,
/// answers and relays. The outcome is counted, and the connection holds its place from the
/// reading of its target until its pipe has ended.
pub async fn relay<S>(inbound: S, outbound: &dyn Outbound, counters: &EgressCounters) -> Outcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let outcome = serve_connection(inbound, outbound, counters).await;
    counters.count_relay(&outcome);
    outcome
}

async fn serve_connection<S>(
    mut inbound: S,
    outbound: &dyn Outbound,
    counters: &EgressCounters,
) -> Outcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let line = tokio::time::timeout(CONNECT_LINE_TIMEOUT, read_connect_line(&mut inbound)).await;
    let Ok(Some(line)) = line else {
        return refuse(inbound, Outcome::Malformed).await;
    };
    let Some((host, port)) = parse_connect(&line) else {
        return refuse(inbound, Outcome::Malformed).await;
    };
    let Some(place) = counters.pipes.admit() else {
        return refuse(inbound, Outcome::OverLimit).await;
    };
    let connected = tokio::time::timeout(HOST_CONNECT_TIMEOUT, outbound.connect(host, port)).await;
    let connected = match connected {
        Ok(Ok(connected)) => connected,
        Ok(Err(ConnectFailure::NotInternet)) => {
            return refuse(inbound, Outcome::NotInternet(format!("{host}:{port}"))).await;
        }
        Ok(Err(ConnectFailure::Io(error))) => {
            let outcome = Outcome::Unreachable(host.to_string(), error.to_string());
            return refuse(inbound, outcome).await;
        }
        Err(_) => {
            let outcome = Outcome::Unreachable(host.to_string(), "no connection in time".into());
            return refuse(inbound, outcome).await;
        }
    };
    if inbound.write_all(REPLY_OK).await.is_err() || inbound.flush().await.is_err() {
        return Outcome::Relayed;
    }
    // What the node still sends to a host that closed stays unread: the node learns of the
    // close from the end of the connection, and nobody waits for a reply to those bytes.
    relay::pipe(inbound, connected, &place, relay::Relay::Egress).await;
    Outcome::Relayed
}

/// The egress relay: serves every connection of `listener`. A connection refused for its
/// line, its target or its host leaves one line in the output of the host program. A
/// connection refused because the relay holds its limit is counted only. A failed accept is
/// counted by its class, and the next accept follows at once or after a pause as the class
/// asks (`relay::AcceptFailure`).
pub async fn serve(
    listener: VsockListener,
    outbound: Arc<dyn Outbound>,
    counters: Arc<EgressCounters>,
) {
    loop {
        let inbound = match listener.accept().await {
            Ok(inbound) => inbound,
            Err(error) => {
                let failure = AcceptFailure::of(&error);
                counters.count_accept_error(failure);
                relay::pause_after_failed_accept(failure).await;
                continue;
            }
        };
        let outbound = outbound.clone();
        let counters = counters.clone();
        tokio::spawn(async move {
            match relay(inbound, outbound.as_ref(), &counters).await {
                Outcome::Relayed | Outcome::OverLimit => {}
                Outcome::Malformed => {
                    crate::log("egress: refused a connection without a valid CONNECT line");
                }
                Outcome::NotInternet(target) => {
                    crate::log(&format!(
                        "egress: refused {target}: the name resolves to no internet address"
                    ));
                }
                Outcome::Unreachable(host, reason) => {
                    crate::log(&format!("egress: cannot reach {host}: {reason}"));
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::io::DuplexStream;

    use super::*;

    /// A stand-in for the hosts: every connection is one end of an in-memory pipe, and the
    /// test holds the other end.
    #[derive(Default)]
    struct Hosts {
        reachable: bool,
        /// The hosts whose names resolve to no internet address.
        inside: Vec<&'static str>,
        dialed: Mutex<Vec<(String, u16)>>,
        far_ends: Mutex<Vec<DuplexStream>>,
    }

    impl Hosts {
        fn reachable() -> Hosts {
            Hosts {
                reachable: true,
                ..Hosts::default()
            }
        }

        fn dialed(&self) -> Vec<(String, u16)> {
            self.dialed.lock().unwrap().clone()
        }

        fn take_far_end(&self) -> DuplexStream {
            self.far_ends.lock().unwrap().remove(0)
        }
    }

    impl Outbound for Hosts {
        fn connect<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, Result<Stream, ConnectFailure>> {
            Box::pin(async move {
                self.dialed.lock().unwrap().push((host.to_string(), port));
                if self.inside.contains(&host) {
                    return Err(ConnectFailure::NotInternet);
                }
                if !self.reachable {
                    return Err(io::Error::from(io::ErrorKind::ConnectionRefused).into());
                }
                let (near, far) = tokio::io::duplex(1024);
                self.far_ends.lock().unwrap().push(far);
                Ok(Box::new(near) as Stream)
            })
        }
    }

    /// Reads up to the end of the stream.
    async fn read_all(stream: &mut DuplexStream) -> Vec<u8> {
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        bytes
    }

    /// Sends `first_bytes` as the node would and returns what the relay answered and did.
    async fn refused(first_bytes: &[u8], hosts: &Hosts) -> (Vec<u8>, Outcome) {
        let (mut node, inbound) = tokio::io::duplex(1024);
        node.write_all(first_bytes).await.unwrap();
        let outcome = relay(inbound, hosts, &EgressCounters::default()).await;
        (read_all(&mut node).await, outcome)
    }

    #[test]
    fn a_connect_line_names_one_host_and_one_port() {
        assert_eq!(
            parse_connect(b"CONNECT api.example.com:443"),
            Some(("api.example.com", 443))
        );
        assert_eq!(
            parse_connect(b"CONNECT imap.naver.com:993"),
            Some(("imap.naver.com", 993))
        );
        assert_eq!(parse_connect(b"CONNECT a:1"), Some(("a", 1)));
        assert_eq!(parse_connect(b"CONNECT a.b:65535"), Some(("a.b", 65_535)));
        // A text in the form of an address is a name the lookup resolves to itself.
        assert_eq!(
            parse_connect(b"CONNECT 10.0.0.1:443"),
            Some(("10.0.0.1", 443))
        );
        for line in [
            &b"CONNECT api.example.com"[..],
            b"CONNECT api.example.com:",
            b"CONNECT api.example.com:0",
            b"CONNECT api.example.com:0443",
            b"CONNECT api.example.com:65536",
            b"CONNECT api.example.com:+443",
            b"CONNECT api.example.com:443 ",
            b"CONNECT  api.example.com:443",
            b"connect api.example.com:443",
            b"CONNECT API.example.com:443",
            b"CONNECT api..example.com:443",
            b"CONNECT .example.com:443",
            b"CONNECT example.com.:443",
            b"CONNECT [2001:db8::1]:443",
            b"CONNECT api_example.com:443",
            b"CONNECT :443",
            b"GET / HTTP/1.1",
            b"",
            b"CONNECT api.example.com:443\r",
            b"CONNECT \xff.example.com:443",
        ] {
            assert_eq!(
                parse_connect(line),
                None,
                "{:?}",
                String::from_utf8_lossy(line)
            );
        }
        // A name of 253 characters, and one of 254.
        let name = vec!["a".repeat(63); 4].join(".");
        let longest = format!("CONNECT {}:443", &name[..253]);
        assert!(parse_connect(longest.as_bytes()).is_some());
        let too_long = format!("CONNECT {}:443", &name[..254]);
        assert_eq!(parse_connect(too_long.as_bytes()), None);
    }

    #[test]
    fn an_internet_address_is_outside_the_ranges_of_the_rule() {
        let v4 = |text: &str| is_internet_address(IpAddr::V4(text.parse().unwrap()));
        for inside in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!v4(inside), "{inside}");
        }
        for internet in [
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "192.0.3.1",
            "192.88.99.1",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.255",
            "198.51.101.0",
            "203.0.112.255",
            "203.0.114.0",
            "223.255.255.255",
            "52.94.0.1",
        ] {
            assert!(v4(internet), "{internet}");
        }

        let v6 = |text: &str| is_internet_address(IpAddr::V6(text.parse().unwrap()));
        for inside in [
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "100::1",
            "2001::1",
            "2001:0:1::1",
            "2001:1ff:ffff::1",
            "2001:db8::1",
            "2002::1",
            "2002:808:808::1",
            "4000::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!v6(inside), "{inside}");
        }
        for internet in [
            "2001:200::1",
            "2001:4860:4860::8888",
            "2001:db7:ffff::1",
            "2001:db9::1",
            "2003::1",
            "2600:1f14::1",
            "2a00:1450:4001::200e",
            "3fff:ffff::1",
        ] {
            assert!(v6(internet), "{internet}");
        }
    }

    #[tokio::test]
    async fn a_target_is_answered_ok_and_relayed_in_both_directions() {
        let hosts = Hosts::reachable();
        let counters = EgressCounters::default();
        let (mut node, inbound) = tokio::io::duplex(1024);
        node.write_all(b"CONNECT api.example.com:443\nhello")
            .await
            .unwrap();
        let (outcome, ()) = tokio::join!(relay(inbound, &hosts, &counters), async {
            let mut reply = [0u8; 3];
            node.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, REPLY_OK);
            let mut host = hosts.take_far_end();
            // The bytes behind the line belong to the connection to the host.
            let mut first = [0u8; 5];
            host.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"hello");
            host.write_all(b"world").await.unwrap();
            let mut answer = [0u8; 5];
            node.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"world");
            // The node is done: its end reaches the host, and the pipe ends.
            node.shutdown().await.unwrap();
            assert!(read_all(&mut host).await.is_empty());
        });
        assert_eq!(outcome, Outcome::Relayed);
        assert_eq!(hosts.dialed(), [("api.example.com".to_string(), 443)]);
        assert_eq!(counters.relays()[0], ("relayed", 1));
        assert_eq!(counters.pipes().held(), 0);
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_no_internet_address_is_answered_err() {
        let hosts = Hosts {
            reachable: true,
            inside: vec!["metadata.internal", "10.0.0.1"],
            ..Hosts::default()
        };
        for target in ["metadata.internal:80", "10.0.0.1:443"] {
            let line = format!("CONNECT {target}\n");
            let (answer, outcome) = refused(line.as_bytes(), &hosts).await;
            assert_eq!(answer, REPLY_ERR);
            assert_eq!(outcome, Outcome::NotInternet(target.to_string()));
        }
        // No connection was handed to the relay.
        assert!(hosts.far_ends.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_line_that_is_not_a_connect_line_is_answered_err_and_never_dialed() {
        let hosts = Hosts::reachable();
        for line in [
            &b"GET / HTTP/1.1\n"[..],
            b"CONNECT api.example.com\n",
            b"CONNECT API.example.com:443\n",
            b"\n",
        ] {
            let (answer, outcome) = refused(line, &hosts).await;
            assert_eq!(answer, REPLY_ERR);
            assert_eq!(outcome, Outcome::Malformed);
        }
        // A line above the limit, and a connection that closes before its line ends.
        let long = format!("CONNECT {}:443\n", "a".repeat(300));
        assert_eq!(refused(long.as_bytes(), &hosts).await.1, Outcome::Malformed);
        let (node, inbound) = tokio::io::duplex(1024);
        drop(node);
        assert_eq!(
            relay(inbound, &hosts, &EgressCounters::default()).await,
            Outcome::Malformed
        );
        assert!(hosts.dialed().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_sends_no_line_is_answered_err_after_the_time_limit() {
        let hosts = Hosts::reachable();
        let (mut node, inbound) = tokio::io::duplex(1024);
        node.write_all(b"CONNECT api.example.com").await.unwrap();
        let started = tokio::time::Instant::now();
        let outcome = relay(inbound, &hosts, &EgressCounters::default()).await;
        assert_eq!(outcome, Outcome::Malformed);
        assert_eq!(started.elapsed(), CONNECT_LINE_TIMEOUT);
        assert_eq!(read_all(&mut node).await, REPLY_ERR);
    }

    #[tokio::test]
    async fn a_host_that_cannot_be_reached_is_answered_err() {
        let hosts = Hosts::default();
        let (answer, outcome) = refused(b"CONNECT api.example.com:443\n", &hosts).await;
        assert_eq!(answer, REPLY_ERR);
        assert!(
            matches!(&outcome, Outcome::Unreachable(host, _) if host == "api.example.com"),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn a_connection_above_the_limit_of_the_relay_is_answered_err_and_never_dialed() {
        let hosts = Hosts::reachable();
        let counters = EgressCounters::holding(1);
        let (mut first, inbound) = tokio::io::duplex(1024);
        first
            .write_all(b"CONNECT api.example.com:443\n")
            .await
            .unwrap();
        let held = relay(inbound, &hosts, &counters);
        tokio::pin!(held);
        // The first connection takes the one place of the relay.
        let mut reply = [0u8; 3];
        tokio::select! {
            _ = &mut held => panic!("the first connection ended"),
            read = first.read_exact(&mut reply) => { read.unwrap(); }
        }
        assert_eq!(counters.pipes().held(), 1);

        let (mut second, inbound) = tokio::io::duplex(1024);
        second
            .write_all(b"CONNECT api.example.com:443\n")
            .await
            .unwrap();
        assert_eq!(relay(inbound, &hosts, &counters).await, Outcome::OverLimit);
        assert_eq!(read_all(&mut second).await, REPLY_ERR);
        assert_eq!(hosts.dialed().len(), 1);
        assert_eq!(counters.relays()[4], ("over_limit", 1));
    }

    #[tokio::test]
    async fn the_tcp_outbound_connects_to_no_address_inside_the_network() {
        // A name that resolves to the loopback address of this machine.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let outcome = TcpOutbound.connect("localhost", port).await;
        assert!(
            matches!(
                outcome,
                Err(ConnectFailure::NotInternet) | Err(ConnectFailure::Io(_))
            ),
            "a connection to the loopback address opened"
        );
    }
}
