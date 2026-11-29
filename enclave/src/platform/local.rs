//! The local platform: the node program as an ordinary process, a development node.
//!
//! Its attestation document is unsigned, it listens on TCP `127.0.0.1:8081`, and it opens its
//! outbound connections directly. No attestation verifies such a node: it takes boot values
//! of the env `local` only, so a binding with the env `prod`, `dev` or `alpha` exists only
//! inside a document AWS signed.

use std::time::{SystemTime, UNIX_EPOCH};

use credential_enclave_protocol::attestation::local_document;
use tokio::net::{TcpListener, TcpStream};

use super::{
    ConnectError, Listener, Measurement, Platform, PlatformError, Stream, LOCAL_LISTEN_ADDRESS,
};

/// The local platform.
pub struct LocalPlatform;

/// The system time in Unix epoch milliseconds.
pub fn system_time_ms() -> Result<u64, PlatformError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PlatformError("the system clock is before the Unix epoch"))?;
    u64::try_from(elapsed.as_millis())
        .map_err(|_| PlatformError("the system clock is out of range"))
}

/// Kernel randomness.
pub fn kernel_random(out: &mut [u8]) -> Result<(), PlatformError> {
    getrandom::getrandom(out).map_err(|_| PlatformError("the kernel random source failed"))
}

impl Platform for LocalPlatform {
    fn name(&self) -> &'static str {
        "local"
    }

    fn measurement(&self) -> Option<Measurement> {
        None
    }

    fn attestation(&self, binding: &[u8]) -> Result<Vec<u8>, PlatformError> {
        Ok(local_document(binding))
    }

    fn fill_random(&self, out: &mut [u8]) -> Result<(), PlatformError> {
        kernel_random(out)
    }

    fn trusted_time_ms(&self) -> Result<u64, PlatformError> {
        system_time_ms()
    }

    async fn listen(&self, _connections: usize) -> Result<Listener, PlatformError> {
        TcpListener::bind(LOCAL_LISTEN_ADDRESS)
            .await
            .map(Listener::Tcp)
            .map_err(|_| PlatformError("cannot listen on TCP 127.0.0.1:8081"))
    }

    async fn connect(&self, host: &str, port: u16) -> Result<Stream, ConnectError> {
        let stream = TcpStream::connect((host, port))
            .await
            .map_err(|_| ConnectError::Transport("cannot connect to the host"))?;
        stream
            .set_nodelay(true)
            .map_err(|_| ConnectError::Transport("cannot configure the connection"))?;
        Ok(Box::new(stream))
    }
}
