//! `POST /v4/boot`: the boot values of the node. The host program sends them once, after the
//! node began to answer `health`.
//!
//! The values are the env, the role, the log store and the slots. The node makes its binding
//! from them and asks the platform for its attestation document over that binding. The binding
//! states the two public keys of the node that fit into it and the SHA-256 of its hybrid
//! sealing public key. A node takes its boot values once: its env, its role and its log store
//! do not change while it runs, so what a verifier read in its binding holds for as long as it
//! lives.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::binding::{Binding, Env, LogStore, Role, HASHED_NAME_CHARS};
use credential_enclave_protocol::encoding::b64u;
use credential_enclave_protocol::ProtocolError;

use super::responses::Booted;
use super::{json_ok, missing, respond, ApiError, JsonBody};
use crate::state::{Boot, BootValues, Node};
use crate::store::Endpoint;

/// The most slots a node takes as a boot value.
const SLOTS_MAX: u64 = 65_536;

pub async fn boot(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(booted(&node, request).await)
}

async fn booted(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    let env = Env::parse(body.text("env")?).ok_or_else(|| missing("env"))?;
    let role = Role::parse(body.text("role")?).ok_or_else(|| missing("role"))?;
    // A node writes to the hashed buckets of its log store: it takes no log store whose name
    // gives hashed bucket names Amazon S3 does not take.
    let log = LogStore::from_value(body.object("log")?)
        .filter(|log| log.name().len() <= HASHED_NAME_CHARS)
        .ok_or_else(|| missing("log"))?;
    let slots = body.number("slots")?;
    if !(1..=SLOTS_MAX).contains(&slots) {
        return Err(missing("slots"));
    }
    let log_endpoint = match body.get("log_endpoint") {
        None => None,
        Some(value) => Some(value.as_str().ok_or_else(|| missing("log_endpoint"))?),
    };
    // An env of `prod`, `dev` or `alpha` is in a binding only when AWS signed the document
    // around it: the nitro platform takes no boot values of the env `local`, and the local
    // platform takes none of another env.
    let local = node.platform.name() == "local";
    if local != (env == Env::Local) {
        return Err(ApiError::with_message(
            ProtocolError::NotAllowed,
            "the env is not one a node of this platform takes",
        ));
    }
    let endpoint = match (log_endpoint, local) {
        (None, _) => None,
        (Some(text), true) => Some(Endpoint::parse(text).ok_or_else(|| missing("log_endpoint"))?),
        (Some(_), false) => return Err(missing("log_endpoint")),
    };
    let values = BootValues {
        env,
        role,
        log,
        slots: slots as usize,
        log_endpoint: log_endpoint.map(str::to_string),
    };

    let _booting = node.booting.lock().await;
    let boot = match node.boot() {
        Some(boot) => boot,
        None => {
            let binding = Binding::of(&node.keys, values.env, values.role, &values.log);
            let binding_bytes = binding.to_bytes();
            let document = node.platform.attestation(&binding_bytes)?;
            node.limits.set_slots(values.slots);
            node.store.open(
                values.log.region(),
                values.log.account(),
                endpoint,
                values.slots,
            );
            node.set_boot(Boot {
                values: values.clone(),
                binding,
                binding_bytes,
                document,
                seal_hybrid: b64u(&node.keys.seal_hybrid_public()),
            })
        }
    };
    // A second call with the same values gets the same answer. Other values change nothing.
    if boot.values != values {
        return Err(ApiError::with_message(
            ProtocolError::NotAllowed,
            "the node received other boot values before",
        ));
    }
    Ok(json_ok(&Booted {
        node: node.keys.node(),
        binding: b64u(&boot.binding_bytes),
    }))
}
