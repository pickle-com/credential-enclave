//! `GET /v4/health`: the state of the node. It is answered before the node received its boot
//! values and after it began to end. None of its values is a secret.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::State;
use axum::response::Response;

use super::json_ok;
use super::responses::{Health, HealthCounts, HealthCpu, HealthMemory};
use crate::cpu::read_cpu;
use crate::limits::read_memory;
use crate::state::Node;

pub async fn health(State(node): State<Arc<Node>>) -> Response {
    let now_ms = node.now_ms();
    let boot = node.boot();
    let counts = &node.counts;
    let read = |counter: &std::sync::atomic::AtomicU64| counter.load(Ordering::Relaxed);
    let (lingering_connections, lingering_cut) = node.platform.lingering().unwrap_or((0, 0));
    let memory = read_memory().unwrap_or_default();
    json_ok(&Health {
        node: node.keys.node(),
        release: node.release,
        platform: node.platform.name(),
        booted: boot.is_some(),
        env: boot.map(|boot| boot.values.env.as_str()),
        role: boot.map(|boot| boot.values.role.as_str()),
        // The capabilities a node release added to the calls of this protocol. A caller
        // chooses what it does by a name in this list, not by the name of a release.
        // `hidden_definitions`: the node reads a definition file with hidden definitions and
        // takes their openings.
        capabilities: ["hidden_definitions"],
        closing: node.is_closing(),
        credentials_expires_ms: node.store.credentials_expires_ms(now_ms),
        filled: node.is_filled(),
        ready: node.is_ready(),
        started_ms: node.started_ms,
        time_ms: now_ms,
        slots: node.limits.slots(),
        slots_in_use: node.limits.slots_in_use(),
        delegations: node.delegations.count(),
        pending_authorizations: node.authorizations.count(now_ms),
        lingering_connections,
        counts: HealthCounts {
            calls_received: read(&counts.calls_received),
            calls_started: read(&counts.calls_started),
            calls_succeeded: read(&counts.calls_succeeded),
            calls_delegation_absent: read(&counts.calls_delegation_absent),
            calls_refused_capacity: read(&counts.calls_refused_capacity),
            calls_account_limit: read(&counts.calls_account_limit),
            calls_definitions_unknown: read(&counts.calls_definitions_unknown),
            commands: read(&counts.commands),
            commands_ok: read(&counts.commands_ok),
            list_reads: read(&counts.list_reads),
            transfers_given: read(&counts.transfers_given),
            transfers_taken: read(&counts.transfers_taken),
            store_writes: read(&node.store.writes),
            store_write_failures: read(&node.store.write_failures),
            store_reads: read(&node.store.reads),
            store_read_failures: read(&node.store.read_failures),
            marker_reads: read(&node.store.marker_reads),
            marker_hits: read(&node.store.marker_hits),
            provider_requests: read(&node.egress.provider_requests),
            provider_failures: read(&node.egress.provider_failures),
            lingering_cut,
        },
        memory: HealthMemory {
            total_bytes: memory.total,
            available_bytes: memory.available,
            body_limit_bytes: node.limits.body_limit() as u64,
            body_in_use_bytes: node.limits.body_in_use() as u64,
        },
        cpu: read_cpu().map(|cpu| HealthCpu {
            user_ms: cpu.user_ms,
            system_ms: cpu.system_ms,
            idle_ms: cpu.idle_ms,
        }),
    })
}
