//! The vault: the values a user typed into a protected screen of the app (site passwords, TOTP
//! seeds, card numbers and CVCs, named secrets), the values the operator domain hands to a
//! node to be stored, and the one-time values a device leaves with a node.
//!
//! | Call | Role | What it does | Slot |
//! | --- | --- | --- | --- |
//! | `POST /v4/vault/release` | `call` | hands out one value, or one TOTP code, sealed to a key its caller names | yes |
//! | `POST /v4/store` | `call` | makes a credential record of a value the operator domain handed over | yes |
//! | `POST /v4/vault/discard` | `call`, `reserve` | erases one-time values the node holds | no |
//! | the `deposit` command of `POST /v4/commands` | `call`, `reserve` | takes a one-time value a device sent | no |
//!
//! A node of the reserve role opens and makes no record and uses no one-time value: it takes
//! the `deposit` command and `vault/discard`, because a one-time value is left with the three
//! nodes of the assignment of its account and each of them has to be able to erase it.
//!
//! | Module | What it holds |
//! | --- | --- |
//! | [`release`], [`store`], [`discard`] | the calls |
//! | [`one_time`] | the one-time values of a delegation, the `deposit` command, when a value is erased, the element of a transfer |

use axum::http::Method;

use crate::api::{route, Closing, Of, Route};

mod discard;
pub mod one_time;
mod release;
mod store;

/// The calls of the vault, for the router of the node.
pub fn routes() -> Vec<Route> {
    use Closing::{Answered, Refused};
    let post = Method::POST;
    vec![
        route(
            post.clone(),
            "/v4/vault/release",
            Of::Use,
            Refused,
            release::release,
        ),
        route(post.clone(), "/v4/store", Of::Use, Refused, store::store),
        // A node that began to end erases a value it is asked to discard: a later erasure
        // only lengthens the time the value stays on the node.
        route(
            post,
            "/v4/vault/discard",
            Of::EveryRole,
            Answered,
            discard::discard,
        ),
    ]
}
