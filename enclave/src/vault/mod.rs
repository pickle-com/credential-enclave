//! The vault: the values a user typed into a protected screen of the app (site passwords, TOTP
//! seeds, card numbers and CVCs, named secrets) and the one-time values a device leaves with
//! a node.
//!
//! | Module | What it holds |
//! | --- | --- |
//! | [`one_time`] | the one-time values of a delegation, the `deposit` command, when a value is erased, the element of a transfer |
//! | [`nonces`] | the numbers of the envelopes a node of the send role used |

pub mod nonces;
pub mod one_time;
