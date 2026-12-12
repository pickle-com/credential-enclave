//! The tests of the node: each runs a whole node of the tests (`crate::testing`) and looks at
//! what a caller, the log store and a provider see of it.

mod boot;
mod commands;
mod definitions;
mod forward;
mod log_list;
mod mail;
mod oauth;
mod transfer;
mod vault;
