#![forbid(unsafe_code)]

pub mod backoff;
pub mod cli;
pub mod client;
pub mod commands;
pub mod commands_net;
pub mod config;
pub mod country;
pub mod data;
pub mod direct;
pub mod error;
pub mod geo;
pub mod node;
pub mod node_state;
pub mod obs;
pub mod output;
pub mod pool;
pub mod pool_maintainer;
pub mod pool_manager;
pub mod pool_probe;
pub mod proto;
pub mod proxy;
pub mod proxy_api;
pub mod reggate;
pub mod runner;
pub mod runtime;
pub mod signals;
pub mod transport;
pub mod tunnel;
mod tunnel_egress;
mod tunnel_flow;
pub mod tunnel_queue;
mod tunnel_session;
mod tunnel_stream;
mod tunnel_target;
mod tunnel_udp;

#[cfg(test)]
mod pool_tests;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_COMMIT: &str = match option_env!("EARNAPPD_BUILD_COMMIT") {
    Some(value) => value,
    None => "unknown",
};
