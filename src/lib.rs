//! Wormhole: a high-performance, resource-efficient tunnel core.

pub mod allocator;
pub mod bench;
pub mod config;
pub mod control;
pub mod crypto;
pub mod link;
pub mod mux;
pub mod proto;
pub mod proxy_header;
pub mod session;
pub mod transport;

mod auto;
mod channel;
mod entry;
mod exit;
mod limit;
mod listen;
pub mod multi;
mod recv_batch;
mod relay;
pub mod speedtest;
mod split;
pub mod stats;
mod udp;
pub mod wire;

use config::{Config, Role};

/// Runs one side of the tunnel until a fatal error occurs.
pub async fn run(config: Config) -> anyhow::Result<()> {
    match config.role {
        Role::Entry => entry::run(config).await,
        Role::Exit => exit::run(config).await,
    }
}
