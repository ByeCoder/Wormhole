//! `transport = "paqet"`: KCP packets carried in the payload of synthetic TCP
//! segments over a Linux IPv4 raw socket.
//!
//! The transport is not wire-compatible with the upstream Go project of the same name
//! (`hanselime/paqet`): it reuses Wormhole's own packet protection, KCP, FEC, datagram and
//! keepalive code, with a domain-separated key, and only the carrier below them is new.
//!
//! ```text
//!  handshake / records / kmux      unchanged, over a KcpStream
//!  KCP / protection / FEC          unchanged (Paqet changes only the packet key)
//!  synthetic IPv4 + TCP            one sealed packet per segment, no handshake
//!  raw IP socket (IPPROTO_TCP)     kernel writes and reads the IPv4 header
//! ```
//!
//! This phase supports IPv4 only and requires `CAP_NET_RAW` (root in practice). The
//! kernel's TCP stack also sees the synthetic segments and answers unknown ones with
//! RST, so each socket adds scoped firewall rules of its own (`firewall`, `docs/paqet.md`).

pub mod ip_list;
pub mod packet;

#[cfg_attr(not(all(target_os = "linux", feature = "kcp")), allow(dead_code))]
pub(crate) mod firewall;

#[cfg(all(target_os = "linux", feature = "kcp"))]
pub(crate) mod raw;

#[cfg(all(target_os = "linux", feature = "kcp"))]
pub(crate) mod spoof;

#[cfg(all(target_os = "linux", feature = "kcp"))]
pub mod scan;
