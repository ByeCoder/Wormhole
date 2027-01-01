//! A tunnel is a pair: the entry on one server and the exit on another. This makes, edits,
//! controls and deletes both sides as one operation. Each
//! operation runs in the background as a list of steps that the browser follows, and a
//! step that fails undoes what the earlier ones did.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use wormhole::config::SockoptConfig;

use crate::config::random_hex;
use crate::hub::Hub;
use crate::manage::valid_name;
use crate::wire::{
    Ack, CheckReply, ForwardInfo, KcpSpec, PutReply, Request, Spec, SpeedReply, TextReply,
    TunnelInfo,
};

/// How long a new tunnel has to connect before it counts as failed.
pub const CONNECT_WAIT: Duration = Duration::from_secs(30);

/// What the wizard sends: one tunnel, both sides.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PairRequest {
    pub name: String,
    /// Server ids (`local` for the panel's own).
    pub entry: String,
    pub exit: String,
    pub mode: String,
    pub transport: String,
    pub profile: Option<String>,
    /// The address the accepting side listens on, e.g. `0.0.0.0:3080`.
    pub listen: String,
    /// The address the dialing side connects to: the accepting server's, as the other sees it.
    pub dial: String,
    /// Other addresses of the accepting server (`host:port`), in the order the dialing side
    /// tries them when `dial` does not work. Ignored without mux or on `multi`/`spoof`.
    #[serde(default)]
    pub fallbacks: Vec<String>,
    pub pool: Option<u32>,
    pub ws_path: Option<String>,
    /// `ws` / `wss`: `httpupgrade`, or for `wss` also `tls` (see `tunnel.ws.mode`); the
    /// same on both sides. Left out: WebSocket frames.
    #[serde(default)]
    pub ws_mode: Option<String>,
    pub ws_host: Option<String>,
    pub tls_sni: Option<String>,
    /// `shadowtls` only: the real site to borrow a TLS appearance from, the same on both
    /// sides.
    #[serde(default)]
    pub shadowtls_handshake: Option<String>,
    /// `multi` only: the transports it runs at once (two to eight), each on the next port
    /// after the tunnel's, the same on both sides.
    #[serde(default)]
    pub multi: Option<Vec<String>>,
    /// `dns` through resolvers: the domain delegated to the listening side (empty or left
    /// out: the direct `dns`, straight to the other server).
    #[serde(default)]
    pub dns_domain: Option<String>,
    /// … the resolvers the dialing side queries (`IP`, `IP:port`, `CIDR`, `CIDR:port`) …
    #[serde(default)]
    pub dns_resolvers: Option<Vec<String>>,
    /// … how many copies of each packet it sends, through as many resolvers (1–4) …
    #[serde(default)]
    pub dns_duplicate: Option<u8>,
    /// … how it picks the next resolver (`hybrid` if left out) …
    #[serde(default)]
    pub dns_balance: Option<String>,
    /// … and whether answers come in base64.
    #[serde(default)]
    pub dns_base64: Option<bool>,
    /// Mux settings, the same on both sides; left out, the profile's apply.
    #[serde(default)]
    pub mux: Option<crate::wire::MuxSpec>,
    /// `auto` (or left out), `aes-256-gcm`, `chacha20-poly1305` or `none`: the same on both
    /// sides (a side that is not `auto` refuses a peer that uses another cipher).
    #[serde(default)]
    pub encryption: Option<String>,
    /// quic: seal every UDP packet with a key from the token (`[tunnel.quic] obfs`), the same
    /// on both sides. Ignored for other transports.
    #[serde(default)]
    pub quic_obfs: bool,
    /// auto: the transports it uses, in the order they are tried, the same on both sides.
    /// Left out: tcpmux, kcp and ws. Ignored for other transports.
    #[serde(default)]
    pub auto_transports: Vec<String>,
    /// The entry side's `tuning.max_conns_per_ip`; left out or 0: no limit.
    #[serde(default)]
    pub max_conns_per_ip: Option<u32>,
    /// The entry side's `tuning.udp_max_flows` (UDP flows per rule); left out or 0: the
    /// default of the entry side's version.
    #[serde(default)]
    pub udp_max_flows: Option<u32>,
    /// Each side's `[tunnel.sockopt]` (interfaces and marks are a server's own). Ignored for
    /// a transport that does not run over TCP.
    #[serde(default)]
    pub entry_sockopt: Option<SockoptConfig>,
    #[serde(default)]
    pub exit_sockopt: Option<SockoptConfig>,
    /// `v1` or `v2`: every TCP port of the tunnel starts its connections to the target with
    /// a PROXY header naming the user. Left out or `off`: none.
    #[serde(default)]
    pub proxy_protocol: Option<String>,
    /// wss: the files of a real certificate on the listening side (from [`certificate`]),
    /// instead of a self-signed one the dialing side pins.
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
    /// wss with a real certificate: the domain or address it was issued for. The dialing
    /// side checks the certificate against this name (and sends it as SNI), whatever address
    /// it dials and whatever WebSocket Host it sends.
    #[serde(default)]
    pub tls_host: Option<String>,
    #[serde(default)]
    pub forwards: Vec<ForwardInfo>,
    /// Edit only: make a new token for both sides.
    #[serde(default)]
    pub rotate: bool,
    /// Direct mode only: run the tunnel over a private GRE network (its id). The panel
    /// finds or makes the link between the two servers and the tunnel listens on and
    /// dials the private address.
    #[serde(default)]
    pub network: Option<String>,
    /// `spoof` only: each side's forged addresses (they differ per side). Ignored for
    /// every other transport.
    #[serde(default)]
    pub spoof: Option<SpoofPair>,
    /// Server-to-server separate download (`[tunnel] separate_download = true`).
    #[serde(default)]
    pub separate_download: bool,
    #[serde(default)]
    pub download_dial: Option<String>,
    #[serde(default)]
    pub download_listen: Option<String>,
    #[serde(default)]
    pub download_transport: Option<String>,
    /// Client direct-from-exit download (`[[forward]] direct_download = true` for 3x-ui /
    /// Xray XHTTP `downloadSettings`).
    #[serde(default)]
    pub direct_download: bool,
}

/// A `spoof` tunnel's per-side forged addresses, as the panel collects them. Each side
/// has its own forged source and the peer's real address, so unlike `[tunnel.kcp]` it is
/// not symmetric.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SpoofPair {
    #[serde(default)]
    pub entry: crate::wire::SpoofSpec,
    #[serde(default)]
    pub exit: crate::wire::SpoofSpec,
}

/// What the API reads for a tunnel: a [`PairRequest`] with the optional `[tunnel.kcp]`
/// tuning beside it. It is a wrapper rather than a field of [`PairRequest`] so the many
/// existing struct literals (the integration tests among them) keep building; the JSON is
/// one flat object, as if `kcp` were a `PairRequest` field. Left out, the profile's KCP
/// values apply.
#[derive(Debug, Clone, Deserialize)]
pub struct PairRequestWithKcp {
    #[serde(flatten)]
    pub request: PairRequest,
    #[serde(default)]
    pub kcp: Option<KcpSpec>,
}

impl PairRequestWithKcp {
    /// The request and its KCP tuning, with an empty table read as none.
    pub fn parts(&self) -> (&PairRequest, Option<&KcpSpec>) {
        (&self.request, self.kcp.as_ref().filter(|k| !k.is_empty()))
    }
}

impl PairRequest {
    /// The two specs. `token` is `None` on an edit that keeps the token; `pin` is the
    /// listening wss side's certificate pin, for the dialing side.
    pub fn specs(&self, token: Option<&str>, pin: Option<&str>) -> (Spec, Spec) {
        self.specs_with_kcp(token, pin, None)
    }

    /// [`Self::specs`] with a `paqet` tunnel's `[tunnel.kcp]` tuning (ignored for every
    /// other transport, and an empty table is left out).
    pub fn specs_with_kcp(
        &self,
        token: Option<&str>,
        pin: Option<&str>,
        kcp: Option<&KcpSpec>,
    ) -> (Spec, Spec) {
        let kcp = kcp_for(&self.transport, kcp).cloned();
        let reverse = self.mode == "reverse";
        let dl_dial = self.clean_download_dial();
        let dl_listen = self.clean_download_listen();
        let dl_transport = self.clean_download_transport();
        let side = |role: &str, accepts: bool| Spec {
            name: self.name.clone(),
            role: role.to_owned(),
            mode: self.mode.clone(),
            transport: self.transport.clone(),
            profile: self.profile.clone(),
            listen: accepts.then(|| self.listen.clone()),
            remote: (!accepts).then(|| self.dial.clone()),
            fallback_remotes: if accepts {
                Vec::new()
            } else {
                self.paths().to_vec()
            },
            token: token.map(str::to_owned),
            pool: self.pool,
            ws_path: self.reads_ws().then(|| self.ws_path.clone()).flatten(),
            ws_mode: self.ws_mode_field(),
            ws_host: self.reads_ws().then(|| self.ws_host.clone()).flatten(),
            mux: self.mux.clone().filter(|m| !m.is_empty()),
            kcp: kcp.clone(),
            spoof: self.spoof_for(role),
            encryption: self.chosen_encryption().map(str::to_owned),
            quic_obfs: self.sealed(),
            auto_transports: self.smart_transports().to_vec(),
            max_conns_per_ip: (role == "entry").then(|| self.per_ip_limit()).flatten(),
            udp_max_flows: (role == "entry").then(|| self.udp_flows()).flatten(),
            sockopt: self.sockopt(role).cloned(),
            // Only the entry side has forward rules; the exit side needs nothing written.
            proxy_protocol: (role == "entry")
                .then(|| self.proxy_version().map(str::to_owned))
                .flatten(),
            separate_download: self.separate_download,
            download_listen: accepts.then(|| dl_listen.clone()).flatten(),
            download_remote: (!accepts).then(|| dl_dial.clone()).flatten(),
            download_transport: dl_transport.clone(),
            direct_download: role == "entry" && self.direct_download,
            tls_sni: (!accepts).then(|| self.dial_sni()).flatten(),
            shadowtls_handshake: self.needs_shadowtls().then(|| self.handshake_site()),
            multi: (self.transport == "multi")
                .then(|| self.multi.clone())
                .flatten(),
            dns: self.dns_spec(accepts),
            tls_pin: (!accepts && self.runs("wss") && self.tls_cert.is_none())
                .then(|| pin.map(str::to_owned))
                .flatten(),
            tls_cert: (accepts && self.runs("wss"))
                .then(|| self.tls_cert.clone())
                .flatten(),
            tls_key: (accepts && self.runs("wss"))
                .then(|| self.tls_key.clone())
                .flatten(),
            forwards: if role == "entry" {
                self.forwards.clone()
            } else {
                Vec::new()
            },
        };
        (side("entry", reverse), side("exit", !reverse))
    }

    /// The TLS server name the dialing side uses. With a real certificate it is the name the
    /// certificate was issued for: any other (a server name typed for a self-signed one, a
    /// WebSocket Host, an address that is not the certificate's) makes the dialing side
    /// refuse the certificate (`BadCertificate`).
    fn dial_sni(&self) -> Option<String> {
        if self.runs("wss") && self.tls_cert.is_some() {
            if let Some(host) = self
                .tls_host
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty())
            {
                return Some(host.to_ascii_lowercase());
            }
        }
        self.tls_sni.clone()
    }

    /// The server that accepts the tunnel's connections, and the one that dials.
    pub fn acceptor_first(&self) -> [&str; 2] {
        if self.mode == "reverse" {
            [&self.entry, &self.exit]
        } else {
            [&self.exit, &self.entry]
        }
    }

    /// Whether this tunnel uses something older servers do not know (`auto`, mux settings):
    /// both of its servers must run 1.5 or newer, or they would refuse the config.
    fn needs_new_servers(&self) -> bool {
        self.transport == "auto" || self.mux.as_ref().is_some_and(|m| !m.is_empty())
    }

    /// Whether this tunnel uses Paqet, which came with 2.8.0-beta.1 on both sides.
    fn needs_paqet(&self) -> bool {
        self.transport == "paqet"
    }

    /// Whether this is an `icmp` tunnel (KCP in ICMP echo over a raw socket).
    fn needs_icmp(&self) -> bool {
        self.runs("icmp")
    }

    /// Whether this is a `dns` tunnel (KCP in DNS query/response over UDP).
    fn needs_dns(&self) -> bool {
        self.runs("dns")
    }

    /// Whether this is a `grpc` tunnel (a tunnel stream over gRPC/HTTP-2).
    fn needs_grpc(&self) -> bool {
        self.runs("grpc")
    }

    /// Whether this is an `xhttp` tunnel (the tunnel over streaming HTTP/1.1).
    fn needs_xhttp(&self) -> bool {
        self.runs("xhttp")
    }

    /// Whether this is a `shadowtls` tunnel (camouflage TLS to a real site).
    fn needs_shadowtls(&self) -> bool {
        self.runs("shadowtls")
    }

    /// The real site a `shadowtls` tunnel borrows its TLS from: the one asked for, or
    /// [`SHADOWTLS_HANDSHAKE`] when the field was left empty (the core needs one).
    fn handshake_site(&self) -> String {
        self.shadowtls_handshake
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(SHADOWTLS_HANDSHAKE)
            .to_owned()
    }

    /// A Paqet tunnel listens on every IPv4 address (`0.0.0.0`), as the other transports
    /// do. Its listening agent knows that from [`PAQET_ANY_SINCE`]; an older one gets
    /// its own IPv4 address instead (the one its route to the internet leaves from, as
    /// it reports it), or `old_agent_paqet_any:SERVER:VERSION` when it reports none.
    fn fit_paqet_listen(&mut self, hub: &Hub) -> Result<()> {
        if !self.needs_paqet() {
            return Ok(());
        }
        let Some((host, port)) = self.listen.rsplit_once(':') else {
            return Ok(());
        };
        if host != "0.0.0.0" {
            return Ok(());
        }
        let port = port.to_owned();
        let acceptor = self.acceptor_first()[0].to_owned();
        let Some(server) = hub.snapshot()?.into_iter().find(|s| s.id == acceptor) else {
            return Ok(());
        };
        if release_at_least(&server.version, PAQET_ANY_SINCE) {
            return Ok(());
        }
        // On its one address it would not answer at the others.
        if !self.paths().is_empty() {
            bail!("old_agent_paqet_any:{acceptor}:{}", server.version);
        }
        let own = server
            .health
            .as_ref()
            .and_then(|h| h.ip4.clone())
            .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok());
        match own {
            Some(ip) => {
                self.listen = format!("{ip}:{port}");
                Ok(())
            }
            None => bail!("old_agent_paqet_any:{acceptor}:{}", server.version),
        }
    }

    /// This side's `[tunnel.spoof]`, for a spoof tunnel only.
    fn spoof_for(&self, role: &str) -> Option<crate::wire::SpoofSpec> {
        if self.transport != "spoof" {
            return None;
        }
        let pair = self.spoof.as_ref()?;
        let side = if role == "entry" {
            &pair.entry
        } else {
            &pair.exit
        };
        (!side.is_empty()).then(|| side.clone())
    }

    /// Whether this is a spoof tunnel.
    fn is_spoof(&self) -> bool {
        self.transport == "spoof"
    }

    /// Whether this spoof tunnel uses any 1.5.0 capability (carrier protocols,
    /// `recv_port`/`peer_port`, or IPv4 ranges/CIDRs).
    fn needs_spoof_v2(&self) -> bool {
        self.is_spoof()
            && self
                .spoof
                .as_ref()
                .is_some_and(|p| p.entry.uses_v2() || p.exit.uses_v2())
    }

    /// The transports chosen for an `auto` tunnel; none: the core's own.
    fn smart_transports(&self) -> &[String] {
        if self.transport == "auto" {
            &self.auto_transports
        } else {
            &[]
        }
    }

    /// The other addresses the tunnel may use (none without mux, or on transports that do
    /// not support multiple dial addresses).
    fn paths(&self) -> &[String] {
        let mux = self.mux.as_ref().and_then(|m| m.enabled) != Some(false);
        let dns_resolvers = self.transport == "dns" && self.dns_domain().is_some();
        if mux
            && !self.spread()
            && !self.separate_download
            && !dns_resolvers
            && !matches!(self.transport.as_str(), "tcp" | "spoof" | "multi")
        {
            &self.fallbacks
        } else {
            &[]
        }
    }

    /// Whether the tunnel's QUIC packets are sealed.
    fn sealed(&self) -> bool {
        self.quic_obfs && self.runs("quic")
    }

    /// The per-address limit to write on the entry side, if there is one.
    fn per_ip_limit(&self) -> Option<u32> {
        self.max_conns_per_ip.filter(|v| *v > 0)
    }

    /// Whether the listening side of a wss tunnel serves a certificate of the admin's own
    /// (files that are not from the manager's Let's Encrypt), which agents take from
    /// [`OWN_CERT_SINCE`].
    fn own_cert(&self) -> bool {
        self.runs("wss")
            && self
                .tls_cert
                .as_deref()
                .is_some_and(|p| !crate::manage::lets_encrypt_path(p))
    }

    /// The socket options to write on a side, if there are any and its transport has them.
    fn sockopt(&self, role: &str) -> Option<&SockoptConfig> {
        let side = if role == "entry" {
            &self.entry_sockopt
        } else {
            &self.exit_sockopt
        };
        let over_tcp = matches!(
            self.transport.as_str(),
            "tcp"
                | "tcpmux"
                | "ws"
                | "wss"
                | "grpc"
                | "xhttp"
                | "shadowtls"
                | "auto"
                | "multi"
        );
        side.as_ref().filter(|s| over_tcp && !s.is_empty())
    }

    /// The UDP flow limit to write on the entry side, if one was chosen.
    fn udp_flows(&self) -> Option<u32> {
        self.udp_max_flows.filter(|v| *v > 0)
    }

    /// Whether this tunnel uses what came with 2.4: a per-address limit (entry side), or
    /// more than 4096 streams per connection (both sides refused that before).
    fn needs_2_4(&self) -> (bool, bool) {
        let streams = self
            .mux
            .as_ref()
            .and_then(|m| m.max_streams)
            .is_some_and(|v| v > 4096);
        (self.per_ip_limit().is_some() || streams, streams)
    }

    /// The PROXY header to write on the entry side's TCP rules, if there is one.
    fn proxy_version(&self) -> Option<&str> {
        self.proxy_protocol.as_deref().filter(|v| *v != "off")
    }

    /// The cipher to write: `None` for `auto`.
    fn chosen_encryption(&self) -> Option<&str> {
        self.encryption.as_deref().filter(|e| *e != "auto")
    }

    /// An error (`old_agent:SERVER:VERSION`, or `old_agent_enc:...` for a cipher,
    /// `old_agent_obfs:...` for sealed QUIC, `old_agent_limits:...` for 2.4's limits and
    /// `old_agent_proxy:...` for PROXY headers) naming the first server that is too old.
    fn require_new_enough(&self, hub: &Hub) -> Result<()> {
        let anything_new = self.needs_new_servers()
            || self.needs_paqet()
            || self.needs_icmp()
            || self.needs_dns()
            || self.needs_grpc()
            || self.needs_xhttp()
            || self.needs_shadowtls()
            || self.chosen_encryption().is_some()
            || self.sealed()
            || self.needs_2_4().0
            || self.proxy_version().is_some()
            || self.udp_flows().is_some()
            || self.own_cert()
            || self.spread()
            || self.is_spoof()
            || !self.smart_transports().is_empty()
            || self.sockopt("entry").is_some()
            || self.sockopt("exit").is_some()
            || !self.paths().is_empty()
            || self.separate_download
            || self.direct_download;
        if !anything_new {
            return Ok(());
        }
        for server in hub.snapshot()? {
            if server.id == self.entry || server.id == self.exit {
                self.require_version(&server.id, &server.version)?;
            }
        }
        Ok(())
    }

    /// [`Self::require_new_enough`] for one of the two servers.
    fn require_version(&self, id: &str, version: &str) -> Result<()> {
        // Paqet is native raw TCP and its own encrypted KCP wire only from 2.8.0-beta.1:
        // both sides take part, so both must have it.
        if self.needs_paqet() && !release_at_least(version, PAQET_SINCE) {
            bail!("old_agent_paqet:{id}:{version}");
        }
        // A cipher setting came after 1.5.2; auto and mux settings with 1.5.0.
        if self.chosen_encryption().is_some() && !version_at_least(version, (1, 0, 0)) {
            bail!("old_agent_enc:{id}:{version}");
        }
        // Sealing QUIC came with 1.7: an older agent refuses a spec that has it.
        if self.sealed() && !version_at_least(version, (1, 0, 0)) {
            bail!("old_agent_obfs:{id}:{version}");
        }
        // Spreading over auto's transports came with 1.0.0. An older agent refuses the
        // field (checked before the general one below, so the message names it), on either side (both get the same `[tunnel.mux]`).
        if self.spread() && !release_at_least(version, SPREAD_SINCE) {
            bail!("old_agent_spread:{id}:{version}");
        }
        if self.needs_new_servers() && !version_at_least(version, (1, 0, 0)) {
            bail!("old_agent:{id}:{version}");
        }
        // The per-address limit and up to 16384 streams came with 2.4.
        let (entry_2_4, exit_2_4) = self.needs_2_4();
        let needs = if id == self.entry {
            entry_2_4
        } else {
            exit_2_4
        };
        if needs && !version_at_least(version, (1, 0, 0)) {
            bail!("old_agent_limits:{id}:{version}");
        }
        // PROXY headers came with 2.5, and both sides take part: the entry side sends the
        // user's address along (an older one refuses the spec), the exit side writes the
        // header (an older one refuses the open request, and every connection fails).
        if self.proxy_version().is_some() && !version_at_least(version, (1, 0, 0)) {
            bail!("old_agent_proxy:{id}:{version}");
        }
        // The panel writes the UDP flow limit from 2.6.0-beta.4 (the core had it before; an
        // older agent refuses the field). Only the entry side has UDP rules.
        if id == self.entry
            && self.udp_flows().is_some()
            && !release_at_least(version, UDP_FLOWS_SINCE)
        {
            bail!("old_agent_udp:{id}:{version}");
        }
        // A certificate of the admin's own came with 2.7.0-beta.1: an older agent takes only
        // the manager's Let's Encrypt files. Only the listening side reads them.
        if id == self.acceptor_first()[0]
            && self.own_cert()
            && !release_at_least(version, OWN_CERT_SINCE)
        {
            bail!("old_agent_cert:{id}:{version}");
        }
        // The spoof transport came with 1.0.0; 1.5.0 added ranges/CIDRs, carrier
        // protocols and separate `recv_port`/`peer_port`.
        if self.is_spoof() && !release_at_least(version, SPOOF_SINCE) {
            bail!("old_agent_spoof:{id}:{version}");
        }
        if self.needs_spoof_v2() && !release_at_least(version, SPOOF_V2_SINCE) {
            bail!("old_agent_spoof_v2:{id}:{version}");
        }
        // httpupgrade and plain TLS (`tunnel.ws.mode`) came with 1.1.0, and both sides must
        // speak the same one: an older agent refuses the field.
        if self.ws_mode_field().is_some() && !release_at_least(version, WS_MODE_SINCE) {
            bail!("old_agent_wsmode:{id}:{version}");
        }
        // The icmp transport came with 1.2.0; both sides take part.
        if self.needs_icmp() && !release_at_least(version, ICMP_SINCE) {
            bail!("old_agent_icmp:{id}:{version}");
        }
        // The dns transport came with 1.2.0; both sides take part.
        if self.needs_dns() && !release_at_least(version, DNS_SINCE) {
            bail!("old_agent_dns:{id}:{version}");
        }
        // The grpc transport came with 1.2.0; both sides take part.
        if self.needs_grpc() && !release_at_least(version, GRPC_SINCE) {
            bail!("old_agent_grpc:{id}:{version}");
        }
        // The xhttp transport came with 1.2.0; both sides take part.
        if self.needs_xhttp() && !release_at_least(version, XHTTP_SINCE) {
            bail!("old_agent_xhttp:{id}:{version}");
        }
        // The shadowtls transport came with 1.2.0; both sides take part.
        if self.needs_multi() && !release_at_least(version, MULTI_SINCE) {
            bail!("old_agent_multi:{id}:{version}");
        }
        if self.needs_shadowtls() && !release_at_least(version, SHADOWTLS_SINCE) {
            bail!("old_agent_shadowtls:{id}:{version}");
        }
        // dns through resolvers came with 1.2.5; both sides take part.
        if self.dns_domain().is_some() && !release_at_least(version, DNS_RESOLVERS_SINCE) {
            bail!("old_agent_dns_resolvers:{id}:{version}");
        }
        // Both sides read the list of an auto tunnel's transports.
        if !self.smart_transports().is_empty() && !release_at_least(version, SMART_SINCE) {
            bail!("old_agent_smart:{id}:{version}");
        }
        // Only the dialing side knows of the other addresses.
        if id == self.acceptor_first()[1] && !self.paths().is_empty() {
            if self.transport == "auto" {
                if !release_at_least(version, PATHS_SINCE) {
                    bail!("old_agent_paths:{id}:{version}");
                }
            } else if !release_at_least(version, ANY_PATHS_SINCE) {
                bail!("old_agent_backup:{id}:{version}");
            }
        }
        // An older agent refuses a spec with socket options; each side reads only its own.
        let role = if id == self.entry { "entry" } else { "exit" };
        if self.sockopt(role).is_some() && !release_at_least(version, SOCKOPT_SINCE) {
            bail!("old_agent_sockopt:{id}:{version}");
        }
        if self.separate_download && !release_at_least(version, SEPARATE_DOWNLOAD_SINCE) {
            bail!("old_agent_separate_download:{id}:{version}");
        }
        if id == self.entry
            && self.direct_download
            && !release_at_least(version, DIRECT_DOWNLOAD_SINCE)
        {
            bail!("old_agent_direct_download:{id}:{version}");
        }
        Ok(())
    }

    /// `tunnel.ws.mode` as the sides get it: only for ws and wss, and left out for frames
    /// (the default), so a plain WebSocket tunnel is written as before.
    fn ws_mode_field(&self) -> Option<String> {
        let mode = self.ws_mode.as_deref()?;
        let ok = matches!(
            (self.transport.as_str(), mode),
            ("ws" | "wss", "httpupgrade") | ("wss", "tls")
        );
        ok.then(|| mode.to_owned())
    }

    /// Whether the tunnel runs `transport`: as its transport, as `download_transport`, or
    /// as one of a `multi` tunnel's.
    fn runs(&self, transport: &str) -> bool {
        self.transport == transport
            || (self.separate_download
                && self
                    .clean_download_transport()
                    .as_deref()
                    .is_some_and(|dt| dt == transport || (transport == "tcpmux" && dt == "tcp")))
            || (self.transport == "multi"
                && self
                    .multi
                    .iter()
                    .flatten()
                    .any(|m| m == transport || (transport == "tcpmux" && m == "tcp")))
    }

    fn clean_download_dial(&self) -> Option<String> {
        self.separate_download
            .then(|| {
                self.download_dial
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .flatten()
    }

    fn clean_download_listen(&self) -> Option<String> {
        self.separate_download
            .then(|| {
                self.download_listen
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .flatten()
    }

    fn clean_download_transport(&self) -> Option<String> {
        self.separate_download
            .then(|| {
                self.download_transport
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty() && *t != self.transport)
                    .map(str::to_owned)
            })
            .flatten()
    }

    /// Whether `[tunnel.ws]` is written: always for a single transport (the wizard sends it
    /// only for `ws`/`wss`), and for `multi` only when a member is `ws` or `wss` (the core
    /// refuses a table no member reads).
    fn reads_ws(&self) -> bool {
        self.transport != "multi" || self.runs("ws") || self.runs("wss")
    }

    /// The domains of a `dns` tunnel through resolvers (comma-separated), if it is one.
    fn dns_domain(&self) -> Option<String> {
        self.dns_domain
            .as_deref()
            .map(|d| {
                d.split(',')
                    .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|d| !d.is_empty() && self.runs("dns"))
    }

    /// `[tunnel.dns]` for one side: the domain on both, the resolvers on the dialing one.
    fn dns_spec(&self, accepts: bool) -> Option<crate::wire::DnsSpec> {
        let domain = self.dns_domain()?;
        Some(crate::wire::DnsSpec {
            domain,
            resolvers: if accepts {
                Vec::new()
            } else {
                self.resolvers()
            },
            duplicate: (!accepts).then_some(self.dns_duplicate).flatten(),
            balance: (!accepts)
                .then(|| self.dns_balance.clone())
                .flatten()
                .filter(|b| !b.is_empty()),
            base64: !accepts && self.dns_base64.unwrap_or(false),
        })
    }

    fn resolvers(&self) -> Vec<String> {
        self.dns_resolvers
            .iter()
            .flatten()
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty())
            .collect()
    }

    /// Checks a `dns` tunnel through resolvers: a domain the core takes, resolvers that are
    /// addresses, and the listening side on port 53, where resolvers ask.
    fn validate_dns(&self) -> Result<()> {
        let Some(domain) = self.dns_domain() else {
            return Ok(());
        };
        let domains: Vec<&str> = domain.split(", ").collect();
        if domains.len() > 16
            || domains
                .iter()
                .any(|d| wormhole::transport::dns::wire::Domain::parse(d).is_err())
        {
            bail!("bad_dns_domain");
        }
        let resolvers = self.resolvers();
        if resolvers.is_empty() {
            bail!("dns_needs_resolvers");
        }
        let entries = resolvers
            .iter()
            .flat_map(|r| wormhole::transport::dns::list::resolver_entries(r));
        if wormhole::transport::dns::list::expand_resolvers(entries).is_err() {
            bail!("bad_dns_resolver");
        }
        if self.dns_duplicate.is_some_and(|d| !(1..=4).contains(&d)) {
            bail!("bad_dns_duplicate");
        }
        if let Some(b) = self.dns_balance.as_deref().filter(|b| !b.is_empty()) {
            if wormhole::transport::dns::list::Balance::parse(b).is_none() {
                bail!("bad_dns_balance");
            }
        }
        if self.transport == "dns" && !self.listen.ends_with(":53") {
            bail!("dns_port_53");
        }
        Ok(())
    }

    /// Whether this is a `multi` tunnel (several transports at once).
    fn needs_multi(&self) -> bool {
        self.transport == "multi"
    }

    /// Whether the tunnel keeps sessions over all of auto's transports at once.
    fn spread(&self) -> bool {
        self.mux.as_ref().and_then(|m| m.spread) == Some(true)
    }

    fn validate(&self) -> Result<()> {
        if !valid_name(&self.name) {
            bail!("bad_name");
        }
        if let Some(mode) = self.ws_mode.as_deref() {
            let known = matches!(
                (self.transport.as_str(), mode),
                (_, "websocket") | ("ws" | "wss", "httpupgrade") | ("wss", "tls")
            );
            if !known {
                bail!("bad_ws_mode");
            }
        }
        if self.entry == self.exit {
            bail!("same_server");
        }
        if !matches!(self.mode.as_str(), "reverse" | "direct") {
            bail!("bad_mode");
        }
        if let Some(e) = &self.encryption {
            if !matches!(
                e.as_str(),
                "auto" | "aes-256-gcm" | "chacha20-poly1305" | "none"
            ) {
                bail!("bad_encryption");
            }
            // QUIC is always TLS 1.3: a cipher of its own does not exist there.
            if self.runs("quic") && e != "auto" {
                bail!("encryption_quic");
            }
        }
        if let Some(host) = self.tls_host.as_deref().map(str::trim) {
            if !host.is_empty() && !crate::manage::valid_cert_host(&host.to_ascii_lowercase()) {
                bail!("bad_tls_host");
            }
        }
        if let Some(v) = &self.proxy_protocol {
            if !matches!(v.as_str(), "off" | "v1" | "v2") {
                bail!("bad_proxy_protocol");
            }
        }
        if self.udp_flows().is_some_and(|v| v > 65536) {
            bail!("bad_udp_flows");
        }
        if self.spread() && self.transport != "auto" {
            bail!("spread_auto_only");
        }
        let kinds = self.smart_transports();
        let known = |k: &String| wormhole::config::AUTO_CHOICES.iter().any(|c| c.name() == k);
        let twice = (1..kinds.len()).any(|i| kinds[..i].contains(&kinds[i]));
        if twice || !kinds.iter().all(known) {
            bail!("bad_smart");
        }
        for role in ["entry", "exit"] {
            if self.sockopt(role).is_some_and(|s| s.validate().is_err()) {
                bail!("bad_sockopt");
            }
        }
        self.validate_spoof()?;
        self.validate_multi()?;
        self.validate_dns()?;
        self.validate_separate_download()?;
        self.validate_paths()
    }

    fn validate_separate_download(&self) -> Result<()> {
        if self.direct_download
            && !self.forwards.is_empty()
            && !self
                .forwards
                .iter()
                .any(|f| f.protocol.contains("tcp") || f.protocol.is_empty())
        {
            bail!("direct_download_tcp_only");
        }
        if !self.separate_download {
            return Ok(());
        }
        if matches!(self.transport.as_str(), "quic" | "auto" | "multi") {
            bail!("bad_separate_transport");
        }
        if self.mux.as_ref().and_then(|m| m.enabled) == Some(false) {
            bail!("separate_needs_mux");
        }
        let has_port = |a: &str| {
            a.rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0))
        };
        let Some(dial) = self.clean_download_dial() else {
            bail!("bad_download_dial");
        };
        if !has_port(&dial) {
            bail!("bad_download_dial");
        }
        let dl = self.clean_download_listen();
        if let Some(ref addr) = dl {
            if !has_port(addr) {
                bail!("bad_download_listen");
            }
        }
        if let Some(dt) = self.clean_download_transport() {
            let valid = matches!(
                dt.as_str(),
                "tcp"
                    | "tcpmux"
                    | "ws"
                    | "wss"
                    | "kcp"
                    | "paqet"
                    | "spoof"
                    | "icmp"
                    | "dns"
                    | "grpc"
                    | "xhttp"
                    | "shadowtls"
            );
            if !valid {
                bail!("bad_download_transport");
            }
            let same_wire = self.transport == dt
                || matches!(
                    (self.transport.as_str(), dt.as_str()),
                    ("tcp" | "tcpmux", "tcp" | "tcpmux")
                );
            if !same_wire && dl.is_none() {
                bail!("separate_needs_listen");
            }
        }
        Ok(())
    }

    /// The other addresses of an `auto` tunnel: each `host:port` once, few enough, and the
    /// accepting side on every address (it is reached at more than one).
    fn validate_paths(&self) -> Result<()> {
        let paths = self.paths();
        if paths.is_empty() {
            return Ok(());
        }
        let all: Vec<&String> = std::iter::once(&self.dial).chain(paths).collect();
        let known = |a: &str| {
            a.rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0))
        };
        let twice = (1..all.len()).any(|i| all[..i].contains(&all[i]));
        if paths.len() > wormhole::config::MAX_FALLBACKS || twice || !all.iter().all(|a| known(a)) {
            bail!("bad_paths");
        }
        let listens = self.listen.rsplit_once(':').map_or("", |(h, _)| h);
        let any6 = all.iter().any(|a| a.starts_with('['));
        if self.network.is_some() || !(listens == "[::]" || (listens == "0.0.0.0" && !any6)) {
            bail!("bad_paths_listen");
        }
        Ok(())
    }

    /// Checks a `multi` tunnel's transports before anything is written: two to eight of
    /// the ones the panel offers for it, none twice. The core checks them too.
    fn validate_multi(&self) -> Result<()> {
        let Some(members) = self.multi.as_ref().filter(|_| self.transport == "multi") else {
            if self.transport == "multi" {
                bail!("multi_needs_transports");
            }
            return Ok(());
        };
        if !(2..=8).contains(&members.len()) {
            bail!("multi_count");
        }
        let mut seen: Vec<&str> = Vec::new();
        for m in members {
            let m = if m == "tcp" { "tcpmux" } else { m.as_str() };
            if !MULTI_MEMBERS.contains(&m) {
                bail!("multi_bad_transport");
            }
            if seen.contains(&m) {
                bail!("multi_twice");
            }
            seen.push(m);
        }
        Ok(())
    }

    /// Checks a spoof tunnel's forged addresses, carrier protocols and ports before
    /// anything is written. The core checks them too; this gives a panel error first.
    /// Each side needs at least one forged source (single IPv4, `A-B` range, CIDR, or
    /// `spoof-scan` line), and the listening side needs the peer's real IPv4 address.
    fn validate_spoof(&self) -> Result<()> {
        use wormhole::transport::paqet::ip_list::IpPool;
        use wormhole::transport::paqet::packet::SpoofProto;

        if self.transport != "spoof" {
            if self.spoof.is_some() {
                bail!("spoof_auto_only");
            }
            return Ok(());
        }
        let Some(pair) = &self.spoof else {
            bail!("spoof_needs_addresses");
        };
        let [acceptor_role, dialer_role] = if self.mode == "reverse" {
            ["entry", "exit"]
        } else {
            ["exit", "entry"]
        };
        for (role, side) in [("entry", &pair.entry), ("exit", &pair.exit)] {
            let sources = source_count(side);
            if sources == 0 {
                bail!("spoof_needs_source");
            }
            if side.spoof_ip.is_some() && !side.spoof_ips.is_empty() {
                bail!("spoof_one_source");
            }
            let src_entries = side.spoof_ips.iter().chain(side.spoof_ip.iter());
            if IpPool::parse_entries(src_entries).is_err() {
                bail!("spoof_bad_ip");
            }
            if let Some(ref peer_spoof) = side.peer_spoof_ip {
                if IpPool::parse_entries(std::iter::once(peer_spoof)).is_err() {
                    bail!("spoof_bad_ip");
                }
            }
            if let Some(ref peer_ip) = side.peer_ip {
                if peer_ip.parse::<std::net::Ipv4Addr>().is_err() {
                    bail!("spoof_bad_ip");
                }
            }
            if side.port == Some(0) || side.recv_port == Some(0) || side.peer_port == Some(0) {
                bail!("spoof_bad_port");
            }
            for proto in [&side.protocol, &side.send_protocol, &side.recv_protocol]
                .into_iter()
                .flatten()
            {
                if SpoofProto::parse(proto).is_none() {
                    bail!("spoof_bad_protocol");
                }
            }
            if role == acceptor_role && side.peer_ip.is_none() {
                bail!("spoof_needs_peer_ip");
            }
        }
        // Check that the entry side's spoof receive port does not collide with one of
        // its own `[[forward]]` listeners of the same kernel protocol.
        let parse_port = |addr: &str| {
            addr.rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
        };
        let entry_recv_port = if dialer_role == "entry" {
            pair.entry.recv_port.or_else(|| parse_port(&self.dial))
        } else {
            parse_port(&self.listen)
        };
        let entry_kernel_proto = match pair.entry.effective_recv_proto() {
            "icmp" | "icmpv6" => None,
            "udp" => Some("udp"),
            _ => Some("tcp"),
        };
        if let (Some(rp), Some(kp)) = (entry_recv_port, entry_kernel_proto) {
            let collides = self.forwards.iter().any(|f| {
                parse_port(&f.listen) == Some(rp)
                    && if kp == "tcp" {
                        f.protocol.contains("tcp") || f.protocol.is_empty()
                    } else {
                        f.protocol.contains("udp")
                    }
            });
            if collides {
                bail!("spoof_recv_port_conflict");
            }
        }
        Ok(())
    }
}

/// How many forged source addresses a spoof side has.
fn source_count(side: &crate::wire::SpoofSpec) -> usize {
    if !side.spoof_ips.is_empty() {
        side.spoof_ips.len()
    } else {
        usize::from(side.spoof_ip.is_some())
    }
}

/// The first release that keeps an `auto` tunnel's sessions over all of its transports at
/// once (`[tunnel.mux] spread`).
pub const SPREAD_SINCE: &str = "1.0.0";

/// The first release with the `spoof` transport.
pub const SPOOF_SINCE: &str = "1.0.0";
/// The first release with `spoof` ranges/CIDRs, carrier protocols (`udp`, `icmp`,
/// `icmpv6`, `tcp-ack`), and separate `recv_port`/`peer_port`.
pub const SPOOF_V2_SINCE: &str = "1.5.0";

/// The first release with the native Paqet transport: raw TCP, its own encrypted KCP wire
/// and `[tunnel.kcp]` tuning on both sides.
const PAQET_SINCE: &str = "1.0.0";

/// The first release whose Paqet listener may be on every IPv4 address (`0.0.0.0`).
const PAQET_ANY_SINCE: &str = "1.0.0";

/// The first release whose agent writes `tuning.udp_max_flows` from the panel.
const UDP_FLOWS_SINCE: &str = "1.0.0";

/// The first release whose agent takes a wss certificate of the admin's own (any PEM files
/// on the server, not only the manager's Let's Encrypt ones).
const OWN_CERT_SINCE: &str = "1.0.0";

/// The first release with `tunnel.ws.mode` (`httpupgrade`, and `tls` for wss).
pub const WS_MODE_SINCE: &str = "1.1.0";

/// The first release with the `icmp` transport (KCP in ICMP echo over a raw socket).
pub const ICMP_SINCE: &str = "1.2.0";

/// The first release with the `dns` transport (KCP in DNS query/response over UDP).
pub const DNS_SINCE: &str = "1.2.0";

/// The first release with the `grpc` transport (a tunnel stream over gRPC/HTTP-2).
pub const GRPC_SINCE: &str = "1.2.0";

/// The first release with the `xhttp` transport (the tunnel over streaming HTTP/1.1).
pub const XHTTP_SINCE: &str = "1.2.0";

/// The handshake site of a `shadowtls` tunnel whose form left it empty.
pub const SHADOWTLS_HANDSHAKE: &str = "www.microsoft.com:443";

/// The first release with the `shadowtls` transport (camouflage TLS to a real site).
pub const SHADOWTLS_SINCE: &str = "1.2.0";

/// The transports the panel offers as `multi` members: the ones that need no root, raw
/// socket or per-side addresses (`paqet`, `spoof`, `icmp` stay single-transport here).
pub const MULTI_MEMBERS: [&str; 9] = [
    "tcpmux",
    "ws",
    "wss",
    "quic",
    "kcp",
    "dns",
    "grpc",
    "xhttp",
    "shadowtls",
];

/// The release that brought the `multi` transport (several transports in one tunnel).
pub const MULTI_SINCE: &str = "1.2.0";
/// The first release with `dns` through resolvers (`[tunnel.dns]`).
pub const DNS_RESOLVERS_SINCE: &str = "1.2.5";
/// The first release whose `auto` takes more than one address to dial.
pub const PATHS_SINCE: &str = "1.3.0";
/// The first release where the other transports with mux take them too.
pub const ANY_PATHS_SINCE: &str = "1.5.0";
/// The first release where the transports of an `auto` tunnel can be chosen (and be QUIC/WSS).
pub const SMART_SINCE: &str = "1.5.0";
/// The first release whose agent writes `[tunnel.sockopt]`.
pub const SOCKOPT_SINCE: &str = "1.5.0";
/// The first release with `separate_download` and `direct_download`.
pub const SEPARATE_DOWNLOAD_SINCE: &str = "1.4.0";
pub const DIRECT_DOWNLOAD_SINCE: &str = "1.4.0";

/// A `paqet` tunnel's `[tunnel.kcp]` table, and only its: an empty table is the same as
/// none, and another transport never gets the table (the core refuses it there).
fn kcp_for<'a>(transport: &str, kcp: Option<&'a KcpSpec>) -> Option<&'a KcpSpec> {
    if transport != "paqet" {
        return None;
    }
    kcp.filter(|k| !k.is_empty())
}

/// Checks the `[tunnel.kcp]` values the panel is about to write. The core checks them too
/// once an agent knows `paqet`; this gives the same ranges a panel error before anything is
/// sent, and keeps a raw KCP table off every other transport. The errors are codes the page
/// translates (`bad_kcp_mtu`, ...).
pub(crate) fn validate_kcp(transport: &str, kcp: Option<&KcpSpec>) -> Result<()> {
    let Some(kcp) = kcp.filter(|k| !k.is_empty()) else {
        return Ok(());
    };
    if transport != "paqet" {
        bail!("kcp_paqet_only");
    }
    if let Some(mode) = kcp.mode.as_deref() {
        if !matches!(mode, "normal" | "fast" | "fast2" | "fast3" | "manual") {
            bail!("bad_kcp_mode");
        }
    }
    let manual = kcp.nodelay.is_some()
        || kcp.interval_ms.is_some()
        || kcp.resend.is_some()
        || kcp.no_congestion.is_some();
    if manual && kcp.mode.as_deref() != Some("manual") {
        bail!("bad_kcp_timing");
    }
    if let Some(v) = kcp.interval_ms {
        if !(10..=1000).contains(&v) {
            bail!("bad_kcp_interval");
        }
    }
    if kcp.resend.is_some_and(|v| v > 10) {
        bail!("bad_kcp_resend");
    }
    if let Some(v) = kcp.send_window {
        if !(16..=32768).contains(&v) {
            bail!("bad_kcp_window");
        }
    }
    if let Some(v) = kcp.recv_window {
        if !(128..=32768).contains(&v) {
            bail!("bad_kcp_window");
        }
    }
    if let Some(mtu) = kcp.mtu {
        if !(576..=1430).contains(&mtu) {
            bail!("bad_kcp_mtu");
        }
    }
    let fec = match (kcp.fec_data, kcp.fec_parity) {
        (None, None) | (Some(0), Some(0)) => false,
        (Some(data), Some(parity)) if (1..=64).contains(&data) && (1..=32).contains(&parity) => {
            true
        }
        _ => bail!("bad_kcp_fec"),
    };
    if fec && kcp.mtu.is_some_and(|mtu| mtu > 1417) {
        bail!("bad_kcp_mtu_fec");
    }
    Ok(())
}

/// Whether `version` is `min` or a later release, prereleases in their order
/// (`2.6.0-beta.3` is before `2.6.0-beta.4`, which is before `2.6.0`). One that cannot be
/// read counts as too old.
pub(crate) fn release_at_least(version: &str, min: &str) -> bool {
    match (
        crate::update::Version::parse(version),
        crate::update::Version::parse(min),
    ) {
        (Some(v), Some(m)) => v >= m,
        _ => false,
    }
}

/// Whether `version` (`1.5.0`, maybe with a suffix after a dash) is at least `min`. One that
/// cannot be read counts as too old.
pub(crate) fn version_at_least(version: &str, min: (u32, u32, u32)) -> bool {
    let mut parts = version
        .trim_start_matches('v')
        .split('-')
        .next()
        .unwrap_or("")
        .split('.')
        .map(|p| p.parse::<u32>());
    match (parts.next(), parts.next(), parts.next()) {
        (Some(Ok(a)), Some(Ok(b)), Some(Ok(c))) => (a, b, c) >= min,
        _ => false,
    }
}

// ---- operations ----

#[derive(Debug, Clone, Serialize)]
pub struct Step {
    /// A stable key for the browser to translate: `check_entry`, `write_exit`, ...
    pub id: String,
    /// `run`, `ok` or `fail`.
    pub state: &'static str,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Op {
    pub id: String,
    /// `create`, `edit`, `control` or `delete`.
    pub kind: &'static str,
    pub name: String,
    /// `running`, `done` or `failed`.
    pub state: &'static str,
    pub steps: Vec<Step>,
    pub error: Option<String>,
    /// After a failure: whether the earlier steps were undone.
    pub undone: Option<bool>,
    /// Servers that could not be reached, and so were left out: a delete is kept for when
    /// they connect again, a start, stop or restart did not touch them.
    pub offline: Vec<String>,
}

/// The recent operations, for the browser to follow.
#[derive(Default)]
pub struct Ops(Mutex<Vec<Op>>);

impl Ops {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Op>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether an operation is running now.
    pub(crate) fn busy(&self) -> bool {
        self.lock().iter().any(|o| o.state == "running")
    }

    pub(crate) fn begin(&self, kind: &'static str, name: &str) -> Result<String> {
        let id = random_hex(8)?;
        let mut ops = self.lock();
        // One operation per tunnel at a time.
        if ops.iter().any(|o| o.name == name && o.state == "running") {
            bail!("busy");
        }
        if ops.len() >= 30 {
            ops.remove(0);
        }
        ops.push(Op {
            id: id.clone(),
            kind,
            name: name.to_owned(),
            state: "running",
            steps: Vec::new(),
            error: None,
            undone: None,
            offline: Vec::new(),
        });
        Ok(id)
    }

    fn with(&self, id: &str, f: impl FnOnce(&mut Op)) {
        if let Some(op) = self.lock().iter_mut().find(|o| o.id == id) {
            f(op);
        }
    }

    /// A step starts.
    pub(crate) fn run(&self, id: &str, step: &str) {
        self.with(id, |op| {
            op.steps.push(Step {
                id: step.to_owned(),
                state: "run",
                detail: None,
            })
        });
    }

    /// A server could not be reached and was left out.
    pub(crate) fn left_out(&self, id: &str, server: &str) {
        self.with(id, |op| op.offline.push(server.to_owned()));
    }

    /// The last step ends.
    pub(crate) fn end(&self, id: &str, ok: bool, detail: Option<String>) {
        self.with(id, |op| {
            if let Some(step) = op.steps.last_mut() {
                step.state = if ok { "ok" } else { "fail" };
                step.detail = detail;
            }
        });
    }

    pub(crate) fn finish(&self, id: &str, error: Option<String>, undone: Option<bool>) {
        self.with(id, |op| {
            op.state = if error.is_some() { "failed" } else { "done" };
            op.error = error;
            op.undone = undone;
        });
    }

    /// Whether an operation of this kind is running.
    pub fn running(&self, kind: &str) -> bool {
        self.lock()
            .iter()
            .any(|o| o.kind == kind && o.state == "running")
    }

    /// Whether an operation on tunnel `name` is running.
    fn is_busy(&self, name: &str) -> bool {
        self.lock()
            .iter()
            .any(|o| o.name == name && o.state == "running")
    }

    pub fn get(&self, id: &str) -> Option<Op> {
        self.lock().iter().find(|o| o.id == id).cloned()
    }
}

/// Where a tunnel's two sides are, from what the servers last reported.
struct Placement {
    /// `(server id, its tunnel)` for each server that has a tunnel of that name.
    sides: Vec<(String, TunnelInfo)>,
}

fn place(hub: &Hub, name: &str) -> Result<Placement> {
    let mut sides = Vec::new();
    for server in hub.snapshot()? {
        if let Some(t) = server.tunnels.into_iter().find(|t| t.info.name == name) {
            sides.push((server.id, t.info));
        }
    }
    Ok(Placement { sides })
}

/// The servers a tunnel is on, each with its side of it.
pub(crate) fn sides(hub: &Hub, name: &str) -> Result<Vec<(String, TunnelInfo)>> {
    Ok(place(hub, name)?.sides)
}

fn fail_text(reply: &Ack) -> String {
    reply.error.clone().unwrap_or_else(|| "failed".into())
}

/// Checks a request on both servers (nothing is written).
pub async fn check(hub: &Hub, req: &PairRequest) -> Result<(CheckReply, CheckReply)> {
    check_with_kcp(hub, req, None).await
}

/// [`check`] with a `paqet` tunnel's KCP tuning.
pub async fn check_with_kcp(
    hub: &Hub,
    req: &PairRequest,
    kcp: Option<&KcpSpec>,
) -> Result<(CheckReply, CheckReply)> {
    req.validate()?;
    validate_kcp(&req.transport, kcp)?;
    req.require_new_enough(hub)?;
    let mut req = req.clone();
    req.fit_paqet_listen(hub)?;
    let (entry, exit) = req.specs_with_kcp(None, None, kcp);
    let a = hub
        .ask_as(&req.entry, &Request::TunnelCheck { spec: entry })
        .await?;
    let b = hub
        .ask_as(&req.exit, &Request::TunnelCheck { spec: exit })
        .await?;
    Ok((a, b))
}

/// Waits until both sides say they are connected; the reason if they do not in time.
async fn wait_connected(hub: &Hub, req: &PairRequest, limit: Duration) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + limit;
    let mut last = String::new();
    loop {
        let mut connected = 0;
        // The dialing side last, so its error is the one kept: it says why (a certificate
        // it refused, an address it cannot reach), where the listening side only sees the
        // connection end.
        for server in req.acceptor_first() {
            let tunnels: Vec<TunnelInfo> = match hub.ask_as(server, &Request::Tunnels).await {
                Ok(t) => t,
                Err(e) => {
                    last = format!("{e:#}");
                    continue;
                }
            };
            let Some(t) = tunnels.into_iter().find(|t| t.name == req.name) else {
                last = "the tunnel is not there".into();
                continue;
            };
            if let Some(e) = &t.error {
                last = e.clone();
            } else if t.active == Some(false) {
                last = "the service stopped".into();
            } else if let Some(status) = &t.status {
                if status.peer.connected {
                    connected += 1;
                } else if let Some(err) = &status.peer.last_error {
                    last = err.text.clone();
                }
            }
        }
        if connected == 2 {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(if last.is_empty() {
                "the two sides did not connect in time".into()
            } else {
                last
            });
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

pub async fn ctl(hub: &Hub, server: &str, name: &str, action: &str) -> Result<(), String> {
    let r: Ack = hub
        .ask_as(
            server,
            &Request::TunnelCtl {
                name: name.to_owned(),
                action: action.to_owned(),
            },
        )
        .await
        .map_err(|e| format!("{e:#}"))?;
    if r.ok {
        Ok(())
    } else {
        Err(fail_text(&r))
    }
}

async fn put(hub: &Hub, server: &str, spec: Spec) -> Result<Option<String>, String> {
    let r: PutReply = hub
        .ask_as(server, &Request::TunnelPut { spec })
        .await
        .map_err(|e| format!("{e:#}"))?;
    if r.ok {
        Ok(r.pin)
    } else {
        Err(r.error.unwrap_or_else(|| "failed".into()))
    }
}

async fn remove(hub: &Hub, server: &str, name: &str) -> Result<(), String> {
    let r: Ack = hub
        .ask_as(
            server,
            &Request::TunnelDelete {
                name: name.to_owned(),
            },
        )
        .await
        .map_err(|e| format!("{e:#}"))?;
    if r.ok {
        Ok(())
    } else {
        Err(fail_text(&r))
    }
}

fn describe(check: &CheckReply) -> String {
    let mut text = check.error.clone().unwrap_or_default();
    for c in &check.conflicts {
        text.push_str(&format!(
            "; {} {} is used by {}",
            c.proto,
            c.port,
            c.process.as_deref().unwrap_or("another program")
        ));
    }
    text
}

/// Starts making a tunnel. The operation's id comes back at once.
pub fn create(hub: &Arc<Hub>, req: PairRequest) -> Result<String> {
    create_with_kcp(hub, req, None)
}

/// [`create`] with a `paqet` tunnel's KCP tuning.
pub fn create_with_kcp(hub: &Arc<Hub>, req: PairRequest, kcp: Option<KcpSpec>) -> Result<String> {
    create_as(hub, req, kcp, None)
}

/// Starts making a tunnel that is the backup of tunnel `main` (`crate::standby`).
pub(crate) fn create_backup(
    hub: &Arc<Hub>,
    req: PairRequest,
    kcp: Option<KcpSpec>,
    main: String,
) -> Result<String> {
    create_as(hub, req, kcp, Some(main))
}

fn create_as(
    hub: &Arc<Hub>,
    mut req: PairRequest,
    kcp: Option<KcpSpec>,
    main: Option<String>,
) -> Result<String> {
    req.validate()?;
    validate_kcp(&req.transport, kcp.as_ref())?;
    req.require_new_enough(hub)?;
    req.fit_paqet_listen(hub)?;
    let id = hub.begin_op("create", &req.name)?;
    let hub = hub.clone();
    let op = id.clone();
    tokio::spawn(async move {
        // A link made for this tunnel goes again if the tunnel cannot be made.
        let mut made_link = None;
        let mut outcome = run_create(&hub, &op, &req, kcp.as_ref(), &mut made_link).await;
        // Its main tunnel may have got another backup, or gone, in the meantime.
        if let (Ok(()), Some(main)) = (&outcome, &main) {
            let there = sides(&hub, main).is_ok_and(|s| !s.is_empty());
            let linked = if there {
                crate::standby::link(&hub.db, &req.name, main).map_err(|e| format!("{e:#}"))
            } else {
                Err("no_such_tunnel".to_owned())
            };
            if let Err(e) = linked {
                let undone = undo(&hub, &req.acceptor_first(), &req.name).await;
                outcome = Err((e, undone));
            }
        }
        match outcome {
            Ok(()) => hub.ops.finish(&op, None, None),
            Err((error, undone)) => {
                if let Some(link) = made_link {
                    let _ = crate::netops::tear_down(&hub, &link).await;
                }
                hub.ops.finish(&op, Some(error), Some(undone));
            }
        }
    });
    Ok(id)
}

/// A request that asks for a private network, with its addresses filled in: the link between
/// the two servers is found (or made now, and put in `made_link`), and the tunnel listens on
/// and dials the address of its end on the server that accepts the connections (the exit in
/// direct mode, the entry in reverse mode). `None` when the request names no network.
pub async fn over_network(
    hub: &Hub,
    op: &str,
    req: &PairRequest,
    made_link: &mut Option<crate::networks::Link>,
) -> Result<Option<PairRequest>, String> {
    let Some(network) = &req.network else {
        return Ok(None);
    };
    let (link, fresh) = crate::netops::ensure_link(hub, op, network, &req.entry, &req.exit).await?;
    if fresh {
        *made_link = Some(link.clone());
    }
    let [acceptor, _] = req.acceptor_first();
    let endpoint = crate::netops::tunnel_endpoint(&link, acceptor, &req.listen);
    Ok(Some(PairRequest {
        listen: endpoint.clone(),
        dial: endpoint,
        network: None,
        spoof: None,
        ..req.clone()
    }))
}

async fn run_create(
    hub: &Hub,
    op: &str,
    req: &PairRequest,
    kcp: Option<&KcpSpec>,
    made_link: &mut Option<crate::networks::Link>,
) -> Result<(), (String, bool)> {
    let ops = &hub.ops;
    let step_fail = |ops: &Ops, e: String| {
        ops.end(op, false, Some(e.clone()));
        e
    };

    // Nothing of that name exists yet, on either server.
    ops.run(op, "look");
    if hub.delete_pending_for(&req.name) {
        return Err((step_fail(ops, "name_pending".into()), true));
    }
    match place(hub, &req.name) {
        Ok(p) if p.sides.is_empty() => ops.end(op, true, None),
        Ok(_) => return Err((step_fail(ops, "name_taken".into()), true)),
        Err(e) => return Err((step_fail(ops, format!("{e:#}")), true)),
    }

    // Over a private network: the link between the two servers (made now if it is not
    // there), and the tunnel listens on and dials its addresses.
    let resolved = match over_network(hub, op, req, made_link).await {
        Ok(r) => r,
        Err(e) => return Err((e, true)),
    };
    let req = resolved.as_ref().unwrap_or(req);

    // Both servers agree it is valid, and its ports are free.
    for (step, server, spec) in [
        (
            "check_entry",
            &req.entry,
            req.specs_with_kcp(None, None, kcp).0,
        ),
        (
            "check_exit",
            &req.exit,
            req.specs_with_kcp(None, None, kcp).1,
        ),
    ] {
        ops.run(op, step);
        match hub
            .ask_as::<CheckReply>(server, &Request::TunnelCheck { spec })
            .await
        {
            Ok(c) if c.ok => ops.end(op, true, None),
            Ok(c) => return Err((step_fail(ops, describe(&c)), true)),
            Err(e) => return Err((step_fail(ops, format!("{e:#}")), true)),
        }
    }

    let token = match random_hex(24) {
        Ok(t) => t,
        Err(e) => return Err((step_fail(ops, format!("{e:#}")), true)),
    };
    let [first, second] = req.acceptor_first();
    let (first_role, second_role) = if req.mode == "reverse" {
        ("entry", "exit")
    } else {
        ("exit", "entry")
    };
    let mut written: Vec<&str> = Vec::new();
    let pin;

    // The accepting side first: the dialing side needs its address (and its pin) to be up.
    let (entry_spec, exit_spec) = req.specs_with_kcp(Some(&token), None, kcp);
    let first_spec = if first_role == "entry" {
        entry_spec
    } else {
        exit_spec
    };
    ops.run(op, &format!("write_{first_role}"));
    match put(hub, first, first_spec).await {
        Ok(p) => {
            pin = p;
            written.push(first);
            ops.end(op, true, None);
        }
        Err(e) => return Err((step_fail(ops, e), true)),
    }
    let (entry_spec, exit_spec) = req.specs_with_kcp(Some(&token), pin.as_deref(), kcp);
    let second_spec = if second_role == "entry" {
        entry_spec
    } else {
        exit_spec
    };
    ops.run(op, &format!("write_{second_role}"));
    match put(hub, second, second_spec).await {
        Ok(_) => {
            written.push(second);
            ops.end(op, true, None);
        }
        Err(e) => {
            let undone = undo(hub, &written, &req.name).await;
            return Err((step_fail(ops, e), undone));
        }
    }

    for (role, server) in [(first_role, first), (second_role, second)] {
        ops.run(op, &format!("start_{role}"));
        match ctl(hub, server, &req.name, "enable").await {
            Ok(()) => ops.end(op, true, None),
            Err(e) => {
                let undone = undo(hub, &written, &req.name).await;
                return Err((step_fail(ops, e), undone));
            }
        }
    }

    ops.run(op, "connect");
    match wait_connected(hub, req, hub.connect_wait).await {
        Ok(()) => {
            ops.end(op, true, None);
            Ok(())
        }
        Err(e) => {
            let undone = undo(hub, &written, &req.name).await;
            Err((step_fail(ops, e), undone))
        }
    }
}

/// Removes what a failed operation made; whether all of it went.
async fn undo(hub: &Hub, servers: &[&str], name: &str) -> bool {
    let mut all = true;
    for server in servers.iter().rev() {
        all &= remove(hub, server, name).await.is_ok();
    }
    all
}

/// The first version whose agent puts back the config an edit replaced (`TunnelRevert`),
/// which an edit that moves a tunnel to another server needs: such an edit gives both sides
/// a new token, and only the agent can put the old one back if the edit does not work.
pub const MOVE_SINCE: (u32, u32, u32) = (1, 0, 0);

/// The servers the tunnel is on now that an edit takes it off (not its entry or exit any
/// more), and whether the edit moves it at all (another server, or the two swap roles).
fn moves(old: &[(String, TunnelInfo)], req: &PairRequest) -> (Vec<(String, TunnelInfo)>, bool) {
    let left: Vec<(String, TunnelInfo)> = old
        .iter()
        .filter(|(server, _)| server != &req.entry && server != &req.exit)
        .cloned()
        .collect();
    let same = |server: &str, role: &str| old.iter().any(|(s, t)| s == server && t.role == role);
    let moved = !left.is_empty() || !same(&req.entry, "entry") || !same(&req.exit, "exit");
    (left, moved)
}

/// Starts editing a tunnel: both sides get the new settings, and if they do not connect
/// again the old ones are put back.
///
/// The request may name another entry or exit server than the tunnel has (or swap the
/// two): the tunnel is set up on its new servers, and only once both sides are connected
/// is it removed from a server it left (one that is offline removes it when it connects).
/// If it does not connect, the servers it was on are put back exactly and the new ones
/// lose it, so the tunnel is never left without a working pair. Errors besides the
/// request's own: `offline:SERVER` (a new side must be connected),
/// `old_agent_move:SERVER:VERSION`.
pub fn edit(hub: &Arc<Hub>, req: PairRequest) -> Result<String> {
    edit_with_kcp(hub, req, None)
}

/// [`edit`] with a `paqet` tunnel's KCP tuning.
pub fn edit_with_kcp(hub: &Arc<Hub>, mut req: PairRequest, kcp: Option<KcpSpec>) -> Result<String> {
    req.validate()?;
    validate_kcp(&req.transport, kcp.as_ref())?;
    req.require_new_enough(hub)?;
    req.fit_paqet_listen(hub)?;
    let old = place(hub, &req.name)?.sides;
    let (_, moved) = moves(&old, &req);
    // A tunnel and its backup on one entry server would fall together.
    if let Some(other) = crate::standby::backup_of(&hub.db, &req.name)
        .or_else(|| crate::standby::main_of(&hub.db, &req.name))
    {
        let clash = |(s, t): &(String, TunnelInfo)| s == &req.entry && t.role == "entry";
        if moved && place(hub, &other)?.sides.iter().any(clash) {
            bail!("backup_same_entry");
        }
    }
    if moved {
        for server in [&req.entry, &req.exit] {
            if !hub.is_online(server) {
                bail!("offline:{server}");
            }
            let version = hub
                .snapshot()?
                .into_iter()
                .find(|s| &s.id == server)
                .map(|s| s.version)
                .unwrap_or_default();
            if server != crate::hub::LOCAL && !version_at_least(&version, MOVE_SINCE) {
                bail!("old_agent_move:{server}:{version}");
            }
        }
    }
    let id = hub.begin_op("edit", &req.name)?;
    let hub = hub.clone();
    let op = id.clone();
    tokio::spawn(async move {
        // A link made for this edit goes again if the edit cannot be made.
        let mut made_link = None;
        match run_edit(&hub, &op, &req, kcp.as_ref(), &mut made_link).await {
            Ok(()) => {
                // Its backup gets the same user ports. If that does not work the edit still
                // stands: the step says so, and the tunnel's page can do it again.
                let _ = crate::standby::follow(&hub, &op, &req.name).await;
                hub.ops.finish(&op, None, None);
            }
            Err((error, undone)) => {
                if let Some(link) = made_link {
                    let _ = crate::netops::tear_down(&hub, &link).await;
                }
                hub.ops.finish(&op, Some(error), Some(undone));
            }
        }
    });
    Ok(id)
}

async fn run_edit(
    hub: &Hub,
    op: &str,
    req: &PairRequest,
    kcp: Option<&KcpSpec>,
    made_link: &mut Option<crate::networks::Link>,
) -> Result<(), (String, bool)> {
    let ops = &hub.ops;
    let step_fail = |ops: &Ops, e: String| {
        ops.end(op, false, Some(e.clone()));
        e
    };
    // What is there now, to put back. A server the tunnel is not on yet has nothing to put
    // back: if the edit does not work, the tunnel is removed from it again.
    ops.run(op, "look");
    let old = place(hub, &req.name).map(|p| p.sides).unwrap_or_default();
    let (left, moved) = moves(&old, req);
    let mut before = Vec::new();
    for server in [&req.entry, &req.exit] {
        if moved && !old.iter().any(|(s, _)| s == server) {
            continue;
        }
        match hub
            .ask_as::<Spec>(
                server,
                &Request::TunnelGet {
                    name: req.name.clone(),
                },
            )
            .await
        {
            Ok(spec) => before.push((server.clone(), spec)),
            Err(e) => return Err((step_fail(ops, format!("{e:#}")), true)),
        }
    }
    ops.end(op, true, None);

    // Over a private network (or back off it, when the request names none): the addresses
    // the tunnel listens on and dials.
    let resolved = match over_network(hub, op, req, made_link).await {
        Ok(r) => r,
        Err(e) => return Err((e, true)),
    };
    let req = resolved.as_ref().unwrap_or(req);

    // A new server has no token, and the panel never sees the one the others have: a move
    // gives both sides a new one.
    let token = if req.rotate || moved {
        match random_hex(24) {
            Ok(t) => Some(t),
            Err(e) => return Err((step_fail(ops, format!("{e:#}")), true)),
        }
    } else {
        None
    };
    for (step, server, spec) in [
        (
            "check_entry",
            &req.entry,
            req.specs_with_kcp(None, None, kcp).0,
        ),
        (
            "check_exit",
            &req.exit,
            req.specs_with_kcp(None, None, kcp).1,
        ),
    ] {
        ops.run(op, step);
        match hub
            .ask_as::<CheckReply>(server, &Request::TunnelCheck { spec })
            .await
        {
            Ok(c) if c.ok => ops.end(op, true, None),
            Ok(c) => return Err((step_fail(ops, describe(&c)), true)),
            Err(e) => return Err((step_fail(ops, format!("{e:#}")), true)),
        }
    }

    let [first, second] = req.acceptor_first();
    let mut pin = None;
    let mut changed: Vec<&str> = Vec::new();
    for (i, server) in [first, second].into_iter().enumerate() {
        let (entry_spec, exit_spec) = req.specs_with_kcp(token.as_deref(), pin.as_deref(), kcp);
        let spec = if server == req.entry {
            entry_spec
        } else {
            exit_spec
        };
        let role = if server == req.entry { "entry" } else { "exit" };
        ops.run(op, &format!("write_{role}"));
        match put(hub, server, spec).await {
            Ok(p) => {
                if i == 0 {
                    pin = p;
                }
                changed.push(server);
                ops.end(op, true, None);
            }
            Err(e) => {
                let undone = restore(hub, &req.name, &before, &changed, token.is_some()).await;
                return Err((step_fail(ops, e), undone));
            }
        }
    }
    for server in [first, second] {
        let role = if server == req.entry { "entry" } else { "exit" };
        ops.run(op, &format!("start_{role}"));
        match ctl(hub, server, &req.name, "restart").await {
            Ok(()) => ops.end(op, true, None),
            Err(e) => {
                let undone = restore(hub, &req.name, &before, &changed, token.is_some()).await;
                return Err((step_fail(ops, e), undone));
            }
        }
    }
    ops.run(op, "connect");
    if let Err(e) = wait_connected(hub, req, hub.connect_wait).await {
        let undone = restore(hub, &req.name, &before, &changed, token.is_some()).await;
        return Err((step_fail(ops, e), undone));
    }
    ops.end(op, true, None);

    // The new pair works: the servers the tunnel left lose it. One that cannot be asked now
    // removes it when it connects again, and it is gone from the lists at once. Nothing
    // here fails the edit: the tunnel already runs where it was asked to.
    for (server, info) in left {
        let name = hub
            .snapshot()
            .ok()
            .and_then(|all| all.into_iter().find(|s| s.id == server))
            .map_or_else(|| server.clone(), |s| s.name);
        ops.run(op, &format!("drop_{}:{name}", info.role));
        let gone = hub.is_online(&server) && remove(hub, &server, &req.name).await.is_ok();
        if gone {
            ops.end(op, true, None);
        } else {
            let _ = hub.queue_delete(&server, &req.name);
            ops.end(op, true, Some("queued".into()));
            ops.left_out(op, &server);
        }
    }
    Ok(())
}

/// Puts the earlier settings back on every server the edit wrote, and restarts. An agent
/// since [`MOVE_SINCE`] puts its old config back itself, token and all; an older one is
/// given the old settings, which keep the new token (the panel never keeps tokens), so a
/// failed rotation there is reported as not undone. A server the tunnel was not on before
/// loses it again.
async fn restore(
    hub: &Hub,
    name: &str,
    before: &[(String, Spec)],
    changed: &[&str],
    rotated: bool,
) -> bool {
    let mut all = true;
    for server in changed {
        let Some((_, spec)) = before.iter().find(|(s, _)| s == server) else {
            all &= remove(hub, server, name).await.is_ok();
            continue;
        };
        let exact = hub.agent_since(server, MOVE_SINCE)
            && expect_ack(
                hub,
                server,
                &Request::TunnelRevert {
                    name: name.to_owned(),
                },
            )
            .await
            .is_ok();
        if !exact {
            all &= !rotated && put(hub, server, spec.clone()).await.is_ok();
        }
        all &= ctl(hub, server, name, "restart").await.is_ok();
    }
    all
}

/// Writes `new` over `old`, one side of a tunnel on `server` whose other side stays as it
/// is (its token too), and restarts it; if that does not work, `old` is put back.
pub(crate) async fn rewrite(hub: &Hub, server: &str, old: Spec, new: Spec) -> Result<(), String> {
    let name = new.name.clone();
    let check = Request::TunnelCheck { spec: new.clone() };
    match hub.ask_as::<CheckReply>(server, &check).await {
        Ok(c) if c.ok => {}
        Ok(c) => return Err(describe(&c)),
        Err(e) => return Err(format!("{e:#}")),
    }
    // A tunnel that was stopped stays stopped.
    let running = sides(hub, &name)
        .ok()
        .and_then(|all| all.into_iter().find(|(s, _)| s == server))
        .map_or(true, |(_, t)| t.active != Some(false));
    put(hub, server, new).await?;
    if running {
        if let Err(e) = ctl(hub, server, &name, "restart").await {
            let _ = put(hub, server, old).await;
            let _ = ctl(hub, server, &name, "restart").await;
            return Err(e);
        }
    }
    Ok(())
}

async fn expect_ack(hub: &Hub, server: &str, request: &Request) -> Result<(), String> {
    let r: Ack = hub
        .ask_as(server, request)
        .await
        .map_err(|e| format!("{e:#}"))?;
    if r.ok {
        Ok(())
    } else {
        Err(fail_text(&r))
    }
}

/// Starts, stops or restarts both sides, in the order that never leaves a dialer without
/// its acceptor.
pub fn control(hub: &Arc<Hub>, name: &str, action: &str) -> Result<String> {
    if !valid_name(name) {
        bail!("bad_name");
    }
    if !matches!(action, "start" | "stop" | "restart") {
        bail!("bad_action");
    }
    let id = hub.begin_op("control", name)?;
    let hub = hub.clone();
    let (op, name, action) = (id.clone(), name.to_owned(), action.to_owned());
    tokio::spawn(async move {
        let error = run_control(&hub, &op, &name, &action).await.err();
        hub.ops.finish(&op, error, None);
    });
    Ok(id)
}

/// The tunnel's servers, the accepting side first.
fn ordered(p: &Placement) -> Vec<(String, TunnelInfo)> {
    let mut sides = p.sides.clone();
    sides.sort_by_key(|(_, t)| {
        let accepts = matches!(
            (t.role.as_str(), t.mode.as_str()),
            ("entry", "reverse") | ("exit", "direct")
        );
        !accepts
    });
    sides
}

async fn run_control(hub: &Hub, op: &str, name: &str, action: &str) -> Result<(), String> {
    let ops = &hub.ops;
    ops.run(op, "look");
    let mut sides = match place(hub, name) {
        Ok(p) if !p.sides.is_empty() => ordered(&p),
        Ok(_) => {
            ops.end(op, false, Some("no_such_tunnel".into()));
            return Err("no_such_tunnel".into());
        }
        Err(e) => {
            ops.end(op, false, Some(format!("{e:#}")));
            return Err(format!("{e:#}"));
        }
    };
    ops.end(op, true, None);
    if action == "stop" {
        sides.reverse();
    }
    // A tunnel can be stopped (or started) from the side that is reachable.
    if sides.iter().all(|(s, _)| !hub.is_online(s)) {
        ops.run(op, "look");
        ops.end(op, false, Some("that server is not connected".into()));
        return Err("that server is not connected".into());
    }
    for (server, info) in sides {
        ops.run(op, &format!("{action}_{}", info.role));
        if !hub.is_online(&server) {
            ops.end(op, true, Some("offline".into()));
            ops.left_out(op, &server);
            continue;
        }
        match ctl(hub, &server, name, action).await {
            Ok(()) => ops.end(op, true, None),
            Err(e) => {
                ops.end(op, false, Some(e.clone()));
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Stops and removes both sides, and the tunnel's backup if it has one.
pub fn delete(hub: &Arc<Hub>, name: &str) -> Result<String> {
    if !valid_name(name) {
        bail!("bad_name");
    }
    let id = hub.begin_op("delete", name)?;
    let hub = hub.clone();
    let (op, name) = (id.clone(), name.to_owned());
    tokio::spawn(async move {
        let backup = crate::standby::backup_of(&hub.db, &name);
        let mut error = run_delete(&hub, &op, "look", &name).await.err();
        if let (None, Some(backup)) = (&error, backup) {
            error = if hub.ops.is_busy(&backup) {
                Some("busy".into())
            } else {
                // One that is not there any more is gone, which is what was asked for.
                run_delete(&hub, &op, "look_backup", &backup)
                    .await
                    .err()
                    .filter(|e| e != "no_such_tunnel")
            };
        }
        hub.ops.finish(&op, error, None);
    });
    Ok(id)
}

async fn run_delete(hub: &Hub, op: &str, look: &str, name: &str) -> Result<(), String> {
    let ops = &hub.ops;
    ops.run(op, look);
    let mut sides = match place(hub, name) {
        Ok(p) if !p.sides.is_empty() => ordered(&p),
        Ok(_) => {
            ops.end(op, false, Some("no_such_tunnel".into()));
            return Err("no_such_tunnel".into());
        }
        Err(e) => {
            ops.end(op, false, Some(format!("{e:#}")));
            return Err(format!("{e:#}"));
        }
    };
    ops.end(op, true, None);
    // The dialing side goes first, so it does not retry against a closed acceptor.
    sides.reverse();
    let mut failed = None;
    for (server, info) in sides {
        ops.run(op, &format!("delete_{}", info.role));
        // A server that is away cannot be asked. The delete is kept for it (its agent does
        // it when it connects again) and the tunnel is gone from the lists now.
        if !hub.is_online(&server) {
            match hub.queue_delete(&server, name) {
                Ok(()) => {
                    ops.end(op, true, Some("queued".into()));
                    ops.left_out(op, &server);
                }
                Err(e) => {
                    ops.end(op, false, Some(format!("{e:#}")));
                    failed = Some(format!("{e:#}"));
                }
            }
            continue;
        }
        match remove(hub, &server, name).await {
            Ok(()) => ops.end(op, true, None),
            Err(e) => {
                ops.end(op, false, Some(e.clone()));
                failed = Some(e);
            }
        }
    }
    // A tunnel that is gone needs no automatic restart.
    if failed.is_none() {
        let _ = hub.db.conn().execute(
            "DELETE FROM schedules WHERE kind = 'tunnel' AND subject = ?1",
            [name],
        );
        // Its usage goes with it.
        if let Err(e) = hub.usage.forget_tunnel(name) {
            tracing::warn!(error = %e, tunnel = name, "could not remove the usage of a deleted tunnel");
        }
        let _ = crate::tunnel_meta::forget(&hub.db, name);
        let _ = crate::standby::forget(&hub.db, name);
    }
    failed.map_or(Ok(()), Err)
}

/// One line of a tunnel's log, from one of its sides.
#[derive(Debug, Clone, Serialize)]
pub struct LogLine {
    pub server: String,
    pub role: String,
    pub text: String,
}

/// The last `lines` lines of a tunnel's log from both sides, in time order (the journal's
/// lines start with an ISO time, which sorts as text).
pub async fn logs(hub: &Hub, name: &str, lines: u32) -> Result<Vec<LogLine>> {
    if !valid_name(name) {
        bail!("bad_name");
    }
    let placement = place(hub, name)?;
    if placement.sides.is_empty() {
        bail!("no_such_tunnel");
    }
    let mut all: Vec<LogLine> = Vec::new();
    for (server, info) in placement.sides {
        let reply: TextReply = match hub
            .ask_as(
                &server,
                &Request::Logs {
                    name: name.to_owned(),
                    lines,
                },
            )
            .await
        {
            Ok(r) => r,
            Err(_) => continue,
        };
        all.extend(
            reply
                .text
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with("-- "))
                .map(|l| LogLine {
                    server: server.clone(),
                    role: info.role.clone(),
                    text: l.to_owned(),
                }),
        );
    }
    all.sort_by(|a, b| a.text.cmp(&b.text));
    let skip = all.len().saturating_sub(lines as usize);
    Ok(all.split_off(skip))
}

/// Runs the speed test of a tunnel on its entry side and returns what it printed.
/// Gets a Let's Encrypt certificate for `host` on `server` (for a wss tunnel that listens
/// there). It can take a minute: certbot is installed first if the server has none.
pub async fn certificate(
    hub: &Hub,
    server: &str,
    host: &str,
    email: Option<&str>,
) -> Result<crate::wire::CertReply> {
    let raw = hub
        .ask_within(
            server,
            &Request::TunnelCert {
                domain: host.to_owned(),
                email: email.map(str::to_owned),
            },
            Duration::from_secs(660),
        )
        .await?;
    serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("the server's answer was not understood (an older agent cannot get certificates: update it)"))
}

/// The server that runs a tunnel's speed test: the one with its entry side.
fn speedtest_server(hub: &Hub, name: &str) -> Result<String> {
    if !valid_name(name) {
        bail!("bad_name");
    }
    let placement = place(hub, name)?;
    placement
        .sides
        .into_iter()
        .find(|(_, t)| t.role == "entry")
        .map(|(server, _)| server)
        .ok_or_else(|| anyhow::anyhow!("no_such_tunnel"))
}

/// Starts a speed test that can be followed while it runs; its id comes back.
pub async fn speedtest_start(
    hub: &Hub,
    name: &str,
    seconds: u32,
    streams: u32,
    udp: bool,
) -> Result<crate::wire::SpeedStarted> {
    let server = speedtest_server(hub, name)?;
    let raw = hub
        .ask(
            &server,
            &Request::SpeedtestStart {
                name: name.to_owned(),
                seconds,
                streams,
                udp,
            },
        )
        .await?;
    serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("the server's answer was not understood"))
}

/// Stops a started speed test.
pub async fn speedtest_stop(hub: &Hub, name: &str, id: &str) -> Result<()> {
    let server = speedtest_server(hub, name)?;
    let raw = hub
        .ask(&server, &Request::SpeedtestStop { id: id.to_owned() })
        .await?;
    let ack: Ack = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("the server's answer was not understood"))?;
    if ack.ok {
        Ok(())
    } else {
        bail!(ack.error.unwrap_or_else(|| "failed".into()))
    }
}

/// What a started speed test has said since `after` lines.
pub async fn speedtest_poll(
    hub: &Hub,
    name: &str,
    id: &str,
    after: u32,
) -> Result<crate::wire::SpeedPoll> {
    let server = speedtest_server(hub, name)?;
    let raw = hub
        .ask(
            &server,
            &Request::SpeedtestPoll {
                id: id.to_owned(),
                after,
            },
        )
        .await?;
    serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("the server's answer was not understood"))
}

/// Whether the entry side of a tunnel can open a TCP connection to `host:port`.
/// `old_agent`: its agent does not know the question.
pub async fn reach(
    hub: &Hub,
    name: &str,
    host: &str,
    port: u16,
) -> Result<crate::wire::ReachReply> {
    let server = speedtest_server(hub, name)?;
    let request = Request::TcpReach {
        host: host.to_owned(),
        port,
    };
    let raw = hub.ask(&server, &request).await?;
    let reply: crate::wire::ReachReply = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("the server's answer was not understood"))?;
    // How an agent answers a request it does not know.
    if reply.error.as_deref() == Some("unknown request") {
        bail!("old_agent");
    }
    Ok(reply)
}

pub async fn speedtest(
    hub: &Hub,
    name: &str,
    seconds: u32,
    streams: u32,
    udp: bool,
) -> Result<SpeedReply> {
    if !valid_name(name) {
        bail!("bad_name");
    }
    let placement = place(hub, name)?;
    let Some((server, _)) = placement.sides.iter().find(|(_, t)| t.role == "entry") else {
        bail!("no_such_tunnel");
    };
    let seconds = seconds.clamp(1, 60);
    let limit = Duration::from_secs(u64::from(seconds) * 3 + 50);
    let raw = hub
        .ask_within(
            server,
            &Request::Speedtest {
                name: name.to_owned(),
                seconds,
                streams,
                udp,
            },
            limit,
        )
        .await?;
    serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("the server's answer was not understood"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_edit_that_names_other_servers_or_swaps_them_is_a_move() {
        let side = |server: &str, role: &str| {
            (
                server.to_owned(),
                TunnelInfo {
                    name: "t".into(),
                    role: role.into(),
                    mode: "reverse".into(),
                    transport: "tcpmux".into(),
                    profile: "balanced".into(),
                    encryption: String::new(),
                    listen: None,
                    remote: None,
                    fallback_remotes: Vec::new(),
                    auto_transports: Vec::new(),
                    forwards: Vec::new(),
                    active: Some(true),
                    status: None,
                    error: None,
                    multi: None,
                    separate_download: false,
                    download_listen: None,
                    download_remote: None,
                    download_transport: None,
                    direct_download: false,
                },
            )
        };
        let to = |entry: &str, exit: &str| PairRequest {
            dns_domain: None,
            dns_resolvers: None,
            dns_duplicate: None,
            dns_balance: None,
            dns_base64: None,
            name: "t".into(),
            entry: entry.into(),
            exit: exit.into(),
            mode: "reverse".into(),
            transport: "tcpmux".into(),
            profile: None,
            listen: "0.0.0.0:3080".into(),
            dial: "1.2.3.4:3080".into(),
            fallbacks: Vec::new(),
            pool: None,
            ws_path: None,
            ws_mode: None,
            ws_host: None,
            shadowtls_handshake: None,
            multi: None,
            tls_sni: None,
            mux: None,
            tls_cert: None,
            tls_key: None,
            tls_host: None,
            encryption: None,
            quic_obfs: false,
            max_conns_per_ip: None,
            udp_max_flows: None,
            proxy_protocol: None,
            forwards: Vec::new(),
            rotate: false,
            network: None,
            spoof: None,
            ..Default::default()
        };
        let now = [side("a", "entry"), side("b", "exit")];
        let (left, moved) = moves(&now, &to("a", "b"));
        assert!(left.is_empty() && !moved, "the same servers");
        let (left, moved) = moves(&now, &to("a", "c"));
        assert!(moved);
        assert_eq!(left.len(), 1);
        assert_eq!((left[0].0.as_str(), left[0].1.role.as_str()), ("b", "exit"));
        let (left, moved) = moves(&now, &to("b", "a"));
        assert!(
            left.is_empty() && moved,
            "a swap leaves no server, but is a move"
        );
        let (left, moved) = moves(&now, &to("c", "d"));
        assert!(moved && left.len() == 2, "both sides move");
        // a tunnel the panel sees on one side only (the other is not known now)
        let (left, moved) = moves(&now[..1], &to("a", "b"));
        assert!(left.is_empty() && moved);
    }

    #[test]
    fn versions_are_compared_by_their_numbers() {
        let min = (1, 5, 0);
        assert!(version_at_least("1.5.0", min) && version_at_least("v1.10.2", min));
        assert!(version_at_least("2.0.0-rc1", min) && version_at_least("1.5.0-dev", min));
        assert!(!version_at_least("1.4.0", min) && !version_at_least("1.4.99", min));
        assert!(!version_at_least("", min) && !version_at_least("unknown", min));
    }

    #[test]
    fn a_cipher_must_be_one_the_core_knows_and_not_on_quic() {
        let req = |transport: &str, enc: Option<&str>| PairRequest {
            dns_domain: None,
            dns_resolvers: None,
            dns_duplicate: None,
            dns_balance: None,
            dns_base64: None,
            name: "t".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "reverse".into(),
            transport: transport.into(),
            profile: None,
            listen: "0.0.0.0:3080".into(),
            dial: "1.2.3.4:3080".into(),
            fallbacks: Vec::new(),
            pool: None,
            ws_path: None,
            ws_mode: None,
            ws_host: None,
            shadowtls_handshake: None,
            multi: None,
            tls_sni: None,
            mux: None,
            tls_cert: None,
            tls_key: None,
            tls_host: None,
            encryption: enc.map(str::to_owned),
            quic_obfs: false,
            max_conns_per_ip: None,
            udp_max_flows: None,
            proxy_protocol: None,
            forwards: Vec::new(),
            rotate: false,
            network: None,
            spoof: None,
            ..Default::default()
        };
        for ok in ["auto", "aes-256-gcm", "chacha20-poly1305", "none"] {
            assert!(req("tcpmux", Some(ok)).validate().is_ok(), "{ok}");
        }
        assert!(req("tcpmux", None).validate().is_ok());
        assert_eq!(
            req("tcpmux", Some("rot13"))
                .validate()
                .unwrap_err()
                .to_string(),
            "bad_encryption"
        );
        // QUIC has no cipher of its own to choose, and auto is always fine.
        assert_eq!(
            req("quic", Some("none"))
                .validate()
                .unwrap_err()
                .to_string(),
            "encryption_quic"
        );
        assert!(req("quic", Some("auto")).validate().is_ok());
        // `auto` is not written: the side stays on the default.
        assert_eq!(
            req("tcpmux", Some("auto")).specs(None, None).0.encryption,
            None
        );
        assert_eq!(
            req("tcpmux", Some("none"))
                .specs(None, None)
                .1
                .encryption
                .as_deref(),
            Some("none")
        );
    }

    #[test]
    fn a_multi_tunnel_checks_its_transports_and_pins_its_wss_member() {
        let req = |members: &[&str]| PairRequest {
            name: "m".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "direct".into(),
            transport: "multi".into(),
            listen: "0.0.0.0:443".into(),
            dial: "203.0.113.5:443".into(),
            ws_path: Some("/p".into()),
            multi: Some(members.iter().map(|m| (*m).to_owned()).collect()),
            ..Default::default()
        };
        assert!(req(&["xhttp", "tcp", "wss"]).validate().is_ok());
        for (members, code) in [
            (&["ws"][..], "multi_count"),
            (&["tcp", "tcpmux"][..], "multi_twice"),
            (&["ws", "paqet"][..], "multi_bad_transport"),
            (&["ws", "auto"][..], "multi_bad_transport"),
        ] {
            let err = req(members).validate().unwrap_err().to_string();
            assert_eq!(err, code, "{members:?}");
        }
        // The wss member: the dialing side pins the listener's certificate, the listening
        // side serves one; [tunnel.ws] is written because a member reads it.
        let pin = "ab".repeat(32);
        let (entry, exit) = req(&["xhttp", "wss"]).specs(None, Some(&pin));
        assert_eq!(entry.tls_pin.as_deref(), Some(pin.as_str()));
        assert_eq!(exit.tls_pin, None);
        assert_eq!(entry.multi, Some(vec!["xhttp".into(), "wss".into()]));
        assert_eq!(entry.ws_path.as_deref(), Some("/p"));
        // No ws member: no [tunnel.ws], which the core would refuse.
        let (entry, _) = req(&["xhttp", "tcp"]).specs(None, None);
        assert_eq!(entry.ws_path, None);
        assert_eq!(entry.tls_pin, None);
    }

    #[test]
    fn a_dns_tunnel_through_resolvers_gives_each_side_its_part() {
        let req =
            |mode: &str, listen: &str, domain: Option<&str>, resolvers: &[&str]| PairRequest {
                name: "d".into(),
                entry: "a".into(),
                exit: "b".into(),
                mode: mode.into(),
                transport: "dns".into(),
                listen: listen.into(),
                dial: "203.0.113.5:53".into(),
                dns_domain: domain.map(str::to_owned),
                dns_resolvers: Some(resolvers.iter().map(|r| (*r).to_owned()).collect()),
                dns_duplicate: Some(2),
                ..Default::default()
            };
        // Direct: the entry (inside) dials through the resolvers, the exit answers as the
        // domain's server.
        let r = req(
            "direct",
            "0.0.0.0:53",
            Some("T.Example.com."),
            &["8.8.8.8", "1.1.1.1:53", "10.9.0.0/30"],
        );
        r.validate().unwrap();
        let (entry, exit) = r.specs(None, None);
        let e = entry.dns.unwrap();
        assert_eq!(e.domain, "t.example.com");
        assert_eq!(e.resolvers, ["8.8.8.8", "1.1.1.1:53", "10.9.0.0/30"]);
        assert_eq!(e.duplicate, Some(2));
        assert!(e.balance.is_none() && !e.base64);
        let x = exit.dns.clone().unwrap();
        assert!(x.resolvers.is_empty() && x.duplicate.is_none());
        // Several domains, a strategy and base64: the dialing side's, written and read back.
        let mut r2 = req(
            "direct",
            "0.0.0.0:53",
            Some("t.example.com, U.example.net"),
            &["8.8.8.8"],
        );
        r2.dns_balance = Some("least-loss".into());
        r2.dns_base64 = Some(true);
        r2.validate().unwrap();
        let (entry, exit) = r2.specs(None, None);
        let e = entry.dns.clone().unwrap();
        assert_eq!(e.domains(), ["t.example.com", "u.example.net"]);
        assert_eq!((e.balance.as_deref(), e.base64), (Some("least-loss"), true));
        assert!(exit.dns.as_ref().unwrap().balance.is_none());
        let written = crate::manage::render(&entry, &"a".repeat(48), None).unwrap();
        assert!(
            written.contains("balance = \"least-loss\"") && written.contains("base64 = true"),
            "{written}"
        );
        assert!(
            written.contains("domain = [") && written.contains("\"u.example.net\""),
            "{written}"
        );
        r2.dns_balance = Some("fastest".into());
        assert_eq!(r2.validate().unwrap_err().to_string(), "bad_dns_balance");
        let written = crate::manage::render(&exit, &"a".repeat(48), None).unwrap();
        assert!(
            written.contains("[tunnel.dns]") && written.contains("t.example.com"),
            "{written}"
        );
        // Without a domain: the direct dns, no table.
        let (entry, _) = req("direct", "0.0.0.0:53", None, &[]).specs(None, None);
        assert!(entry.dns.is_none());
        let code = |r: PairRequest| r.validate().unwrap_err().to_string();
        assert_eq!(
            code(req(
                "direct",
                "0.0.0.0:53",
                Some("bad_domain.com"),
                &["8.8.8.8"]
            )),
            "bad_dns_domain"
        );
        assert_eq!(
            code(req("direct", "0.0.0.0:53", Some("t.example.com"), &[])),
            "dns_needs_resolvers"
        );
        assert_eq!(
            code(req(
                "direct",
                "0.0.0.0:53",
                Some("t.example.com"),
                &["dns.google"]
            )),
            "bad_dns_resolver"
        );
        assert_eq!(
            code(req(
                "direct",
                "0.0.0.0:5353",
                Some("t.example.com"),
                &["8.8.8.8"]
            )),
            "dns_port_53"
        );
        // An agent before 1.2.5 cannot run it.
        let r = req("direct", "0.0.0.0:53", Some("t.example.com"), &["8.8.8.8"]);
        assert!(r
            .require_version("x", "1.2.4")
            .unwrap_err()
            .to_string()
            .starts_with("old_agent_dns_resolvers"));
        r.require_version("x", "1.2.5").unwrap();
    }

    #[test]
    fn a_shadowtls_tunnel_left_without_a_site_borrows_the_default_one() {
        let req = |transport: &str, site: Option<&str>| PairRequest {
            name: "s".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "reverse".into(),
            transport: transport.into(),
            listen: "0.0.0.0:443".into(),
            dial: "203.0.113.5:443".into(),
            shadowtls_handshake: site.map(str::to_owned),
            multi: (transport == "multi").then(|| vec!["tcp".into(), "shadowtls".into()]),
            ..Default::default()
        };
        // Both sides get [tunnel.shadowtls], which the core refuses to run without.
        for site in [None, Some(""), Some("  ")] {
            let (entry, exit) = req("shadowtls", site).specs(None, None);
            assert_eq!(
                entry.shadowtls_handshake.as_deref(),
                Some(SHADOWTLS_HANDSHAKE)
            );
            assert_eq!(
                exit.shadowtls_handshake.as_deref(),
                Some(SHADOWTLS_HANDSHAKE)
            );
        }
        let (entry, _) = req("shadowtls", Some(" www.example.com:443 ")).specs(None, None);
        assert_eq!(
            entry.shadowtls_handshake.as_deref(),
            Some("www.example.com:443")
        );
        let (entry, _) = req("multi", None).specs(None, None);
        assert_eq!(
            entry.shadowtls_handshake.as_deref(),
            Some(SHADOWTLS_HANDSHAKE)
        );
        // Any other transport writes none.
        let (entry, _) = req("xhttp", Some("www.example.com:443")).specs(None, None);
        assert_eq!(entry.shadowtls_handshake, None);
    }

    #[test]
    fn sealed_quic_is_for_quic_only_and_needs_a_new_agent() {
        let req = |transport: &str, obfs: bool| PairRequest {
            dns_domain: None,
            dns_resolvers: None,
            dns_duplicate: None,
            dns_balance: None,
            dns_base64: None,
            name: "t".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "reverse".into(),
            transport: transport.into(),
            profile: None,
            listen: "0.0.0.0:3080".into(),
            dial: "1.2.3.4:3080".into(),
            fallbacks: Vec::new(),
            pool: None,
            ws_path: None,
            ws_mode: None,
            ws_host: None,
            shadowtls_handshake: None,
            multi: None,
            tls_sni: None,
            mux: None,
            encryption: None,
            quic_obfs: obfs,
            max_conns_per_ip: None,
            udp_max_flows: None,
            proxy_protocol: None,
            tls_cert: None,
            tls_key: None,
            tls_host: None,
            forwards: Vec::new(),
            rotate: false,
            network: None,
            spoof: None,
            ..Default::default()
        };
        // Both sides get it over quic, and nobody over another transport.
        let (entry, exit) = req("quic", true).specs(None, None);
        assert!(entry.quic_obfs && exit.quic_obfs);
        let (entry, exit) = req("tcpmux", true).specs(None, None);
        assert!(!entry.quic_obfs && !exit.quic_obfs);
        let (entry, _) = req("quic", false).specs(None, None);
        assert!(!entry.quic_obfs);
        assert!(req("quic", true).validate().is_ok());
        // Before 1.7 an agent does not know the field, and 1.7 and later do.
        assert!(!version_at_least("1.6.0", (1, 7, 0)));
        assert!(version_at_least("1.7.0", (1, 7, 0)));
        assert!(version_at_least("v1.8.2", (1, 7, 0)));
    }

    #[test]
    fn the_per_address_limit_goes_to_the_entry_side_and_needs_2_4() {
        let req = |limit: Option<u32>, max_streams: Option<u32>| PairRequest {
            dns_domain: None,
            dns_resolvers: None,
            dns_duplicate: None,
            dns_balance: None,
            dns_base64: None,
            name: "t".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "reverse".into(),
            transport: "tcpmux".into(),
            profile: None,
            listen: "0.0.0.0:3080".into(),
            dial: "1.2.3.4:3080".into(),
            fallbacks: Vec::new(),
            pool: None,
            ws_path: None,
            ws_mode: None,
            ws_host: None,
            shadowtls_handshake: None,
            multi: None,
            tls_sni: None,
            mux: max_streams.map(|v| crate::wire::MuxSpec {
                max_streams: Some(v),
                ..Default::default()
            }),
            encryption: None,
            quic_obfs: false,
            max_conns_per_ip: limit,
            udp_max_flows: None,
            proxy_protocol: None,
            tls_cert: None,
            tls_key: None,
            tls_host: None,
            forwards: Vec::new(),
            rotate: false,
            network: None,
            spoof: None,
            ..Default::default()
        };
        let (entry, exit) = req(Some(300), None).specs(None, None);
        assert_eq!(
            (entry.max_conns_per_ip, exit.max_conns_per_ip),
            (Some(300), None)
        );
        // 0 is no limit: nothing is written, and nothing new is needed.
        let (entry, _) = req(Some(0), None).specs(None, None);
        assert_eq!(entry.max_conns_per_ip, None);
        assert_eq!(req(Some(0), None).needs_2_4(), (false, false));
        // Which side must run 2.4: the entry for the limit, both for many streams.
        assert_eq!(req(Some(300), None).needs_2_4(), (true, false));
        assert_eq!(req(None, Some(4096)).needs_2_4(), (false, false));
        assert_eq!(req(None, Some(8192)).needs_2_4(), (true, true));
        // A beta of 2.4 is 2.4.
        assert!(version_at_least("2.4.0-beta.1", (2, 4, 0)));
        assert!(!version_at_least("2.3.0", (2, 4, 0)));
    }

    #[test]
    fn the_udp_flow_limit_goes_to_the_entry_side_and_needs_the_release_that_writes_it() {
        let req = |flows: Option<u32>| PairRequest {
            dns_domain: None,
            dns_resolvers: None,
            dns_duplicate: None,
            dns_balance: None,
            dns_base64: None,
            name: "t".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "reverse".into(),
            transport: "wss".into(),
            profile: None,
            listen: "0.0.0.0:3080".into(),
            dial: "1.2.3.4:3080".into(),
            fallbacks: Vec::new(),
            pool: None,
            ws_path: None,
            ws_mode: None,
            ws_host: None,
            shadowtls_handshake: None,
            multi: None,
            tls_sni: None,
            mux: None,
            encryption: None,
            quic_obfs: false,
            max_conns_per_ip: None,
            udp_max_flows: flows,
            proxy_protocol: None,
            tls_cert: None,
            tls_key: None,
            tls_host: None,
            forwards: Vec::new(),
            rotate: false,
            network: None,
            spoof: None,
            ..Default::default()
        };
        let (entry, exit) = req(Some(8192)).specs(None, None);
        assert_eq!(
            (entry.udp_max_flows, exit.udp_max_flows),
            (Some(8192), None)
        );
        // Left out or 0: nothing is written, and any version will do.
        for none in [None, Some(0)] {
            let (entry, _) = req(none).specs(None, None);
            assert_eq!(entry.udp_max_flows, None);
            assert!(req(none).require_version("a", "2.3.0").is_ok());
        }
        // The entry side must know the field: 2.6.0-beta.3 does not, beta.4 and 2.6.0 do.
        let why = |v: &str| {
            req(Some(4096))
                .require_version("a", v)
                .err()
                .map(|e| e.to_string())
        };
        assert_eq!(
            why("1.0.0-beta.3").as_deref(),
            Some("old_agent_udp:a:1.0.0-beta.3")
        );
        assert_eq!(why("0.9.1").as_deref(), Some("old_agent_udp:a:0.9.1"));
        assert_eq!(why("nonsense").as_deref(), Some("old_agent_udp:a:nonsense"));
        for ok in ["1.0.0", "1.0.1", "1.1.0", "2.7.1"] {
            assert_eq!(why(ok), None, "{ok}");
        }
        // The exit side writes nothing of it: an old one is fine.
        assert!(req(Some(4096)).require_version("b", "0.9.1").is_ok());
        // A wss certificate of the admin's own needs 2.7.0-beta.1 on the listening side
        // (reverse: the entry, "a"); the manager's Let's Encrypt files do not.
        let with_cert = |cert: &str| {
            let mut r = req(None);
            r.tls_cert = Some(cert.into());
            r.tls_key = Some(cert.replace(".crt", ".key").replace("fullchain", "privkey"));
            r
        };
        let own = with_cert("/etc/ssl/wormhole/tun.crt");
        assert_eq!(
            own.require_version("a", "0.9.1").unwrap_err().to_string(),
            "old_agent_cert:a:0.9.1"
        );
        assert!(own.require_version("a", "1.0.0").is_ok());
        assert!(own.require_version("b", "0.9.1").is_ok());
        let le = with_cert("/etc/letsencrypt/live/wormhole-panel-t-example-com/fullchain.pem");
        assert!(le.require_version("a", "0.9.1").is_ok());
        // The core takes 1 to 65536.
        assert!(req(Some(65536)).validate().is_ok());
        assert_eq!(
            req(Some(70000)).validate().unwrap_err().to_string(),
            "bad_udp_flows"
        );
    }

    #[test]
    fn the_proxy_header_goes_to_the_entry_side_and_needs_2_5_on_both() {
        let req = |proxy: Option<&str>| PairRequest {
            dns_domain: None,
            dns_resolvers: None,
            dns_duplicate: None,
            dns_balance: None,
            dns_base64: None,
            name: "t".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "reverse".into(),
            transport: "tcpmux".into(),
            profile: None,
            listen: "0.0.0.0:3080".into(),
            dial: "1.2.3.4:3080".into(),
            fallbacks: Vec::new(),
            pool: None,
            ws_path: None,
            ws_mode: None,
            ws_host: None,
            shadowtls_handshake: None,
            multi: None,
            tls_sni: None,
            mux: None,
            encryption: None,
            quic_obfs: false,
            max_conns_per_ip: None,
            udp_max_flows: None,
            proxy_protocol: proxy.map(str::to_owned),
            tls_cert: None,
            tls_key: None,
            tls_host: None,
            forwards: Vec::new(),
            rotate: false,
            network: None,
            spoof: None,
            ..Default::default()
        };
        let (entry, exit) = req(Some("v1")).specs(None, None);
        assert_eq!(
            (entry.proxy_protocol.as_deref(), exit.proxy_protocol),
            (Some("v1"), None)
        );
        // `off`, or left out: nothing is written, and any version will do.
        for off in [None, Some("off")] {
            let (entry, _) = req(off).specs(None, None);
            assert_eq!(entry.proxy_protocol, None);
            for server in ["a", "b"] {
                assert!(req(off).require_version(server, "2.3.0").is_ok());
            }
        }
        // Both sides must run 2.5: a beta of 2.4 does not know it.
        for server in ["a", "b"] {
            for old in ["0.9.0", "0.9.9-beta.1", "0.5.0"] {
                let err = req(Some("v2")).require_version(server, old).unwrap_err();
                assert_eq!(err.to_string(), format!("old_agent_proxy:{server}:{old}"));
            }
            for new in ["1.0.0", "1.0.0-beta.1", "v3.0.0"] {
                assert!(
                    req(Some("v2")).require_version(server, new).is_ok(),
                    "{new}"
                );
            }
        }
        assert!(req(Some("v2")).validate().is_ok());
        assert_eq!(
            req(Some("v3")).validate().unwrap_err().to_string(),
            "bad_proxy_protocol"
        );
    }

    #[test]
    fn auto_and_mux_settings_need_new_servers() {
        let req = |transport: &str, mux: Option<crate::wire::MuxSpec>| PairRequest {
            dns_domain: None,
            dns_resolvers: None,
            dns_duplicate: None,
            dns_balance: None,
            dns_base64: None,
            name: "t".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "reverse".into(),
            transport: transport.into(),
            profile: None,
            listen: "0.0.0.0:3080".into(),
            dial: "1.2.3.4:3080".into(),
            fallbacks: Vec::new(),
            pool: None,
            ws_path: None,
            ws_mode: None,
            ws_host: None,
            shadowtls_handshake: None,
            multi: None,
            tls_sni: None,
            mux,
            quic_obfs: false,
            max_conns_per_ip: None,
            udp_max_flows: None,
            proxy_protocol: None,
            tls_cert: None,
            tls_key: None,
            tls_host: None,
            encryption: None,
            forwards: Vec::new(),
            rotate: false,
            network: None,
            spoof: None,
            ..Default::default()
        };
        assert!(req("auto", None).needs_new_servers());
        // The transports of an auto tunnel: both sides get them, and both must know them.
        let mut smart = req("auto", None);
        smart.auto_transports = vec!["tcpmux".into(), "quic".into()];
        let (entry, exit) = smart.specs(None, None);
        assert_eq!(entry.auto_transports, smart.auto_transports);
        assert_eq!(exit.auto_transports, smart.auto_transports);
        assert!(smart.validate().is_ok());
        for id in ["a", "b"] {
            assert!(smart.require_version(id, "1.5.0").is_ok());
            assert_eq!(
                smart.require_version(id, "1.4.0").unwrap_err().to_string(),
                format!("old_agent_smart:{id}:1.4.0")
            );
        }
        for bad in ["paqet", "tcpmux", "x"] {
            let mut r = smart.clone();
            r.auto_transports.push(bad.into());
            assert_eq!(r.validate().unwrap_err().to_string(), "bad_smart", "{bad}");
        }
        // Another transport has none, and any version will do.
        smart.transport = "kcp".into();
        assert!(smart.specs(None, None).0.auto_transports.is_empty());
        assert!(smart.require_version("a", "1.4.0").is_ok());
        let tuned = crate::wire::MuxSpec {
            connections: Some(4),
            ..Default::default()
        };
        assert!(req("tcpmux", Some(tuned)).needs_new_servers());
        assert!(!req("tcpmux", Some(Default::default())).needs_new_servers());
        assert!(!req("kcp", None).needs_new_servers());

        // Every transport at once: auto only, and 1.0.0 on both servers.
        let spread = || {
            Some(crate::wire::MuxSpec {
                spread: Some(true),
                ..Default::default()
            })
        };
        let auto = req("auto", spread());
        assert!(auto.validate().is_ok());
        for server in ["a", "b"] {
            let err = auto.require_version(server, "0.9.9").unwrap_err();
            assert!(err.to_string().starts_with("old_agent_spread:"), "{err}");
            assert!(auto.require_version(server, SPREAD_SINCE).is_ok());
        }
        assert!(req("auto", None).require_version("a", "2.8.2").is_ok());
        let err = req("tcpmux", spread()).validate().unwrap_err();
        assert_eq!(err.to_string(), "spread_auto_only");
    }

    /// The `BadCertificate` of a wss tunnel with a Let's Encrypt certificate: the dialing
    /// side checked it against another name than the one it was issued for.
    #[test]
    fn a_real_certificate_is_checked_against_the_name_it_was_issued_for() {
        let req = |sni: Option<&str>, ws_host: Option<&str>, real: bool| PairRequest {
            dns_domain: None,
            dns_resolvers: None,
            dns_duplicate: None,
            dns_balance: None,
            dns_base64: None,
            name: "t".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "reverse".into(),
            transport: "wss".into(),
            profile: None,
            listen: "0.0.0.0:3080".into(),
            // A private (GRE) address, or another address of the server.
            dial: "10.77.0.2:3080".into(),
            fallbacks: Vec::new(),
            pool: None,
            ws_path: Some("/".into()),
            ws_mode: None,
            ws_host: ws_host.map(str::to_owned),
            shadowtls_handshake: None,
            multi: None,
            tls_sni: sni.map(str::to_owned),
            mux: None,
            encryption: None,
            quic_obfs: false,
            max_conns_per_ip: None,
            udp_max_flows: None,
            proxy_protocol: None,
            tls_cert: real
                .then(|| "/etc/letsencrypt/live/wormhole-panel-t-example-com/fullchain.pem".into()),
            tls_key: real
                .then(|| "/etc/letsencrypt/live/wormhole-panel-t-example-com/privkey.pem".into()),
            tls_host: real.then(|| "T.example.com".into()),
            forwards: Vec::new(),
            rotate: false,
            network: None,
            spoof: None,
            ..Default::default()
        };
        // Reverse: the entry listens, the exit dials.
        let dialer = |r: PairRequest| r.specs(None, None).1;
        for (sni, host) in [
            (None, None),
            (Some("www.google.com"), None),
            (None, Some("cdn.example.net")),
        ] {
            let d = dialer(req(sni, host, true));
            assert_eq!(
                d.tls_sni.as_deref(),
                Some("t.example.com"),
                "{sni:?} {host:?}"
            );
            assert_eq!(d.tls_pin, None, "a real certificate is not pinned");
        }
        // Self-signed: the name typed (if any) is what it sends, and the pin is what counts.
        assert_eq!(
            dialer(req(Some("www.google.com"), None, false))
                .tls_sni
                .as_deref(),
            Some("www.google.com")
        );
        assert_eq!(dialer(req(None, None, false)).tls_sni, None);
        // The listening side never gets a server name.
        assert_eq!(req(None, None, true).specs(None, None).0.tls_sni, None);
        // The name must be one a certificate can be for.
        let mut bad = req(None, None, true);
        bad.tls_host = Some("not a host".into());
        assert_eq!(bad.validate().unwrap_err().to_string(), "bad_tls_host");
        assert!(req(None, None, true).validate().is_ok());
    }

    #[test]
    fn paqet_needs_2_8_0_beta_1_on_both_servers() {
        let req = PairRequest {
            transport: "paqet".into(),
            ..Default::default()
        };
        for server in ["a", "b"] {
            for old in ["0.9.1", "1.0.0-beta.0", "1.0.0-alpha.9", "nonsense", ""] {
                assert_eq!(
                    req.require_version(server, old).unwrap_err().to_string(),
                    format!("old_agent_paqet:{server}:{old}")
                );
            }
            for new in ["1.0.0", "1.0.1", "1.1.0", "v2.9.0"] {
                assert!(req.require_version(server, new).is_ok(), "{new}");
            }
        }
        // Only paqet asks for it.
        let tcp = PairRequest {
            transport: "tcpmux".into(),
            ..Default::default()
        };
        assert!(tcp.require_version("a", "2.7.1").is_ok());
    }

    fn a_kcp_tuning() -> KcpSpec {
        KcpSpec {
            mode: Some("manual".into()),
            nodelay: Some(true),
            interval_ms: Some(20),
            resend: Some(2),
            no_congestion: Some(false),
            send_window: Some(1024),
            recv_window: Some(2048),
            mtu: Some(1350),
            fec_data: Some(10),
            fec_parity: Some(3),
            datagrams: Some(false),
        }
    }

    #[test]
    fn paqet_kcp_tuning_goes_to_both_sides_and_is_validated() {
        let req = PairRequest {
            transport: "paqet".into(),
            ..Default::default()
        };
        let kcp = a_kcp_tuning();
        validate_kcp("paqet", Some(&kcp)).unwrap();
        let (entry, exit) = req.specs_with_kcp(None, None, Some(&kcp));
        assert_eq!(entry.kcp, Some(kcp.clone()));
        assert_eq!(exit.kcp, Some(kcp.clone()));
        // An empty table is the profile's values, and writes nothing at all.
        assert_eq!(
            req.specs_with_kcp(None, None, Some(&KcpSpec::default()))
                .0
                .kcp,
            None
        );
        // It is Paqet's own table: another transport never gets it.
        assert_eq!(
            validate_kcp("tcpmux", Some(&kcp)).unwrap_err().to_string(),
            "kcp_paqet_only"
        );
        let pin = "ab".repeat(32);
        assert!(req
            .specs_with_kcp(None, Some(pin.as_str()), Some(&kcp))
            .0
            .kcp
            .is_some());
        let mut tcp = req.clone();
        tcp.transport = "tcpmux".into();
        let (left, right) = tcp.specs_with_kcp(None, None, Some(&kcp));
        assert!(left.kcp.is_none() && right.kcp.is_none());

        // The timing only belongs to manual mode.
        let mut auto = kcp.clone();
        auto.mode = Some("fast2".into());
        assert_eq!(
            validate_kcp("paqet", Some(&auto)).unwrap_err().to_string(),
            "bad_kcp_timing"
        );
        // The core's KCP ranges.
        for (mut bad, code) in [
            (
                KcpSpec {
                    interval_ms: Some(5),
                    ..kcp.clone()
                },
                "bad_kcp_interval",
            ),
            (
                KcpSpec {
                    resend: Some(11),
                    ..kcp.clone()
                },
                "bad_kcp_resend",
            ),
            (
                KcpSpec {
                    send_window: Some(8),
                    ..kcp.clone()
                },
                "bad_kcp_window",
            ),
            (
                KcpSpec {
                    recv_window: Some(64),
                    ..kcp.clone()
                },
                "bad_kcp_window",
            ),
            (
                KcpSpec {
                    mtu: Some(1500),
                    ..kcp.clone()
                },
                "bad_kcp_mtu",
            ),
            (
                KcpSpec {
                    fec_data: Some(65),
                    ..kcp.clone()
                },
                "bad_kcp_fec",
            ),
            (
                KcpSpec {
                    fec_parity: Some(0),
                    ..kcp.clone()
                },
                "bad_kcp_fec",
            ),
        ] {
            bad.mode = Some("manual".into());
            assert_eq!(
                validate_kcp("paqet", Some(&bad)).unwrap_err().to_string(),
                code
            );
        }
        // With FEC the packet has to leave room for the parity one.
        let mut too_big = kcp.clone();
        too_big.mtu = Some(1430);
        assert_eq!(
            validate_kcp("paqet", Some(&too_big))
                .unwrap_err()
                .to_string(),
            "bad_kcp_mtu_fec"
        );
        // FEC off is both zero, and allows the largest MTU.
        let off = KcpSpec {
            fec_data: Some(0),
            fec_parity: Some(0),
            mtu: Some(1430),
            ..kcp.clone()
        };
        validate_kcp("paqet", Some(&off)).unwrap();
    }

    #[test]
    fn the_api_reads_paqet_kcp_from_the_same_flat_body() {
        let json = r#"{
            "name":"p","entry":"a","exit":"b","mode":"reverse",
            "transport":"paqet","listen":"0.0.0.0:44300","dial":"203.0.113.5:44300",
            "kcp":{"mode":"manual","interval_ms":30,"send_window":2048}
        }"#;
        let body: PairRequestWithKcp = serde_json::from_str(json).unwrap();
        assert_eq!(body.request.transport, "paqet");
        let (req, kcp) = body.parts();
        let (entry, exit) = req.specs_with_kcp(None, None, kcp);
        assert_eq!(entry.kcp.as_ref().and_then(|k| k.interval_ms), Some(30));
        assert_eq!(exit.kcp.as_ref().and_then(|k| k.send_window), Some(2048));
        // No kcp in the body: the old flat request still reads, with no table.
        let old: PairRequestWithKcp = serde_json::from_str(
            r#"{"name":"p","entry":"a","exit":"b","mode":"reverse",
                "transport":"tcpmux","listen":"0.0.0.0:3080","dial":"203.0.113.5:3080"}"#,
        )
        .unwrap();
        assert_eq!(old.kcp, None);
    }

    #[test]
    fn ws_mode_goes_only_where_it_means_something_and_needs_1_1() {
        let req = |transport: &str, mode: Option<&str>| PairRequest {
            name: "t".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "reverse".into(),
            transport: transport.into(),
            listen: "0.0.0.0:443".into(),
            dial: "1.2.3.4:443".into(),
            ws_mode: mode.map(str::to_owned),
            ..Default::default()
        };
        assert_eq!(
            req("ws", Some("httpupgrade")).ws_mode_field().as_deref(),
            Some("httpupgrade")
        );
        assert_eq!(
            req("wss", Some("tls")).ws_mode_field().as_deref(),
            Some("tls")
        );
        assert!(req("wss", Some("websocket")).ws_mode_field().is_none());
        assert!(req("ws", Some("tls")).ws_mode_field().is_none());
        assert!(req("tcpmux", Some("httpupgrade")).ws_mode_field().is_none());
        assert!(req("ws", Some("tls")).validate().is_err());
        assert!(req("ws", Some("grpc")).validate().is_err());
        let up = req("wss", Some("httpupgrade"));
        assert!(up.require_version("a", "1.0.0").is_err());
        assert!(up.require_version("a", WS_MODE_SINCE).is_ok());
        assert!(req("wss", None).require_version("a", "1.0.0").is_ok());
        let (entry, exit) = up.specs_with_kcp(None, None, None);
        assert_eq!(entry.ws_mode.as_deref(), Some("httpupgrade"));
        assert_eq!(exit.ws_mode.as_deref(), Some("httpupgrade"));
    }

    #[test]
    fn the_other_addresses_go_to_the_dialing_side() {
        let req = |transport: &str, listen: &str, others: &[&str]| PairRequest {
            name: "t".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "reverse".into(),
            transport: transport.into(),
            listen: listen.into(),
            dial: "1.2.3.4:3080".into(),
            fallbacks: others.iter().map(|a| (*a).to_owned()).collect(),
            ..Default::default()
        };
        let v4 = ["5.6.7.8:3080", "10.77.0.1:3080"];
        let r = req("auto", "0.0.0.0:3080", &v4);
        r.validate().unwrap();
        // Reverse: the exit dials.
        let (entry, exit) = r.specs(None, None);
        assert!(entry.fallback_remotes.is_empty());
        assert_eq!(exit.fallback_remotes, v4);
        // Only the side that dials must be new.
        assert!(r.require_version("a", "1.2.5").is_ok());
        assert!(r.require_version("b", "1.3.0").is_ok());
        assert_eq!(
            r.require_version("b", "1.2.5").unwrap_err().to_string(),
            "old_agent_paths:b:1.2.5"
        );
        // The other transports with mux take them from 1.5.0.
        for transport in [
            "tcpmux",
            "ws",
            "wss",
            "quic",
            "kcp",
            "paqet",
            "icmp",
            "dns",
            "grpc",
            "xhttp",
            "shadowtls",
        ] {
            let r = req(transport, "0.0.0.0:3080", &v4);
            r.validate().unwrap();
            assert_eq!(r.specs(None, None).1.fallback_remotes, v4, "{transport}");
            assert!(r.require_version("a", "1.4.0").is_ok(), "{transport}");
            assert!(r.require_version("b", "1.5.0").is_ok(), "{transport}");
            assert_eq!(
                r.require_version("b", "1.4.0").unwrap_err().to_string(),
                "old_agent_backup:b:1.4.0"
            );
        }
        // A tunnel without mux (or multi/spoof) has one address and needs nothing new.
        let mut no_mux = req("kcp", "0.0.0.0:3080", &v4);
        no_mux.mux = Some(crate::wire::MuxSpec {
            enabled: Some(false),
            ..Default::default()
        });
        for r in [req("tcp", "0.0.0.0:3080", &v4), no_mux] {
            assert!(r.specs(None, None).1.fallback_remotes.is_empty());
            assert!(r.require_version("b", "1.4.0").is_ok());
        }

        let why = |listen: &str, others: &[&str]| {
            req("auto", listen, others)
                .validate()
                .err()
                .map(|e| e.to_string())
        };
        let bad = Some("bad_paths");
        assert_eq!(why("0.0.0.0:3080", &["1.2.3.4:3080"]).as_deref(), bad);
        assert_eq!(why("0.0.0.0:3080", &["5.6.7.8"]).as_deref(), bad);
        assert_eq!(
            why("0.0.0.0:3080", &["a:1", "b:1", "c:1", "d:1"]).as_deref(),
            bad
        );
        // IPv6 answers only where the accepting side listens on it, and a private address
        // alone is no place to be reached at a second one.
        let listen = Some("bad_paths_listen");
        let v6 = ["[2001:db8::1]:3080"];
        assert_eq!(why("0.0.0.0:3080", &v6).as_deref(), listen);
        assert_eq!(why("[::]:3080", &v6), None);
        assert_eq!(why("10.77.0.1:3080", &v4).as_deref(), listen);
    }

    #[test]
    fn socket_options_go_to_their_own_side_and_need_the_release_that_writes_them() {
        let req: PairRequest = serde_json::from_str(
            r#"{"name":"t","entry":"a","exit":"b","mode":"reverse","transport":"tcpmux",
                "listen":"0.0.0.0:3080","dial":"192.0.2.1:3080",
                "entry_sockopt":{"mss":1360,"interface":"eth1"},"exit_sockopt":{}}"#,
        )
        .unwrap();
        req.validate().unwrap();
        let (entry, exit) = req.specs(None, None);
        assert_eq!(entry.sockopt.unwrap().interface.as_deref(), Some("eth1"));
        assert_eq!(exit.sockopt, None, "an empty table is none");
        // Only the side that has them must know them.
        let why = |v: &str| req.require_version("a", v).err().map(|e| e.to_string());
        assert_eq!(why("1.4.0").as_deref(), Some("old_agent_sockopt:a:1.4.0"));
        assert_eq!(why("1.5.0-beta.1"), None);
        assert_eq!(why("1.5.0"), None);
        assert!(req.require_version("b", "1.4.0").is_ok());
        // Another transport gets none of it, wherever it runs.
        let kcp = PairRequest {
            transport: "kcp".into(),
            ..req.clone()
        };
        assert_eq!(kcp.specs(None, None).0.sockopt, None);
        assert!(kcp.require_version("a", "1.4.0").is_ok());
        let mut bad = req.clone();
        bad.entry_sockopt.as_mut().unwrap().mss = Some(10);
        assert_eq!(bad.validate().unwrap_err().to_string(), "bad_sockopt");
    }

    #[test]
    fn separate_and_direct_download_build_specs_and_check_versions() {
        let req = PairRequest {
            name: "split".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "direct".into(),
            transport: "xhttp".into(),
            listen: "0.0.0.0:80".into(),
            dial: "cdn.example.com:80".into(),
            separate_download: true,
            download_dial: Some("198.51.100.7:3080".into()),
            download_listen: Some("0.0.0.0:3080".into()),
            download_transport: Some("tcpmux".into()),
            direct_download: true,
            forwards: vec![ForwardInfo {
                listen: "0.0.0.0:443".into(),
                target: "127.0.0.1:443".into(),
                protocol: "tcp".into(),
            }],
            ..Default::default()
        };
        req.validate().unwrap();
        let (entry, exit) = req.specs(Some(&"a".repeat(48)), None);
        assert!(entry.separate_download && exit.separate_download);
        assert_eq!(entry.download_remote.as_deref(), Some("198.51.100.7:3080"));
        assert_eq!(entry.download_listen, None);
        assert_eq!(exit.download_listen.as_deref(), Some("0.0.0.0:3080"));
        assert_eq!(exit.download_remote, None);
        assert_eq!(entry.download_transport.as_deref(), Some("tcpmux"));
        assert_eq!(exit.download_transport.as_deref(), Some("tcpmux"));
        assert!(entry.direct_download && !exit.direct_download);

        assert_eq!(
            req.require_version("b", "1.3.0").unwrap_err().to_string(),
            "old_agent_separate_download:b:1.3.0"
        );
        assert!(req.require_version("a", "1.4.0").is_ok());
        assert!(req.require_version("b", "1.4.0").is_ok());
    }

    #[test]
    fn spoof_v2_validates_ranges_protocols_ports_and_versions() {
        let legacy = PairRequest {
            name: "sp".into(),
            entry: "a".into(),
            exit: "b".into(),
            mode: "direct".into(),
            transport: "spoof".into(),
            listen: "0.0.0.0:443".into(),
            dial: "203.0.113.2:443".into(),
            spoof: Some(SpoofPair {
                entry: crate::wire::SpoofSpec {
                    spoof_ip: Some("5.6.7.8".into()),
                    peer_ip: Some("203.0.113.2".into()),
                    ..Default::default()
                },
                exit: crate::wire::SpoofSpec {
                    spoof_ip: Some("9.10.11.12".into()),
                    peer_ip: Some("198.51.100.1".into()),
                    ..Default::default()
                },
            }),
            ..Default::default()
        };
        legacy.validate().unwrap();
        assert!(!legacy.needs_spoof_v2());
        assert!(legacy.require_version("a", "1.0.0").is_ok());

        // Forwarding TCP 443 on entry while entry also receives spoof TCP on 443 collides
        // unless `recv_port` (or a non-TCP receive carrier) moves spoof off TCP 443.
        let mut colliding = legacy.clone();
        colliding.forwards = vec![ForwardInfo {
            listen: "0.0.0.0:443".into(),
            target: "127.0.0.1:443".into(),
            protocol: "tcp".into(),
        }];
        assert_eq!(
            colliding.validate().unwrap_err().to_string(),
            "spoof_recv_port_conflict"
        );

        let mut v2 = colliding.clone();
        if let Some(ref mut sp) = v2.spoof {
            sp.entry.spoof_ip = None;
            sp.entry.spoof_ips = vec!["5.6.7.0/24".into(), "10.20.30.1-10.20.30.50".into()];
            sp.entry.send_protocol = Some("tcp".into());
            sp.entry.recv_protocol = Some("icmpv6".into());
            sp.entry.recv_port = Some(35001);
            sp.exit.spoof_ip = Some("9.10.11.0/28".into());
            sp.exit.send_protocol = Some("icmpv6".into());
            sp.exit.recv_protocol = Some("tcp".into());
            sp.exit.peer_port = Some(35001);
        }
        v2.validate().unwrap();
        assert!(v2.needs_spoof_v2());
        assert_eq!(
            v2.require_version("a", "1.4.0").unwrap_err().to_string(),
            "old_agent_spoof_v2:a:1.4.0"
        );
        assert!(v2.require_version("a", "1.5.0").is_ok());
        assert!(v2.require_version("b", "1.5.0").is_ok());

        let mut bad_proto = v2.clone();
        if let Some(ref mut sp) = bad_proto.spoof {
            sp.entry.send_protocol = Some("sctp".into());
        }
        assert_eq!(
            bad_proto.validate().unwrap_err().to_string(),
            "spoof_bad_protocol"
        );
    }
}
