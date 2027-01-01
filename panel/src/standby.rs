//! A tunnel's backup server: a second tunnel from another entry server to the same exit,
//! with the same user ports, connected all the time. If the main entry server goes away
//! (off, cut from the world, blocked), users go in at the other one; nothing has to be made
//! or started at that moment.
//!
//! Both are ordinary tunnels to the servers (each with its own name, token and service).
//! That one is the other's backup is known only to the panel (`tunnel_standby`), which
//! shows the two as one, keeps the backup's user ports the same as the main tunnel's, and
//! removes them together.
//!
//! (The code says *standby* where the pages say *backup*: `crate::backup` is the panel's
//! own backup file.)

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use rusqlite::params;
use serde::Deserialize;
use wormhole::config::SockoptConfig;

use crate::db::Db;
use crate::hub::Hub;
use crate::join::valid_name;
use crate::pair::{self, PairRequest};
use crate::wire::{ForwardInfo, KcpSpec, Request, Spec, TunnelInfo};

/// How long a tunnel made a moment ago may take to be in what the servers report.
const SEEN_WAIT: Duration = Duration::from_secs(8);

// ---- which tunnel is whose backup ----

/// Every backup's main tunnel, by the backup's name.
pub fn all(db: &Db) -> Result<HashMap<String, String>> {
    let conn = db.conn();
    let mut stmt = conn.prepare("SELECT name, main FROM tunnel_standby")?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The backup of tunnel `main`, if it has one.
pub fn backup_of(db: &Db, main: &str) -> Option<String> {
    db.conn()
        .query_row(
            "SELECT name FROM tunnel_standby WHERE main = ?1",
            [main],
            |r| r.get(0),
        )
        .ok()
}

/// The tunnel that `name` is the backup of, if it is one.
pub fn main_of(db: &Db, name: &str) -> Option<String> {
    db.conn()
        .query_row(
            "SELECT main FROM tunnel_standby WHERE name = ?1",
            [name],
            |r| r.get(0),
        )
        .ok()
}

/// Notes that `name` is the backup of `main`. A tunnel has one backup, and a backup none.
pub fn link(db: &Db, name: &str, main: &str) -> Result<()> {
    if !valid_name(name) || !valid_name(main) || name == main {
        bail!("bad_name");
    }
    if main_of(db, main).is_some() || backup_of(db, name).is_some() {
        bail!("backup_of_backup");
    }
    if backup_of(db, main).is_some_and(|b| b != name) {
        bail!("has_backup");
    }
    db.conn().execute(
        "INSERT OR REPLACE INTO tunnel_standby (name, main) VALUES (?1, ?2)",
        params![name, main],
    )?;
    Ok(())
}

/// Forgets whatever is kept of tunnel `name`, as a backup or as one that has a backup: what
/// is left is a tunnel of its own.
pub fn forget(db: &Db, name: &str) -> Result<()> {
    db.conn().execute(
        "DELETE FROM tunnel_standby WHERE name = ?1 OR main = ?1",
        [name],
    )?;
    Ok(())
}

/// Tunnel `main` and its backup change places: the backup is the main one from now on, in
/// the list too. Nothing on the servers changes.
pub fn swap(db: &Db, main: &str) -> Result<()> {
    let Some(name) = backup_of(db, main) else {
        bail!("no_backup");
    };
    let mut conn = db.conn();
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE tunnel_standby SET name = ?1, main = ?2 WHERE name = ?2",
        params![main, name],
    )?;
    let place: Option<i64> = tx
        .query_row(
            "SELECT position FROM tunnel_meta WHERE name = ?1",
            [main],
            |r| r.get(0),
        )
        .unwrap_or(None);
    if let Some(place) = place {
        tx.execute(
            "UPDATE tunnel_meta SET position = NULL WHERE name = ?1",
            [main],
        )?;
        tx.execute(
            "INSERT INTO tunnel_meta (name, position) VALUES (?1, ?2)
             ON CONFLICT (name) DO UPDATE SET position = excluded.position",
            params![name, place],
        )?;
        tx.execute(
            "DELETE FROM tunnel_meta WHERE label = '' AND position IS NULL",
            [],
        )?;
    }
    tx.commit()?;
    Ok(())
}

// ---- adding one ----

/// What the page sends to give a tunnel a backup server.
#[derive(Debug, Clone, Deserialize)]
pub struct AddRequest {
    /// The tunnel that gets one.
    pub main: String,
    /// The name of the new tunnel, its backup.
    pub name: String,
    /// The backup entry server.
    pub entry: String,
    /// The address of the server that accepts the new tunnel's connections, as the other one
    /// reaches it, without a port. (Direct mode: used only when the main tunnel dials the
    /// exit over a private network, else the address it dials is used here too.)
    pub dial: String,
    /// The port that server listens on for the new tunnel.
    pub port: u16,
}

/// Starts making tunnel `body.name`, a copy of `body.main` from another entry server.
pub async fn add(hub: &Arc<Hub>, body: &AddRequest) -> Result<String> {
    if !valid_name(&body.name) || body.name == body.main {
        bail!("bad_name");
    }
    if body.port == 0 {
        bail!("bad_port");
    }
    if main_of(&hub.db, &body.main).is_some() {
        bail!("backup_of_backup");
    }
    if backup_of(&hub.db, &body.main).is_some() {
        bail!("has_backup");
    }
    let (entry, exit) = both_sides(hub, &body.main).await?;
    if body.entry == entry {
        bail!("backup_same_entry");
    }
    if body.entry == exit {
        bail!("same_server");
    }
    for server in [&entry, &exit, &body.entry] {
        if !hub.is_online(server) {
            bail!("offline:{server}");
        }
    }
    let of_entry = spec(hub, &entry, &body.main).await?;
    let of_exit = spec(hub, &exit, &body.main).await?;
    if of_entry.transport == "spoof" || of_entry.separate_download {
        bail!("backup_unsupported");
    }
    let links = hub.networks.links(None)?;
    let private = |host: &str| {
        links
            .iter()
            .find(|l| l.addr_a == host || l.addr_b == host)
            .map(|l| l.network.clone())
    };
    let (req, kcp) = derive(body, &exit, &of_entry, &of_exit, private);
    pair::create_backup(hub, req, kcp, body.main.clone())
}

/// The servers `(entry, exit)` a tunnel is on. One that was made just now is waited for: the
/// servers are asked what they have every couple of seconds.
async fn both_sides(hub: &Hub, name: &str) -> Result<(String, String)> {
    let deadline = tokio::time::Instant::now() + SEEN_WAIT;
    loop {
        let sides = pair::sides(hub, name)?;
        let at = |role: &str| {
            sides
                .iter()
                .find(|(_, t)| t.role == role)
                .map(|(s, _)| s.clone())
        };
        if let (Some(entry), Some(exit)) = (at("entry"), at("exit")) {
            return Ok((entry, exit));
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("no_such_tunnel");
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

async fn spec(hub: &Hub, server: &str, name: &str) -> Result<Spec> {
    hub.ask_as(
        server,
        &Request::TunnelGet {
            name: name.to_owned(),
        },
    )
    .await
}

fn host_of(addr: &str) -> &str {
    addr.rsplit_once(':').map_or(addr, |(h, _)| h)
}

fn bare(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

fn with_port(host: &str, port: u16) -> String {
    let host = bare(host.trim());
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The backup's request: the main tunnel's settings, from the other entry server.
/// `private` says which private network an address belongs to.
fn derive(
    body: &AddRequest,
    exit: &str,
    of_entry: &Spec,
    of_exit: &Spec,
    private: impl Fn(&str) -> Option<String>,
) -> (PairRequest, Option<KcpSpec>) {
    let reverse = of_entry.mode == "reverse";
    let (acceptor, dialer) = if reverse {
        (of_entry, of_exit)
    } else {
        (of_exit, of_entry)
    };
    let old_listen = acceptor.listen.as_deref().map_or("0.0.0.0", host_of);
    // A tunnel that listens on a private network's address: the backup gets a link of its
    // own in that network, and its addresses come from there.
    let network = private(bare(old_listen));
    let mut listen_host = if network.is_some() {
        "0.0.0.0".to_owned()
    } else if reverse {
        // Another server: an address of the main one is not there.
        own_host(old_listen)
    } else {
        old_listen.to_owned()
    };

    // Direct mode dials the same exit: at the addresses the main tunnel uses, but for the
    // private ones, which lead there from the main entry server only.
    let mut dials: Vec<String> = Vec::new();
    if !reverse {
        dials = dialer
            .remote
            .iter()
            .chain(&dialer.fallback_remotes)
            .map(|a| host_of(a))
            .filter(|h| private(bare(h)).is_none())
            .map(|h| with_port(h, body.port))
            .collect();
    }
    if dials.is_empty() {
        dials.push(with_port(&body.dial, body.port));
    }
    if listen_host == "0.0.0.0" && dials.iter().any(|d| d.starts_with('[')) {
        listen_host = "[::]".to_owned();
    }
    let dial = dials.remove(0);

    // A real certificate is for the main entry server's name, and its files are there: a
    // backup that listens itself gets a self-signed one, which the exit pins.
    let real = (!reverse && of_exit.transport == "wss")
        .then(|| of_exit.tls_cert.clone().zip(of_exit.tls_key.clone()))
        .flatten();
    let (tls_cert, tls_key) = real.unzip();
    let tls_host = tls_cert.as_ref().and(dialer.tls_sni.clone());

    let dns = dialer.dns.as_ref().or(acceptor.dns.as_ref());
    let users = Users::of(of_entry);
    let req = PairRequest {
        name: body.name.clone(),
        entry: body.entry.clone(),
        exit: exit.to_owned(),
        mode: of_entry.mode.clone(),
        transport: of_entry.transport.clone(),
        profile: of_entry.profile.clone(),
        listen: format!("{listen_host}:{}", body.port),
        dial,
        fallbacks: dials,
        pool: of_entry.pool.or(of_exit.pool),
        ws_path: dialer.ws_path.clone(),
        ws_mode: dialer.ws_mode.clone(),
        ws_host: dialer.ws_host.clone(),
        tls_sni: dialer.tls_sni.clone(),
        shadowtls_handshake: of_entry
            .shadowtls_handshake
            .clone()
            .or_else(|| of_exit.shadowtls_handshake.clone()),
        multi: of_entry.multi.clone(),
        dns_domain: dns.map(|d| d.domain.clone()),
        dns_resolvers: dialer.dns.as_ref().map(|d| d.resolvers.clone()),
        dns_duplicate: dialer.dns.as_ref().and_then(|d| d.duplicate),
        dns_balance: dialer.dns.as_ref().and_then(|d| d.balance.clone()),
        dns_base64: dialer.dns.as_ref().map(|d| d.base64),
        mux: of_entry.mux.clone(),
        encryption: of_entry.encryption.clone(),
        quic_obfs: of_entry.quic_obfs,
        auto_transports: of_entry.auto_transports.clone(),
        max_conns_per_ip: users.max_conns_per_ip,
        udp_max_flows: users.udp_max_flows,
        // The interface and the mark are the main entry server's own.
        entry_sockopt: of_entry.sockopt.clone().map(|s| SockoptConfig {
            interface: None,
            mark: None,
            ..s
        }),
        exit_sockopt: of_exit.sockopt.clone(),
        proxy_protocol: users.proxy_protocol,
        tls_cert,
        tls_key,
        tls_host,
        forwards: users.forwards,
        rotate: false,
        network,
        spoof: None,
        separate_download: false,
        download_dial: None,
        download_listen: None,
        download_transport: None,
        direct_download: users.direct_download,
    };
    (req, of_entry.kcp.clone())
}

/// A listening host as another server can use it: every address and the server itself stay,
/// an address of one server becomes every address.
fn own_host(host: &str) -> String {
    match bare(host).parse::<std::net::IpAddr>() {
        Ok(ip) if ip.is_unspecified() || ip.is_loopback() => host.to_owned(),
        Ok(std::net::IpAddr::V6(_)) => "[::]".to_owned(),
        _ => "0.0.0.0".to_owned(),
    }
}

// ---- keeping the user ports the same ----

/// The part of an entry side that users meet: it is the same on a tunnel and its backup.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Users {
    forwards: Vec<ForwardInfo>,
    proxy_protocol: Option<String>,
    max_conns_per_ip: Option<u32>,
    udp_max_flows: Option<u32>,
    direct_download: bool,
}

impl Users {
    /// What a backup of the entry side `spec` has.
    fn of(spec: &Spec) -> Self {
        Self {
            forwards: forwards(&spec.forwards),
            proxy_protocol: spec.proxy_protocol.clone(),
            max_conns_per_ip: spec.max_conns_per_ip,
            udp_max_flows: spec.udp_max_flows,
            direct_download: spec.direct_download,
        }
    }

    fn put_on(self, spec: &mut Spec) {
        spec.forwards = self.forwards;
        spec.proxy_protocol = self.proxy_protocol;
        spec.max_conns_per_ip = self.max_conns_per_ip;
        spec.udp_max_flows = self.udp_max_flows;
        spec.direct_download = self.direct_download;
    }
}

/// Forward rules as another server can have them (see [`own_host`]), each once.
fn forwards(list: &[ForwardInfo]) -> Vec<ForwardInfo> {
    let mut out: Vec<ForwardInfo> = Vec::new();
    for f in list {
        let (host, port) = f.listen.rsplit_once(':').unwrap_or(("0.0.0.0", &f.listen));
        let rule = ForwardInfo {
            listen: format!("{}:{port}", own_host(host)),
            ..f.clone()
        };
        if !out.contains(&rule) {
            out.push(rule);
        }
    }
    out
}

/// Puts the user ports of `main` (and the limits that go with them) on its backup, as a step
/// of operation `op`. A backup that has them already is left alone.
pub(crate) async fn follow(hub: &Hub, op: &str, main: &str) -> Result<(), String> {
    let Some(name) = backup_of(&hub.db, main) else {
        return Ok(());
    };
    hub.ops.run(op, "backup_ports");
    let done = copy_ports(hub, main, &name).await;
    hub.ops.end(op, done.is_ok(), done.clone().err());
    done
}

async fn copy_ports(hub: &Hub, main: &str, name: &str) -> Result<(), String> {
    let said = |e: anyhow::Error| format!("{e:#}");
    let entry_of = |tunnel: &str| -> Result<String, String> {
        let sides: Vec<(String, TunnelInfo)> = pair::sides(hub, tunnel).map_err(said)?;
        let (server, _) = sides
            .into_iter()
            .find(|(_, t)| t.role == "entry")
            .ok_or("no_such_tunnel")?;
        if hub.is_online(&server) {
            Ok(server)
        } else {
            Err(format!("offline:{server}"))
        }
    };
    let (from, to) = (entry_of(main)?, entry_of(name)?);
    let users = Users::of(&spec(hub, &from, main).await.map_err(said)?);
    let before = spec(hub, &to, name).await.map_err(said)?;
    if Users::of(&before) == users {
        return Ok(());
    }
    let mut wanted = before.clone();
    users.put_on(&mut wanted);
    pair::rewrite(hub, &to, before, wanted).await
}

/// Starts [`follow`] by itself: for a backup whose ports were left behind (its server was
/// offline while the main tunnel was edited).
pub fn sync(hub: &Arc<Hub>, main: &str) -> Result<String> {
    let Some(name) = backup_of(&hub.db, main) else {
        bail!("no_backup");
    };
    let id = hub.ops.begin("edit", &name)?;
    let (hub, op, main) = (hub.clone(), id.clone(), main.to_owned());
    tokio::spawn(async move {
        let error = follow(&hub, &op, &main).await.err();
        hub.ops.finish(&op, error, None);
    });
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: &str) -> Option<String> {
        None
    }

    fn core(host: &str) -> Option<String> {
        host.starts_with("10.77.").then(|| "core".to_owned())
    }

    fn body(port: u16) -> AddRequest {
        AddRequest {
            main: "teh-fra".into(),
            name: "shz-fra".into(),
            entry: "shz".into(),
            dial: "5.6.7.8".into(),
            port,
        }
    }

    fn forward(listen: &str) -> ForwardInfo {
        ForwardInfo {
            listen: listen.into(),
            target: "127.0.0.1:443".into(),
            protocol: "tcp".into(),
        }
    }

    /// The two sides of a tunnel as its servers have them.
    fn sides(mode: &str, transport: &str, listen: &str, remote: &str) -> (Spec, Spec) {
        let reverse = mode == "reverse";
        let side = |role: &str, accepts: bool| Spec {
            name: "teh-fra".into(),
            role: role.into(),
            mode: mode.into(),
            transport: transport.into(),
            listen: accepts.then(|| listen.into()),
            remote: (!accepts).then(|| remote.into()),
            ..Default::default()
        };
        (side("entry", reverse), side("exit", !reverse))
    }

    #[test]
    fn a_tunnel_has_one_backup_and_a_backup_has_none() {
        let db = Db::in_memory().unwrap();
        link(&db, "b", "a").unwrap();
        assert_eq!(backup_of(&db, "a").as_deref(), Some("b"));
        assert_eq!(main_of(&db, "b").as_deref(), Some("a"));
        let refused = |name: &str, main: &str| link(&db, name, main).unwrap_err().to_string();
        assert_eq!(refused("c", "a"), "has_backup");
        assert_eq!(refused("c", "b"), "backup_of_backup");
        assert_eq!(refused("a", "c"), "backup_of_backup");
        assert_eq!(refused("a", "a"), "bad_name");
        // Either of the two gone: the other is a tunnel of its own.
        forget(&db, "a").unwrap();
        assert!(all(&db).unwrap().is_empty());
    }

    #[test]
    fn the_backup_takes_the_main_ones_place() {
        let db = Db::in_memory().unwrap();
        crate::tunnel_meta::set_label(&db, "a", "Web").unwrap();
        crate::tunnel_meta::set_order(&db, &["x".into(), "a".into()]).unwrap();
        link(&db, "b", "a").unwrap();
        swap(&db, "a").unwrap();
        assert_eq!(all(&db).unwrap(), HashMap::from([("a".into(), "b".into())]));
        let meta = crate::tunnel_meta::all(&db).unwrap();
        assert_eq!(meta["b"].position, Some(1));
        // A label often says which server it is: it stays with its tunnel.
        assert_eq!(meta["a"].position, None);
        assert_eq!(meta["a"].label.as_deref(), Some("Web"));
        swap(&db, "b").unwrap();
        assert_eq!(all(&db).unwrap(), HashMap::from([("b".into(), "a".into())]));
        assert_eq!(swap(&db, "x").unwrap_err().to_string(), "no_backup");
    }

    #[test]
    fn a_reverse_backup_listens_on_its_own_server() {
        let (mut entry, exit) = sides("reverse", "tcpmux", "0.0.0.0:3080", "1.2.3.4:3080");
        entry.forwards = vec![forward("1.2.3.4:443"), forward("0.0.0.0:443")];
        entry.max_conns_per_ip = Some(50);
        entry.proxy_protocol = Some("v2".into());
        entry.direct_download = true;
        let (req, _) = derive(&body(3081), "fra", &entry, &exit, none);
        assert_eq!((req.entry.as_str(), req.exit.as_str()), ("shz", "fra"));
        assert_eq!(
            (req.listen.as_str(), req.dial.as_str()),
            ("0.0.0.0:3081", "5.6.7.8:3081")
        );
        // An address of the main server is not on this one.
        assert_eq!(req.forwards, [forward("0.0.0.0:443")]);
        assert_eq!(req.max_conns_per_ip, Some(50));
        assert_eq!(req.proxy_protocol.as_deref(), Some("v2"));
        assert!(req.direct_download);
        assert!(req.network.is_none());
        // Dialed at an IPv6 address, it listens there too.
        let v6 = AddRequest {
            dial: "2001:db8::5".into(),
            ..body(3081)
        };
        let (req, _) = derive(&v6, "fra", &entry, &exit, none);
        assert_eq!(
            (req.listen.as_str(), req.dial.as_str()),
            ("[::]:3081", "[2001:db8::5]:3081")
        );
    }

    #[test]
    fn a_backup_leaves_the_main_entry_servers_interface_and_mark() {
        let (mut entry, mut exit) = sides("reverse", "tcpmux", "0.0.0.0:3080", "1.2.3.4:3080");
        let options = SockoptConfig {
            mss: Some(1360),
            interface: Some("eth1".into()),
            mark: Some(7),
            ..Default::default()
        };
        entry.sockopt = Some(options.clone());
        exit.sockopt = Some(options.clone());
        let (req, _) = derive(&body(3081), "fra", &entry, &exit, none);
        let of_entry = req.entry_sockopt.unwrap();
        assert_eq!(
            (of_entry.mss, of_entry.interface, of_entry.mark),
            (Some(1360), None, None)
        );
        // The exit is the same server.
        assert_eq!(req.exit_sockopt, Some(options));
    }

    #[test]
    fn a_direct_backup_dials_the_same_exit_on_another_port() {
        let (mut entry, exit) = sides("direct", "auto", "[::]:3080", "10.77.0.2:3080");
        entry.fallback_remotes = vec!["9.9.9.9:3080".into(), "[2001:db8::9]:3080".into()];
        entry.auto_transports = vec!["tcpmux".into(), "quic".into()];
        let (req, _) = derive(&body(3090), "fra", &entry, &exit, core);
        assert_eq!(req.listen, "[::]:3090");
        assert_eq!(req.auto_transports, entry.auto_transports);
        // The private address leads there from the main server only.
        assert_eq!(req.dial, "9.9.9.9:3090");
        assert_eq!(req.fallbacks, ["[2001:db8::9]:3090"]);
        assert_eq!(req.network, None);
    }

    #[test]
    fn a_tunnel_over_a_private_network_gets_a_backup_over_it_too() {
        for mode in ["reverse", "direct"] {
            let (entry, exit) = sides(mode, "tcpmux", "10.77.0.1:3080", "10.77.0.1:3080");
            let (req, _) = derive(&body(3081), "fra", &entry, &exit, core);
            assert_eq!(req.network.as_deref(), Some("core"), "{mode}");
            assert_eq!(req.listen, "0.0.0.0:3081", "{mode}");
        }
    }

    #[test]
    fn a_real_certificate_is_used_only_where_its_files_are() {
        let cert = |s: &mut Spec| {
            s.tls_cert = Some("/etc/letsencrypt/live/x/fullchain.pem".into());
            s.tls_key = Some("/etc/letsencrypt/live/x/privkey.pem".into());
        };
        let (mut entry, mut exit) = sides("reverse", "wss", "0.0.0.0:443", "a.example.com:443");
        cert(&mut entry);
        exit.tls_sni = Some("a.example.com".into());
        let (req, _) = derive(&body(443), "fra", &entry, &exit, none);
        assert_eq!((req.tls_cert, req.tls_host), (None, None));
        assert_eq!(req.tls_sni.as_deref(), Some("a.example.com"));

        let (mut entry, mut exit) = sides("direct", "wss", "0.0.0.0:443", "b.example.com:443");
        cert(&mut exit);
        entry.tls_sni = Some("b.example.com".into());
        let (req, _) = derive(&body(8443), "fra", &entry, &exit, none);
        assert!(req.tls_cert.is_some() && req.tls_key.is_some());
        assert_eq!(req.tls_host.as_deref(), Some("b.example.com"));
        assert_eq!(req.dial, "b.example.com:8443");
    }
}
