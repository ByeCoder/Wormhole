//! `transport = "auto"` (*smart* in the panel): one tunnel that keeps working when a network
//! stalls one way of getting through.
//!
//! The accepting side listens for all of the tunnel's transports at once
//! (`tunnel.auto_transports`, else [`KINDS`]): `tcpmux` on TCP port P, `kcp` on UDP port P,
//! `ws` on TCP port P+1, `quic` (always sealed) on UDP port P+1 and `wss` on TCP port P+2. The
//! dialing side has a list of *ways* to try: every address of the other side (`tunnel.remote`,
//! then `tunnel.fallback_remotes`, in the user's order) over each of the transports. It
//!
//! * starts with the way in use, and starts the next one too when that does not get through
//!   in [`Timing::stagger`]; the first to connect is used (after giving better in-flight ways
//!   [`Timing::patience`]);
//! * leaves a way whose sessions come up and drop again soon after ([`Timing::short`]) twice
//!   in a row, for [`Timing::rest`], longer each time;
//! * goes back to a better way (one earlier in the list) once a session over it has held for
//!   [`Timing::hold`], without cutting the connections that are open: they end on the way
//!   they started on.
//!
//! Auto always multiplexes, and pings faster than the other transports, so a link that goes
//! quiet is noticed in a few seconds.
//!
//! A tunnel with one transport of its own can have more than one address too: its ways are
//! then that transport on each address, and everything above holds for them.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout, Instant};
use tracing::{debug, info, warn};

use crate::channel::{self, Link};
use crate::config::{Config, TlsConfig, TransportKind, Tuning, WsConfig, WsMode};
use crate::crypto::Crypto;
use crate::mux::{MuxSession, SessionConfig, Side};
#[cfg(feature = "quic")]
use crate::session::quic::{accept_sessions, QuicSession};
use crate::session::{Session, Via};
#[cfg(feature = "quic")]
use crate::stats::Peer;
#[cfg(feature = "quic")]
use crate::transport::quic::{QuicDialer, QuicListener, QuicSettings};
use crate::transport::{Dialer, Listener, Settings};

/// The transports `auto` uses when `tunnel.auto_transports` does not say, in the order a
/// dialing side tries them.
pub const KINDS: [TransportKind; 3] =
    [TransportKind::Tcpmux, TransportKind::Kcp, TransportKind::Ws];

/// The transports `tunnel.auto_transports` can name. Paqet and spoof are deliberately absent:
/// they need root or CAP_NET_RAW and host firewall rules, so they are never entered by
/// automatic fallback.
pub const CHOICES: [TransportKind; 5] = [
    TransportKind::Tcpmux,
    TransportKind::Kcp,
    TransportKind::Ws,
    TransportKind::Quic,
    TransportKind::Wss,
];

/// Seconds between mux pings of a tunnel with several ways.
pub const PING_SECS: u64 = 2;

/// How many addresses `tunnel.fallback_remotes` may have.
pub const MAX_FALLBACKS: usize = 3;

/// Drops of one way this close together are one event: a tunnel has several sessions, and
/// they fall together.
const TOGETHER: Duration = Duration::from_secs(3);

/// When the dialing side gives up on a way, and when it comes back to it.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// The longest one way is given to connect.
    attempt: Duration,
    /// How long a way is waited for before the next one is tried beside it.
    stagger: Duration,
    /// How long after its start a way can still win over one that is less preferred and got
    /// through sooner.
    patience: Duration,
    /// A session that ends sooner than this counts against its way.
    short: Duration,
    /// How long a way is left alone, the first time; doubled each time after that.
    rest: Duration,
    rest_max: Duration,
    /// How often a better way than the one in use is tried.
    retry: Duration,
    /// How long a session over the better way has to hold before the tunnel moves to it.
    hold: Duration,
}

const TIMING: Timing = Timing {
    attempt: Duration::from_secs(4),
    stagger: Duration::from_secs(1),
    patience: Duration::from_secs(2),
    short: Duration::from_secs(60),
    rest: Duration::from_secs(10 * 60),
    rest_max: Duration::from_secs(2 * 60 * 60),
    retry: Duration::from_secs(10 * 60),
    hold: Duration::from_secs(30),
};

/// `mux.spread`: sessions to keep over each chosen auto transport when the tunnel wants
/// `total` (`mux.connections`), keeping at least two per transport whenever `total >= 2`.
pub fn spread_connections(total: usize, kinds: usize) -> usize {
    crate::multi::connections_each(total, kinds)
}

/// The WebSocket path: made from the token, so both ends know it and a scanner does not.
fn ws_path(token: &str) -> String {
    let hash = blake3::hash(format!("wormhole auto ws {token}").as_bytes());
    format!("/{}", &hash.to_hex()[..16])
}

/// `base` (the tunnel's settings) as the transport `kind` uses them.
fn settings_for(base: &Settings, kind: TransportKind, token: &str) -> Settings {
    let mut settings = base.clone();
    settings.kind = kind;
    // The peers prove themselves with the token inside the TLS connection, so any certificate
    // will do: the listening side makes one.
    let wss = kind == TransportKind::Wss;
    settings.own_cert = wss;
    settings.tls = wss.then_some(TlsConfig {
        cert: None,
        key: None,
        sni: None,
        pin_sha256: None,
        insecure: true,
    });
    settings.ws = matches!(kind, TransportKind::Ws | TransportKind::Wss).then(|| WsConfig {
        path: ws_path(token),
        host: None,
        user_agent: None,
        headers: Default::default(),
        early_data: false,
        mode: WsMode::Websocket,
    });
    settings
}

/// How far from the tunnel's port the one of `kind` is: `tcpmux` (TCP) and `kcp` (UDP) are
/// on the port itself, `ws` (TCP) and `quic` (UDP) on the next, `wss` on the one after.
pub fn port_offset(kind: TransportKind) -> u16 {
    match kind {
        TransportKind::Ws | TransportKind::Quic => 1,
        TransportKind::Wss => 2,
        _ => 0,
    }
}

/// The address `kind` uses when the tunnel's is `addr`.
pub fn addr_for(kind: TransportKind, addr: &str) -> io::Result<String> {
    (0..port_offset(kind)).try_fold(addr.to_owned(), |at, _| crate::link::next_port(&at))
}

/// What a multiplexed tunnel connects or listens with: its transports, its keys, and how the
/// sessions over them are made.
pub struct Plan {
    settings: Settings,
    /// The transports of an `auto` tunnel, in the order they are tried.
    kinds: Vec<TransportKind>,
    token: String,
    #[cfg(feature = "quic")]
    quic: Option<QuicPlan>,
    tuning: Tuning,
    crypto: Crypto,
    side: Side,
    sessions: SessionConfig,
}

#[cfg(feature = "quic")]
struct QuicPlan {
    settings: QuicSettings,
    sni: Option<String>,
}

/// Something the accepting side listens with.
pub enum Door {
    Stream(Listener),
    #[cfg(feature = "quic")]
    Quic(QuicListener),
}

impl Door {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Stream(l) => l.local_addr(),
            #[cfg(feature = "quic")]
            Self::Quic(l) => l.local_addr(),
        }
    }
}

/// A connection that is up and authenticated, before it is a session.
enum Opened {
    Link(Link),
    #[cfg(feature = "quic")]
    Quic(quinn::Connection),
}

impl Plan {
    pub fn new(config: &Config, crypto: &Crypto, side: Side) -> Result<Self> {
        let (tuning, mux) = (config.tuning(), config.mux());
        let kinds = config.auto_transports().to_vec();
        #[cfg(feature = "quic")]
        let quic = {
            let auto = config.tunnel.transport == TransportKind::Auto;
            let used = match config.tunnel.transport {
                TransportKind::Auto => kinds.contains(&TransportKind::Quic),
                kind => kind == TransportKind::Quic,
            };
            let mut quic = config.tunnel.quic.clone().unwrap_or_default();
            // Nobody chooses it for `auto`: sealed, it gets through where QUIC is filtered.
            quic.obfs |= auto;
            used.then(|| -> io::Result<_> {
                Ok(QuicPlan {
                    settings: QuicSettings::new(crypto.psk(), &quic, &mux, &tuning)?,
                    sni: quic.sni.clone(),
                })
            })
            .transpose()?
        };
        Ok(Self {
            settings: Settings::new(&config.tunnel, config.kcp()),
            kinds,
            token: config.tunnel.token.clone(),
            #[cfg(feature = "quic")]
            quic,
            tuning,
            crypto: crypto.clone(),
            side,
            sessions: SessionConfig::new(&mux),
        })
    }

    /// Listens for the tunnel's transport, or for each of an `auto` tunnel's, with the
    /// transport's name (empty for the one of its own). `tcpmux` of `auto` has to work, and
    /// at least one: a port that is taken for the others is said and left out.
    pub async fn listen(&self, addr: &str) -> Result<Vec<(&'static str, Door)>> {
        let failed = |at: &str| format!("failed to listen for tunnel connections on {at}");
        if self.settings.kind != TransportKind::Auto {
            let door = self.bind(self.settings.kind, addr).await;
            return Ok(vec![("", door.with_context(|| failed(addr))?)]);
        }
        let mut doors = Vec::new();
        for &kind in &self.kinds {
            let at = addr_for(kind, addr)?;
            match self.bind(kind, &at).await {
                Ok(door) => {
                    info!(transport = kind.name(), addr = %at, "auto: listening");
                    doors.push((kind.name(), door));
                }
                Err(e) if kind == TransportKind::Tcpmux || self.kinds.len() == 1 => {
                    return Err(e).with_context(|| failed(&at))
                }
                Err(e) => {
                    warn!(
                        transport = kind.name(),
                        addr = %at,
                        error = %e,
                        "auto: cannot listen, this transport is left out"
                    )
                }
            }
        }
        if doors.is_empty() {
            bail!("{}: every port is taken", failed(addr));
        }
        Ok(doors)
    }

    /// Listens for one named `multi` member on `addr`.
    pub async fn listen_member(&self, addr: &str) -> Result<Door> {
        let kind = self.settings.kind;
        self.bind(kind, addr)
            .await
            .with_context(|| format!("multi: failed to listen for {} on {addr}", kind.name()))
    }

    /// The settings `kind` has in this tunnel.
    fn settings_of(&self, kind: TransportKind) -> Settings {
        if self.settings.kind == TransportKind::Auto {
            settings_for(&self.settings, kind, &self.token)
        } else {
            self.settings.clone()
        }
    }

    async fn bind(&self, kind: TransportKind, at: &str) -> io::Result<Door> {
        #[cfg(feature = "quic")]
        if let (TransportKind::Quic, Some(quic)) = (kind, &self.quic) {
            return QuicListener::bind(at, &quic.settings).await.map(Door::Quic);
        }
        Listener::bind(&self.settings_of(kind), at, &self.tuning)
            .await
            .map(Door::Stream)
    }

    fn dialer(&self, kind: TransportKind, at: &str) -> io::Result<WayDialer> {
        #[cfg(feature = "quic")]
        if let (TransportKind::Quic, Some(quic)) = (kind, &self.quic) {
            let dialer = QuicDialer::new(at, quic.sni.as_deref(), &quic.settings)?;
            return Ok(WayDialer::Quic(Box::new(dialer)));
        }
        let dialer = Dialer::new(&self.settings_of(kind), at, &self.tuning)?;
        Ok(WayDialer::Stream(Box::new(dialer)))
    }

    /// The session over a connection, either side; `via` for a tunnel that has several ways.
    fn session(&self, opened: Opened, via: Option<Via>) -> Session {
        let session = match opened {
            Opened::Link(link) => {
                Session::Kmux(MuxSession::over(link, self.side, self.sessions.clone()))
            }
            #[cfg(feature = "quic")]
            Opened::Quic(conn) => Session::Quic(QuicSession::new(
                conn,
                &self.sessions,
                self.tuning.handshake_timeout,
            )),
        };
        if let Some(via) = via {
            session.set_via(via);
        }
        session
    }

    /// The session over a link the accepting side took at the door of `via`.
    pub fn accepted(&self, link: Link, via: &'static str) -> Session {
        let via = (!via.is_empty()).then(|| Via::accepted(via));
        self.session(Opened::Link(link), via)
    }

    /// Takes the QUIC connections at a door for as long as it is open; each becomes a
    /// session for `on_session`.
    #[cfg(feature = "quic")]
    pub async fn accept_quic(
        &self,
        door: QuicListener,
        via: &'static str,
        link: Arc<Peer>,
        on_session: impl Fn(Session, SocketAddr) + Send + Sync + 'static,
    ) {
        let open_timeout = self.tuning.handshake_timeout;
        let on_session = move |session: QuicSession, peer| {
            let session = Session::Quic(session);
            if !via.is_empty() {
                session.set_via(Via::accepted(via));
            }
            on_session(session, peer);
        };
        accept_sessions(door, self.sessions.clone(), open_timeout, link, on_session).await;
    }
}

/// Dials over one transport to one address.
pub enum WayDialer {
    Stream(Box<Dialer>),
    #[cfg(feature = "quic")]
    Quic(Box<QuicDialer>),
}

impl WayDialer {
    async fn connect(&self, crypto: &Crypto) -> io::Result<Opened> {
        match self {
            Self::Stream(d) => channel::connect(d, crypto, &[]).await.map(Opened::Link),
            #[cfg(feature = "quic")]
            Self::Quic(d) => d.connect().await.map(Opened::Quic),
        }
    }
}

/// One way to the other side: an address of it over one transport.
struct Way {
    kind: TransportKind,
    /// The address as it is in the config (without the next port some transports use).
    remote: Arc<str>,
    dialer: WayDialer,
}

impl Way {
    fn via(&self) -> Via {
        Via {
            transport: self.kind.name(),
            remote: self.remote.clone(),
        }
    }
}

/// What is known about a way.
#[derive(Debug, Clone, Default)]
struct Record {
    /// Sessions that dropped soon after coming up, in a row.
    strikes: u32,
    last_strike: Option<Instant>,
    /// Left alone until then.
    resting: Option<Instant>,
    /// How many times in a row it was left alone.
    rests: u32,
}

struct State {
    /// The way in use: where the next connect starts.
    current: usize,
    /// When it was taken into use, or a better one was tried last.
    since: Instant,
    records: Vec<Record>,
    /// The sessions that are up: their way, and since when.
    live: Vec<(usize, Instant, Arc<Session>)>,
}

/// The dialing side of a tunnel with several ways (see the module's description).
pub struct Ways {
    plan: Arc<Plan>,
    ways: Vec<Arc<Way>>,
    state: Mutex<State>,
    /// Counts the moves back to a better way: every session is then made again over it.
    moves: watch::Sender<u64>,
    timing: Timing,
}

impl Ways {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The order a connect tries the ways in: the one in use, the others as listed, and
    /// last the ones that are left alone (better than nothing when all else fails).
    fn order(&self) -> Vec<usize> {
        self.settle();
        let state = self.lock();
        let now = Instant::now();
        let mut order: Vec<usize> = (0..self.ways.len()).collect();
        order.sort_by_key(|i| {
            let resting = state.records[*i].resting.is_some_and(|until| until > now);
            (resting, *i != state.current, *i)
        });
        order
    }

    fn use_way(&self, at: usize) {
        let mut state = self.lock();
        if state.current != at {
            (state.current, state.since) = (at, Instant::now());
            let Via { transport, remote } = self.ways[at].via();
            info!(transport, %remote, "now using this way");
        }
    }

    /// The order the ways of `wanted` (best first) are started in: the first one, then one
    /// transport on every address before the next transport, so another address gets its turn
    /// soon when the first one is dead for all of them.
    fn starts(&self, wanted: &[usize]) -> VecDeque<usize> {
        let kinds = self
            .ways
            .iter()
            .take_while(|w| w.remote == self.ways[0].remote);
        let kinds = kinds.count();
        let state = self.lock();
        let now = Instant::now();
        let mut starts: Vec<usize> = (0..wanted.len()).collect();
        starts.sort_by_key(|rank| {
            let at = wanted[*rank];
            let resting = state.records[at].resting.is_some_and(|until| until > now);
            (*rank != 0, resting, at % kinds, at)
        });
        starts.into()
    }

    /// Connects over the best way that gets through. They are started one after another; when
    /// one gets through, the better ones that had no time yet get it ([`Timing::patience`]),
    /// all at once, before it is taken.
    async fn connect(&self, wait: Duration) -> io::Result<Session> {
        // However many ways there are, the last one gets its turn too.
        let turns = u32::try_from(self.ways.len()).unwrap_or(u32::MAX);
        let all = self.timing.stagger.saturating_mul(turns) + self.timing.attempt;
        let deadline = Instant::now() + wait.max(all);
        // From here on a way is its place in `wanted`.
        let wanted = self.order();
        let mut starts = self.starts(&wanted);
        let mut started: Vec<Option<Instant>> = vec![None; wanted.len()];
        let mut failed = vec![false; wanted.len()];
        // Dropped on return, the set ends the tries that are still going.
        let mut tries = JoinSet::new();
        let mut best: Option<(usize, Opened)> = None;
        let mut last = None;
        let mut next_start = Instant::now();
        loop {
            let now = Instant::now();
            // Once one got through only the better ones are of interest, and they start now.
            let limit = best.as_ref().map_or(wanted.len(), |(rank, _)| *rank);
            starts.retain(|rank| *rank < limit);
            // With nothing under way there is nothing to wait for either.
            while !starts.is_empty() && (best.is_some() || now >= next_start || tries.is_empty()) {
                let rank = starts.pop_front().expect("not empty");
                let way = self.ways[wanted[rank]].clone();
                let (crypto, limit) = (self.plan.crypto.clone(), self.timing.attempt);
                tries.spawn(async move {
                    let done = timeout(limit, way.dialer.connect(&crypto))
                        .await
                        .unwrap_or_else(|_| {
                            Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("{} handshake timed out", way.kind.name()),
                            ))
                        });
                    (rank, done)
                });
                started[rank] = Some(now);
                next_start = now + self.timing.stagger;
            }
            let until = if let Some((rank, _)) = &best {
                // Until the last of the better ones had its time.
                let open = (0..*rank)
                    .filter(|r| !failed[*r])
                    .filter_map(|r| started[r]);
                let until = open.max().map(|at| at + self.timing.patience);
                match until.filter(|until| *until > now) {
                    Some(until) => until,
                    None => {
                        let (rank, opened) = best.take().expect("checked");
                        let at = wanted[rank];
                        self.use_way(at);
                        return Ok(self.plan.session(opened, Some(self.ways[at].via())));
                    }
                }
            } else if now >= deadline {
                return Err(last.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "handshake timed out")
                }));
            } else if tries.is_empty() {
                return Err(last.unwrap_or_else(|| io::Error::other("no way to try")));
            } else if starts.is_empty() {
                deadline
            } else {
                next_start.min(deadline)
            };
            tokio::select! {
                Some(done) = tries.join_next() => match done {
                    Ok((rank, Ok(opened))) => {
                        if best.as_ref().map_or(true, |(other, _)| rank < *other) {
                            best = Some((rank, opened));
                        }
                    }
                    Ok((rank, Err(e))) => {
                        failed[rank] = true;
                        let Via { transport, remote } = self.ways[wanted[rank]].via();
                        debug!(transport, %remote, error = %e, "could not connect over this way");
                        last = Some(e);
                    }
                    Err(e) => last = Some(io::Error::other(e)),
                },
                () = tokio::time::sleep_until(until) => {}
            }
        }
    }

    fn index_of(&self, session: &Session) -> Option<usize> {
        let via = session.via()?;
        self.ways
            .iter()
            .position(|w| w.kind.name() == via.transport && w.remote == via.remote)
    }

    /// Remembers a session that came up, for how it ends.
    fn watch(&self, session: &Arc<Session>) {
        if let Some(at) = self.index_of(session) {
            let live = &mut self.lock().live;
            live.push((at, Instant::now(), session.clone()));
        }
    }

    /// Counts the sessions that ended since the last look. Every connect starts with this
    /// (a session that drops is made again at once), so it knows about the drop it is for.
    fn settle(&self) {
        let ended: Vec<_> = {
            let mut state = self.lock();
            let (ended, live) = std::mem::take(&mut state.live)
                .into_iter()
                .partition(|(_, _, session)| session.is_closed());
            state.live = live;
            ended
        };
        for (at, since, session) in ended {
            // Not the ones this side ended itself (a planned replacement).
            if !session.closed_locally() {
                self.ended(at, since.elapsed());
            }
        }
    }

    fn ended(&self, at: usize, lived: Duration) {
        let now = Instant::now();
        let mut state = self.lock();
        let record = &mut state.records[at];
        if lived >= self.timing.short {
            record.strikes = 0;
            // It held long enough to be trusted again from the start.
            if lived >= self.timing.rest {
                record.rests = 0;
            }
            return;
        }
        if record.last_strike.is_some_and(|t| now - t < TOGETHER) {
            return;
        }
        record.last_strike = Some(now);
        record.strikes += 1;
        if record.strikes >= 2 {
            self.leave(&mut state, at);
        }
    }

    /// Leaves a way alone for a while.
    fn leave(&self, state: &mut State, at: usize) {
        let record = &mut state.records[at];
        let rest = (self.timing.rest * 2u32.saturating_pow(record.rests.min(16)))
            .min(self.timing.rest_max);
        record.strikes = 0;
        record.rests += 1;
        record.resting = Some(Instant::now() + rest);
        let Via { transport, remote } = self.ways[at].via();
        warn!(
            transport, %remote, minutes = rest.as_secs() / 60,
            "connections over this way keep dropping, leaving it alone for a while"
        );
    }

    /// The ways better than the one in use that may be tried now; none before it is time.
    fn better(&self) -> Vec<usize> {
        self.settle();
        let mut state = self.lock();
        let now = Instant::now();
        if state.current == 0 || now - state.since < self.timing.retry {
            return Vec::new();
        }
        state.since = now;
        (0..state.current)
            .filter(|i| state.records[*i].resting.map_or(true, |until| until <= now))
            .collect()
    }

    /// Tries the better ways every now and then, for as long as the tunnel runs. `open`
    /// puts a session to work, like any other: users' new connections go over it, which is
    /// the only test that shows whether they get through.
    async fn come_back<F>(self: Arc<Self>, open: F)
    where
        F: Fn(Session) -> Arc<Session>,
    {
        loop {
            sleep(self.timing.retry / 20).await;
            for at in self.better() {
                let way = &self.ways[at];
                let connect = way.dialer.connect(&self.plan.crypto);
                let Ok(Ok(opened)) = timeout(self.timing.attempt, connect).await else {
                    continue;
                };
                let Via { transport, remote } = way.via();
                debug!(transport, %remote, "trying a better way");
                let session = open(self.plan.session(opened, Some(way.via())));
                if timeout(self.timing.hold, session.closed()).await.is_ok() {
                    self.leave(&mut self.lock(), at);
                    continue;
                }
                self.use_way(at);
                self.moves.send_modify(|n| *n += 1);
                // The tunnel's own sessions are made again now; this one was extra.
                tokio::spawn(async move {
                    sleep(Duration::from_secs(5)).await;
                    session.drain().await;
                });
                break;
            }
        }
    }
}

/// The dialing side of a tunnel: one transport to one address, a named member (`mux.spread`
/// or `multi`), or several ways (`auto` or `fallback_remotes`).
pub enum Dial {
    One(Arc<Plan>, WayDialer),
    Fixed(Arc<Plan>, TransportKind, WayDialer),
    Many(Arc<Ways>),
}

impl Dial {
    /// `remotes`: the addresses of the other side, the one to prefer first.
    pub fn new(plan: Arc<Plan>, remotes: &[&str]) -> io::Result<Self> {
        match (remotes, plan.settings.kind) {
            (_, TransportKind::Auto) => Self::many(plan, remotes, TIMING),
            ([addr], kind) => {
                let dialer = plan.dialer(kind, addr)?;
                Ok(Self::One(plan, dialer))
            }
            _ => Self::many(plan, remotes, TIMING),
        }
    }

    /// One transport that reports its name on each connected session (`mux.spread` or a
    /// `multi` member), so `status` shows which transports carry the sessions.
    pub fn fixed(plan: Arc<Plan>, kind: TransportKind, addr: &str) -> io::Result<Self> {
        let dialer = plan.dialer(kind, addr)?;
        Ok(Self::Fixed(plan, kind, dialer))
    }

    /// The dialers a tunnel keeps sessions with: one (`Dial::One` or `Dial::Many`), or with
    /// `mux.spread` on `auto`, one `Dial::Fixed` per chosen auto transport.
    pub fn dialers(
        plan: Arc<Plan>,
        remotes: &[&str],
        spread: bool,
        connections: usize,
    ) -> io::Result<Vec<(Arc<Self>, usize)>> {
        if plan.settings.kind == TransportKind::Auto && spread {
            let first = remotes.first().copied().unwrap_or_default();
            let each = spread_connections(connections, plan.kinds.len());
            let mut dials = Vec::with_capacity(plan.kinds.len());
            for &kind in &plan.kinds {
                let at = addr_for(kind, first)?;
                dials.push((Arc::new(Self::fixed(plan.clone(), kind, &at)?), each));
            }
            Ok(dials)
        } else {
            Ok(vec![(Arc::new(Self::new(plan, remotes)?), connections)])
        }
    }

    fn many(plan: Arc<Plan>, remotes: &[&str], timing: Timing) -> io::Result<Self> {
        let auto = plan.settings.kind == TransportKind::Auto;
        let own = [plan.settings.kind];
        let kinds = if auto { &plan.kinds[..] } else { &own };
        let mut ways = Vec::new();
        for remote in remotes {
            for &kind in kinds {
                let at = if auto {
                    addr_for(kind, remote)?
                } else {
                    (*remote).to_owned()
                };
                ways.push(Arc::new(Way {
                    kind,
                    remote: (*remote).into(),
                    dialer: plan.dialer(kind, &at)?,
                }));
            }
        }
        let state = State {
            current: 0,
            since: Instant::now(),
            records: vec![Record::default(); ways.len()],
            live: Vec::new(),
        };
        Ok(Self::Many(Arc::new(Ways {
            plan,
            ways,
            state: Mutex::new(state),
            moves: watch::channel(0).0,
            timing,
        })))
    }

    /// Connects, authenticates and starts a session, within `wait` (several ways take longer
    /// when that is not enough to try each). Of several, the session names the way that got
    /// through; the last error, if none did.
    pub async fn connect(&self, wait: Duration) -> io::Result<Session> {
        match self {
            Self::One(plan, dialer) => timeout(wait, dialer.connect(&plan.crypto))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))?
                .map(|opened| plan.session(opened, None)),
            Self::Fixed(plan, kind, dialer) => timeout(wait, dialer.connect(&plan.crypto))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("{} handshake timed out", kind.name()),
                    )
                })?
                .map(|opened| plan.session(opened, Some(Via::accepted(kind.name())))),
            Self::Many(ways) => ways.connect(wait).await,
        }
    }

    /// To be told of every session that comes up over a link of [`Dial::connect`].
    pub fn watch(&self, session: &Arc<Session>) {
        if let Self::Many(ways) = self {
            ways.watch(session);
        }
    }

    /// Changes when every session is to be made again (over a better way, see
    /// [`crate::session::maintain`]).
    pub fn moves(&self) -> Option<watch::Receiver<u64>> {
        match self {
            Self::One(..) | Self::Fixed(..) => None,
            Self::Many(ways) => Some(ways.moves.subscribe()),
        }
    }

    /// The task that takes the tunnel back to a better way; `None` when there is nothing to
    /// go back to.
    pub fn come_back<F>(&self, open: F) -> Option<impl Future<Output = ()> + Send>
    where
        F: Fn(Session) -> Arc<Session> + Send + Sync + 'static,
    {
        match self {
            Self::One(..) | Self::Fixed(..) => None,
            Self::Many(ways) => Some(ways.clone().come_back(open)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Encryption, Profile};
    #[cfg(feature = "quic")]
    use crate::config::{MuxSettings, QuicConfig};
    use crate::crypto::ReplayFilter;
    use crate::mux::tests::config;
    use crate::session::maintain;
    use std::collections::{hash_map::Entry, HashMap};
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
    use tokio::task::JoinHandle;

    const TOKEN: &str = "auto-test-token-0123456789";
    const FOREVER: Duration = Duration::from_secs(3600);

    /// Everything happens in moments.
    const QUICK: Timing = Timing {
        attempt: Duration::from_secs(4),
        stagger: Duration::from_millis(700),
        patience: Duration::from_millis(1400),
        short: Duration::from_secs(5),
        rest: Duration::from_secs(60),
        rest_max: Duration::from_secs(600),
        retry: Duration::from_secs(1),
        hold: Duration::from_millis(700),
    };

    /// A port that is free for TCP and UDP, with the next two free for TCP.
    async fn ports() -> (TcpListener, u16) {
        loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = tcp.local_addr().unwrap().port();
            if port < u16::MAX - 1
                && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
                && std::net::TcpListener::bind(("127.0.0.1", port + 1)).is_ok()
                && std::net::TcpListener::bind(("127.0.0.1", port + 2)).is_ok()
            {
                return (tcp, port);
            }
        }
    }

    fn crypto() -> Crypto {
        Crypto::new(TOKEN, Encryption::Auto).with_mux(true)
    }

    /// What each side of a test tunnel over `kind` connects or listens with, QUIC included.
    fn plan(kind: TransportKind, side: Side) -> Arc<Plan> {
        plan_of(base(kind), side)
    }

    fn plan_of(settings: Settings, side: Side) -> Arc<Plan> {
        plan_with(settings, side, KINDS.to_vec())
    }

    fn plan_with(settings: Settings, side: Side, kinds: Vec<TransportKind>) -> Arc<Plan> {
        let tuning = Tuning::for_profile(Profile::Balanced);
        #[cfg(feature = "quic")]
        let quic = {
            let own = with_transport_quic();
            let quic = QuicConfig {
                obfs: true,
                ..QuicConfig::default()
            };
            Some(QuicPlan {
                settings: QuicSettings::new(crypto().psk(), &quic, &own, &tuning).unwrap(),
                sni: None,
            })
        };
        Arc::new(Plan {
            settings,
            kinds,
            token: TOKEN.into(),
            #[cfg(feature = "quic")]
            quic,
            tuning,
            crypto: crypto(),
            side,
            // Pinging as fast as a tunnel with several ways does.
            sessions: SessionConfig {
                keepalive: Duration::from_secs(PING_SECS),
                ..config()
            },
        })
    }

    /// The mux settings of an `auto` tunnel (for QUIC's timeouts).
    #[cfg(feature = "quic")]
    fn with_transport_quic() -> MuxSettings {
        Config::parse(&format!(
            "role = \"exit\"\nmode = \"reverse\"\n[tunnel]\ntransport = \"auto\"\n\
             remote = \"127.0.0.1:1000\"\ntoken = \"{TOKEN}\"\n"
        ))
        .unwrap()
        .mux()
    }

    /// The accepting side of one transport of an `auto` tunnel on `addr`; it drops each
    /// session after `lives`.
    async fn serve(kind: TransportKind, addr: &str, lives: Duration) -> JoinHandle<()> {
        let plan = plan(TransportKind::Auto, Side::Server);
        let at = addr_for(kind, addr).unwrap();
        // Another test's connection may hold the port for a moment.
        let mut tries = 0;
        let door = loop {
            match plan.bind(kind, &at).await {
                Ok(door) => break door,
                Err(e) if tries == 50 => panic!("{at}: {e}"),
                Err(_) => tries += 1,
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let hold = move |session: Session| {
            tokio::spawn(async move {
                let _ = timeout(lives, session.closed()).await;
            });
        };
        tokio::spawn(async move {
            #[cfg_attr(not(feature = "quic"), allow(clippy::infallible_destructuring_match))]
            let listener = match door {
                Door::Stream(listener) => listener,
                #[cfg(feature = "quic")]
                Door::Quic(door) => {
                    let link = Default::default();
                    return plan
                        .accept_quic(door, "quic", link, move |s, _| hold(s))
                        .await;
                }
            };
            let replay = Arc::new(ReplayFilter::default());
            while let Ok((incoming, _)) = listener.accept().await {
                let (replay, plan) = (replay.clone(), plan.clone());
                tokio::spawn(async move {
                    // A try that another way overtook ends here.
                    let wait = plan.tuning.handshake_timeout;
                    if let Ok(link) = channel::accept(incoming, &crypto(), &replay, wait).await {
                        hold(plan.accepted(link, "test"));
                    }
                });
            }
        })
    }

    fn dial(remotes: &[&str], timing: Timing) -> Dial {
        dial_over(TransportKind::Auto, remotes, timing)
    }

    fn dial_over(kind: TransportKind, remotes: &[&str], timing: Timing) -> Dial {
        Dial::many(plan(kind, Side::Client), remotes, timing).unwrap()
    }

    /// The settings of a tunnel whose transport is `kind`.
    fn base(kind: TransportKind) -> Settings {
        Settings {
            kind,
            ..Settings::default()
        }
    }

    /// Keeps one session up the way a tunnel does, and tells of each that comes up.
    fn keep(dial: Dial) -> UnboundedReceiver<Arc<Session>> {
        let dial = Arc::new(dial);
        let (tx, up) = unbounded_channel();
        tokio::spawn(dial.come_back(Arc::new).unwrap());
        let d = dial.clone();
        let connect = move || {
            let d = d.clone();
            async move { d.connect(Duration::from_secs(20)).await }
        };
        let moves = dial.moves();
        tokio::spawn(maintain(
            "peer",
            Default::default(),
            connect,
            None,
            moves,
            move |s| {
                dial.watch(&s);
                let _ = tx.send(s);
            },
        ));
        up
    }

    async fn next(up: &mut UnboundedReceiver<Arc<Session>>) -> Arc<Session> {
        timeout(Duration::from_secs(15), up.recv())
            .await
            .expect("a session comes up")
            .unwrap()
    }

    #[test]
    fn each_transport_has_its_own_address_and_settings() {
        assert_eq!(
            addr_for(TransportKind::Tcpmux, "1.2.3.4:3080").unwrap(),
            "1.2.3.4:3080"
        );
        assert_eq!(
            addr_for(TransportKind::Kcp, "1.2.3.4:3080").unwrap(),
            "1.2.3.4:3080"
        );
        assert_eq!(
            addr_for(TransportKind::Ws, "[::1]:3080").unwrap(),
            "[::1]:3081"
        );
        assert_eq!(
            addr_for(TransportKind::Quic, "[::1]:3080").unwrap(),
            "[::1]:3081"
        );
        assert_eq!(
            addr_for(TransportKind::Wss, "[::1]:3080").unwrap(),
            "[::1]:3082"
        );
        assert!(addr_for(TransportKind::Ws, "no-port").is_err());
        let base = Settings::default();
        let ws = settings_for(&base, TransportKind::Ws, TOKEN);
        assert_eq!(ws.kind, TransportKind::Ws);
        assert!(ws.ws.is_some_and(|w| w.path.len() == 17));
        assert_ne!(ws_path(TOKEN), ws_path("another-token"));
        assert!(settings_for(&base, TransportKind::Kcp, TOKEN).ws.is_none());
    }

    /// TCP connects and then says nothing (a path that stalls it): the dialer gets through
    /// over UDP a moment later, and starts there next time.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dialer_moves_on_when_tcp_stalls() {
        let (stalled, port) = ports().await;
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stalled.accept().await {
                held.push(s);
            }
        });
        let addr = format!("127.0.0.1:{port}");
        serve(TransportKind::Kcp, &addr, FOREVER).await;
        let dial = dial(&[&addr], QUICK);
        let started = Instant::now();
        let session = dial.connect(FOREVER).await.unwrap();
        assert_eq!(session.via().unwrap().transport, "kcp");
        assert!(started.elapsed() >= QUICK.stagger, "TCP was tried first");
        // The next connect starts with it: no wait for the stalled TCP.
        let started = Instant::now();
        assert!(dial.connect(FOREVER).await.is_ok());
        assert!(started.elapsed() < QUICK.stagger);
    }

    /// TCP and KCP get nowhere (nothing of them is there): QUIC, on the next UDP port, does.
    #[cfg(feature = "quic")]
    #[tokio::test(flavor = "multi_thread")]
    async fn quic_is_one_of_the_ways() {
        let (tcp, port) = ports().await;
        drop(tcp);
        let addr = format!("127.0.0.1:{port}");
        serve(TransportKind::Quic, &addr, FOREVER).await;
        let plan = plan_with(base(TransportKind::Auto), Side::Client, CHOICES.to_vec());
        let mut up = keep(Dial::many(plan, &[&addr], QUICK).unwrap());
        let over_quic = next(&mut up).await;
        assert_eq!(over_quic.via().unwrap().transport, "quic");
        // And it is left for a better one when that works.
        serve(TransportKind::Tcpmux, &addr, FOREVER).await;
        assert_eq!(next(&mut up).await.via().unwrap().transport, "tcpmux");
        timeout(Duration::from_secs(5), over_quic.closed())
            .await
            .unwrap();
        assert!(over_quic.closed_locally(), "retired, not lost");
    }

    /// An address where everything is swallowed without a word: all of its ports are held.
    async fn silent() -> (String, impl Sized) {
        let (tcp, port) = ports().await;
        let held = (
            std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap(),
            std::net::UdpSocket::bind(("127.0.0.1", port + 1)).unwrap(),
            std::net::TcpListener::bind(("127.0.0.1", port + 1)).unwrap(),
            std::net::TcpListener::bind(("127.0.0.1", port + 2)).unwrap(),
        );
        (format!("127.0.0.1:{port}"), (tcp, held))
    }

    /// With every transport chosen and the first address silent for all of them, the next one
    /// is not kept waiting for each in turn.
    #[cfg(feature = "quic")]
    #[tokio::test(flavor = "multi_thread")]
    async fn many_transports_do_not_slow_the_move_to_the_next_address() {
        let (first, _held) = silent().await;
        let (tcp, port) = ports().await;
        drop(tcp);
        let second = format!("127.0.0.1:{port}");
        serve(TransportKind::Tcpmux, &second, FOREVER).await;
        let plan = plan_with(base(TransportKind::Auto), Side::Client, CHOICES.to_vec());
        let dial = Dial::many(plan, &[&first, &second], TIMING).unwrap();
        let started = Instant::now();
        let session = dial.connect(FOREVER).await.unwrap();
        assert_eq!(&*session.via().unwrap().remote, second);
        let took = started.elapsed();
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    /// The second address gets through sooner, but the first one still can over a transport
    /// that is further down the list: the first address is what the user wants.
    #[cfg(feature = "quic")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_better_way_wins_over_one_that_was_sooner() {
        let (tcp, first) = ports().await;
        let (tcp2, second) = ports().await;
        drop(tcp2);
        let (first, second) = (format!("127.0.0.1:{first}"), format!("127.0.0.1:{second}"));
        serve(TransportKind::Tcpmux, &second, FOREVER).await;
        serve(TransportKind::Wss, &first, FOREVER).await;
        let plan = plan_with(base(TransportKind::Auto), Side::Client, CHOICES.to_vec());
        let dial = Dial::many(plan, &[&first, &second], QUICK).unwrap();
        let session = dial.connect(FOREVER).await.unwrap();
        let via = session.via().unwrap();
        assert_eq!((via.transport, &*via.remote), ("wss", first.as_str()));
        drop(tcp);
    }

    /// The first address is dead: the next in the user's order is used, and named.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_address_is_used_when_the_first_is_dead() {
        let (tcp, dead) = ports().await;
        drop(tcp);
        let (tcp, port) = ports().await;
        drop(tcp);
        let (dead, live) = (format!("127.0.0.1:{dead}"), format!("127.0.0.1:{port}"));
        serve(TransportKind::Tcpmux, &live, FOREVER).await;
        let dial = dial(&[&dead, &live], QUICK);
        let session = dial.connect(FOREVER).await.unwrap();
        let via = session.via().unwrap();
        assert_eq!((via.transport, &*via.remote), ("tcpmux", live.as_str()));
        // With every way dead the error comes back, without waiting for the deadline.
        let none = self::dial(&[&dead], QUICK);
        let failed = timeout(Duration::from_secs(10), none.connect(FOREVER)).await;
        assert!(failed.unwrap().is_err());
    }

    /// Networks that swallow everything (a filtered IPv4, say) answer nothing at all: each
    /// way takes its time, and the last address is still reached.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_last_address_is_reached_when_the_others_swallow_everything() {
        let mut silent = Vec::new();
        let mut remotes = Vec::new();
        for _ in 0..2 {
            let (tcp, port) = ports().await;
            let udp = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
            let ws = std::net::TcpListener::bind(("127.0.0.1", port + 1)).unwrap();
            silent.push((tcp, udp, ws));
            remotes.push(format!("127.0.0.1:{port}"));
        }
        let (tcp, port) = ports().await;
        drop(tcp);
        remotes.push(format!("127.0.0.1:{port}"));
        serve(TransportKind::Tcpmux, &remotes[2], FOREVER).await;
        let remotes: Vec<&str> = remotes.iter().map(String::as_str).collect();
        let dial = dial(&remotes, QUICK);
        let session = dial.connect(Duration::from_secs(2)).await.unwrap();
        assert_eq!(&*session.via().unwrap().remote, remotes[2]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_transport_that_drops_every_session_is_left() {
        let (tcp, port) = ports().await;
        drop(tcp);
        let addr = format!("127.0.0.1:{port}");
        serve(TransportKind::Tcpmux, &addr, Duration::from_millis(1200)).await;
        serve(TransportKind::Kcp, &addr, FOREVER).await;
        let mut up = keep(dial(&[&addr], QUICK));
        let mut seen = Vec::new();
        while seen.last() != Some(&"kcp") {
            seen.push(next(&mut up).await.via().unwrap().transport);
            assert!(seen.len() < 6, "sessions came up over {seen:?}");
        }
        // It is resting: nothing goes back to it.
        assert!(timeout(Duration::from_secs(3), up.recv()).await.is_err());
    }

    /// The first address comes back: the tunnel returns to it, and the session over the
    /// other one is only closed after the new one is up.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_tunnel_goes_back_to_the_first_address() {
        let (tcp, first) = ports().await;
        drop(tcp);
        let (tcp, second) = ports().await;
        drop(tcp);
        let (first, second) = (format!("127.0.0.1:{first}"), format!("127.0.0.1:{second}"));
        serve(TransportKind::Tcpmux, &second, FOREVER).await;
        let mut up = keep(dial(&[&first, &second], QUICK));
        let backup = next(&mut up).await;
        assert_eq!(&*backup.via().unwrap().remote, second);
        serve(TransportKind::Tcpmux, &first, FOREVER).await;
        let home = next(&mut up).await;
        assert_eq!(&*home.via().unwrap().remote, first);
        timeout(Duration::from_secs(5), backup.closed())
            .await
            .unwrap();
        assert!(backup.closed_locally(), "retired, not lost");
        assert!(!home.is_closed());
    }

    /// A tunnel over one transport of its own moves between its addresses the same way, and
    /// never to another transport or port.
    #[tokio::test(flavor = "multi_thread")]
    async fn one_transport_moves_between_its_addresses_and_back() {
        let (tcp, first) = ports().await;
        drop(tcp);
        let (tcp, second) = ports().await;
        drop(tcp);
        let (first, second) = (format!("127.0.0.1:{first}"), format!("127.0.0.1:{second}"));
        // TCP answers on the first address, which is nothing to a KCP tunnel.
        serve(TransportKind::Tcpmux, &first, FOREVER).await;
        serve(TransportKind::Kcp, &second, FOREVER).await;
        let mut up = keep(dial_over(TransportKind::Kcp, &[&first, &second], QUICK));
        let backup = next(&mut up).await;
        let via = backup.via().unwrap();
        assert_eq!((via.transport, &*via.remote), ("kcp", second.as_str()));
        serve(TransportKind::Kcp, &first, FOREVER).await;
        let home = next(&mut up).await;
        let via = home.via().unwrap();
        assert_eq!((via.transport, &*via.remote), ("kcp", first.as_str()));
    }

    /// A path to `to` that passes everything until it is cut; from then on it swallows all of
    /// it without a word, as a filtered network does (nothing is closed or refused).
    async fn path(kind: TransportKind, to: &str) -> (String, Arc<AtomicBool>) {
        let (tcp, port) = ports().await;
        let (cut, to) = (Arc::new(AtomicBool::new(false)), to.to_owned());
        let is_cut = cut.clone();
        if matches!(kind, TransportKind::Kcp | TransportKind::Quic) {
            drop(tcp);
            let front = Arc::new(UdpSocket::bind(("127.0.0.1", port)).await.unwrap());
            tokio::spawn(async move {
                let mut backs: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
                let mut buf = vec![0; 65_536];
                loop {
                    let Ok((n, from)) = front.recv_from(&mut buf).await else {
                        continue;
                    };
                    if is_cut.load(Relaxed) {
                        continue;
                    }
                    if let Entry::Vacant(slot) = backs.entry(from) {
                        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        back.connect(&to).await.unwrap();
                        slot.insert(back.clone());
                        let (front, is_cut) = (front.clone(), is_cut.clone());
                        tokio::spawn(async move {
                            let mut buf = vec![0; 65_536];
                            while let Ok(n) = back.recv(&mut buf).await {
                                if !is_cut.load(Relaxed) {
                                    let _ = front.send_to(&buf[..n], from).await;
                                }
                            }
                        });
                    }
                    let _ = backs[&from].send(&buf[..n]).await;
                }
            });
        } else {
            tokio::spawn(async move {
                while let Ok((user, _)) = tcp.accept().await {
                    let (to, is_cut) = (to.clone(), is_cut.clone());
                    tokio::spawn(async move {
                        let (ur, uw) = user.into_split();
                        let (sr, sw) = TcpStream::connect(&to).await.unwrap().into_split();
                        let pass = |mut from: OwnedReadHalf, mut to: OwnedWriteHalf| {
                            let is_cut = is_cut.clone();
                            async move {
                                let mut buf = vec![0; 16_384];
                                loop {
                                    let n = from.read(&mut buf).await.unwrap_or(0);
                                    if is_cut.load(Relaxed) {
                                        // Held open, and silent.
                                        std::future::pending::<()>().await;
                                    }
                                    if n == 0 || to.write_all(&buf[..n]).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        };
                        tokio::join!(pass(ur, sw), pass(sr, uw));
                    });
                }
            });
        }
        (format!("127.0.0.1:{port}"), cut)
    }

    /// The first address works, and is then cut without a word while the tunnel uses it: with
    /// the timing of a real tunnel the next address has taken over some seconds later.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_address_that_is_cut_in_use_is_left_for_the_next() {
        for kind in [
            TransportKind::Tcpmux,
            TransportKind::Ws,
            TransportKind::Kcp,
            #[cfg(feature = "quic")]
            TransportKind::Quic,
        ] {
            let mut servers = Vec::new();
            for _ in 0..2 {
                let (tcp, port) = ports().await;
                drop(tcp);
                let addr = format!("127.0.0.1:{port}");
                serve(kind, &addr, FOREVER).await;
                servers.push(addr_for(kind, &addr).unwrap());
            }
            let (first, cut) = path(kind, &servers[0]).await;
            let settings = settings_for(&Settings::default(), kind, TOKEN);
            let remotes = [first.as_str(), servers[1].as_str()];
            let mut up = keep(Dial::new(plan_of(settings, Side::Client), &remotes).unwrap());
            let on_first = next(&mut up).await;
            assert_eq!(&*on_first.via().unwrap().remote, first, "{kind:?}");
            sleep(Duration::from_secs(1)).await;
            cut.store(true, Relaxed);
            let since = Instant::now();
            let on_second = next(&mut up).await;
            let took = since.elapsed();
            assert_eq!(&*on_second.via().unwrap().remote, servers[1], "{kind:?}");
            assert!(took < Duration::from_secs(12), "{kind:?}: {took:?}");
        }
    }

    #[test]
    fn a_tunnel_has_a_way_for_each_transport_on_each_address() {
        let ways = |kind, remotes: &[&str]| match Dial::new(plan(kind, Side::Client), remotes) {
            Ok(Dial::One(..)) => 1,
            Ok(Dial::Fixed(..)) => 1,
            Ok(Dial::Many(ways)) => ways.ways.len(),
            Err(e) => panic!("{e}"),
        };
        let two = ["127.0.0.1:1000", "[::1]:1000"];
        assert_eq!(ways(TransportKind::Auto, &two[..1]), 3);
        assert_eq!(ways(TransportKind::Auto, &two), 6);
        for kind in [
            TransportKind::Tcpmux,
            TransportKind::Ws,
            TransportKind::Wss,
            TransportKind::Kcp,
            #[cfg(feature = "quic")]
            TransportKind::Quic,
        ] {
            let one = Dial::new(plan(kind, Side::Client), &two[..1]).unwrap();
            assert!(matches!(one, Dial::One(..)), "{kind:?}");
            assert_eq!(ways(kind, &two), 2, "{kind:?}");
        }
    }

    #[test]
    fn a_way_is_left_alone_longer_each_time_and_trusted_again_when_it_holds() {
        let Dial::Many(ways) = dial(&["127.0.0.1:1000"], TIMING) else {
            unreachable!()
        };
        let resting = |ways: &Ways| ways.lock().records[0].resting.map(|t| t - Instant::now());
        // One short session is an accident, and several that fall together are one.
        ways.ended(0, Duration::from_secs(5));
        ways.ended(0, Duration::from_secs(5));
        assert!(resting(&ways).is_none());
        assert_eq!(ways.order(), [0, 1, 2]);
        // One that held in between starts the count again.
        ways.ended(0, TIMING.short);
        assert_eq!(ways.lock().records[0].strikes, 0);

        let minutes = |ways: &Ways| resting(ways).unwrap().as_secs_f64() / 60.0;
        for want in [10.0, 20.0, 40.0, 80.0, 120.0, 120.0] {
            ways.leave(&mut ways.lock(), 0);
            assert!((minutes(&ways) - want).abs() < 0.1, "{}", minutes(&ways));
        }
        // It goes to the end of the list, but is still there when nothing else works.
        assert_eq!(ways.order(), [1, 2, 0]);
        ways.ended(0, TIMING.rest);
        ways.leave(&mut ways.lock(), 0);
        assert!((minutes(&ways) - 10.0).abs() < 0.1);
    }
}
