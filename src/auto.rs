//! `transport = "auto"` (*smart* in the panel): one tunnel that keeps working when a network
//! stalls one way of getting through.
//!
//! The accepting side listens on all of [`KINDS`] at once: `tcpmux` on TCP port P, `kcp` on
//! UDP port P and `ws` on TCP port P+1. The dialing side has a list of *ways* to try: every
//! address of the other side (`tunnel.remote`, then `tunnel.fallback_remotes`, in the
//! user's order) over each of the transports. It
//!
//! * starts with the way in use, and starts the next one too when that does not get through
//!   in [`Timing::stagger`]; the first to connect is used;
//! * leaves a way whose sessions come up and drop again soon after ([`Timing::short`]) twice
//!   in a row, for [`Timing::rest`], longer each time;
//! * goes back to a better way (one earlier in the list) once a session over it has held for
//!   [`Timing::hold`], without cutting the connections that are open: they end on the way
//!   they started on.
//!
//! Auto always multiplexes, and pings faster than the other transports, so a link that goes
//! quiet is noticed in a few seconds.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout, Instant};
use tracing::{debug, info, warn};

use crate::channel::{self, Link};
use crate::config::{TransportKind, Tuning, WsConfig};
use crate::crypto::Crypto;
use crate::session::{Session, Via};
use crate::transport::{Dialer, Listener, Settings};

/// The transports `auto` uses, in the order a dialing side tries them. Paqet is
/// deliberately absent: it needs root or CAP_NET_RAW and host firewall rules, so it is
/// never entered by automatic fallback.
pub const KINDS: [TransportKind; 3] =
    [TransportKind::Tcpmux, TransportKind::Kcp, TransportKind::Ws];

/// Seconds between mux pings of an `auto` tunnel (a silent peer is dead after twice that).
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
    stagger: Duration::from_secs(2),
    short: Duration::from_secs(60),
    rest: Duration::from_secs(10 * 60),
    rest_max: Duration::from_secs(2 * 60 * 60),
    retry: Duration::from_secs(10 * 60),
    hold: Duration::from_secs(30),
};

/// `mux.spread`: sessions to keep over each transport when the tunnel wants `total`
/// (`mux.connections`): the total shared out, rounded up, and at least one each, so a
/// spread tunnel keeps about as many sessions as a plain one.
pub fn spread_connections(total: usize) -> usize {
    total.div_ceil(KINDS.len()).max(1)
}

/// The dialers a tunnel keeps sessions with: the one of a plain or `auto` tunnel, or with
/// `spread`, one per auto transport. Each comes with how many sessions it keeps.
pub fn dialers(
    base: &Settings,
    token: &str,
    remotes: &[&str],
    tuning: &Tuning,
    auto: bool,
    spread: bool,
    connections: usize,
) -> io::Result<Vec<(Arc<Dial>, usize)>> {
    let first = remotes.first().copied().unwrap_or_default();
    Ok(if auto && spread {
        let each = spread_connections(connections);
        Dial::spread(base, token, first, tuning)?
            .into_iter()
            .map(|d| (Arc::new(d), each))
            .collect()
    } else if auto {
        vec![(
            Arc::new(Dial::auto(base, token, remotes, tuning)?),
            connections,
        )]
    } else {
        vec![(Arc::new(Dial::one(base, first, tuning)?), connections)]
    })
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
    settings.tls = None;
    settings.ws = (kind == TransportKind::Ws).then(|| WsConfig {
        path: ws_path(token),
        host: None,
        user_agent: None,
        headers: Default::default(),
        early_data: false,
        mode: crate::config::WsMode::Websocket,
    });
    settings
}

/// The address `kind` uses when the tunnel's is `addr`: `ws` is on the next port, the
/// others on the port itself (TCP and UDP).
pub fn addr_for(kind: TransportKind, addr: &str) -> io::Result<String> {
    if kind == TransportKind::Ws {
        crate::link::next_port(addr)
    } else {
        Ok(addr.to_owned())
    }
}

/// Listens for each of [`KINDS`]. Only `tcpmux` has to work: a port that is taken for the
/// others is said and left out.
pub async fn bind_all(
    base: &Settings,
    token: &str,
    addr: &str,
    tuning: &Tuning,
) -> Result<Vec<(&'static str, Listener)>> {
    let mut listeners = Vec::new();
    for kind in KINDS {
        let at = addr_for(kind, addr)?;
        let settings = settings_for(base, kind, token);
        match Listener::bind(&settings, &at, tuning).await {
            Ok(listener) => {
                info!(transport = kind.name(), addr = %at, "auto: listening");
                listeners.push((kind.name(), listener));
            }
            Err(e) if kind == KINDS[0] => {
                return Err(e)
                    .with_context(|| format!("failed to listen for tunnel connections on {at}"))
            }
            Err(e) => {
                warn!(transport = kind.name(), addr = %at, error = %e, "auto: cannot listen, this transport is left out")
            }
        }
    }
    Ok(listeners)
}

/// One way to the other side: an address of it over one transport.
struct Way {
    kind: TransportKind,
    /// The address as it is in the config (without `ws`'s next port).
    remote: Arc<str>,
    dialer: Dialer,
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

/// The dialing side of an `auto` tunnel (see the module's description).
pub struct Ways {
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
            info!(transport, %remote, "auto: now using this way");
        }
    }

    async fn connect(&self, crypto: &Crypto, wait: Duration) -> io::Result<(Link, Via)> {
        // However many ways there are, the last one gets its turn too.
        let turns = u32::try_from(self.ways.len()).unwrap_or(u32::MAX);
        let all = self.timing.stagger.saturating_mul(turns) + self.timing.attempt;
        let deadline = Instant::now() + wait.max(all);
        let mut waiting = self.order().into_iter();
        let mut tries = JoinSet::new();
        let mut last = None;
        // Dropped on return, the set ends the tries that are still going.
        loop {
            let more = match waiting.next() {
                Some(at) => {
                    let (way, crypto) = (self.ways[at].clone(), crypto.clone());
                    let limit = self.timing.attempt;
                    tries.spawn(async move {
                        let done = timeout(limit, channel::connect(&way.dialer, &crypto, &[]))
                            .await
                            .unwrap_or_else(|_| {
                                Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    format!("{} handshake timed out", way.kind.name()),
                                ))
                            });
                        (at, done)
                    });
                    true
                }
                None => false,
            };
            if !more && tries.is_empty() {
                return Err(last.unwrap_or_else(|| io::Error::other("no way to try")));
            }
            let next = async {
                if more {
                    sleep(self.timing.stagger).await
                } else {
                    std::future::pending().await
                }
            };
            tokio::select! {
                Some(done) = tries.join_next() => match done {
                    Ok((at, Ok(link))) => {
                        self.use_way(at);
                        return Ok((link, self.ways[at].via()));
                    }
                    Ok((at, Err(e))) => {
                        let Via { transport, remote } = self.ways[at].via();
                        debug!(transport, %remote, error = %e, "auto: could not connect");
                        last = Some(e);
                    }
                    Err(e) => last = Some(io::Error::other(e)),
                },
                () = next => {}
                () = tokio::time::sleep_until(deadline) => {
                    return Err(last.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::TimedOut, "handshake timed out")
                    }));
                }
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
            "auto: connections over this way keep dropping, leaving it alone for a while"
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
    /// starts a session over a link and puts it to work, like any other: users' new
    /// connections go over it, which is the only test that shows whether they get through.
    async fn come_back<F>(self: Arc<Self>, crypto: Crypto, open: F)
    where
        F: Fn(Link, Via) -> Arc<Session>,
    {
        loop {
            sleep(self.timing.retry / 20).await;
            for at in self.better() {
                let way = &self.ways[at];
                let connect = channel::connect(&way.dialer, &crypto, &[]);
                let Ok(Ok(link)) = timeout(self.timing.attempt, connect).await else {
                    continue;
                };
                let Via { transport, remote } = way.via();
                debug!(transport, %remote, "auto: trying a better way");
                let session = open(link, way.via());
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
/// or `multi`), or an `auto` tunnel's ways.
pub enum Dial {
    One(Dialer),
    Fixed(TransportKind, Dialer),
    Auto(Arc<Ways>),
}

impl Dial {
    pub fn one(settings: &Settings, addr: &str, tuning: &Tuning) -> io::Result<Self> {
        Ok(Self::One(Dialer::new(settings, addr, tuning)?))
    }

    /// One transport that reports its name from [`Self::connect`] (a `mux.spread` or
    /// `multi` member), so the status shows which transports carry the sessions.
    pub fn fixed(kind: TransportKind, dialer: Dialer) -> Self {
        Self::Fixed(kind, dialer)
    }

    /// `remotes`: the addresses of the other side, the one to prefer first.
    pub fn auto(
        base: &Settings,
        token: &str,
        remotes: &[&str],
        tuning: &Tuning,
    ) -> io::Result<Self> {
        Self::auto_with(base, token, remotes, tuning, TIMING)
    }

    fn auto_with(
        base: &Settings,
        token: &str,
        remotes: &[&str],
        tuning: &Tuning,
        timing: Timing,
    ) -> io::Result<Self> {
        let mut ways = Vec::new();
        for remote in remotes {
            for kind in KINDS {
                let at = addr_for(kind, remote)?;
                ways.push(Arc::new(Way {
                    kind,
                    remote: (*remote).into(),
                    dialer: Dialer::new(&settings_for(base, kind, token), &at, tuning)?,
                }));
            }
        }
        let state = State {
            current: 0,
            since: Instant::now(),
            records: vec![Record::default(); ways.len()],
            live: Vec::new(),
        };
        Ok(Self::Auto(Arc::new(Ways {
            ways,
            state: Mutex::new(state),
            moves: watch::channel(0).0,
            timing,
        })))
    }

    /// `mux.spread`: one dialer for each of [`KINDS`], each fixed to its transport, so
    /// sessions are kept over all of them at the same time. Each one still reports its
    /// transport from [`Self::connect`], so the status shows `kcp+tcpmux+ws`.
    pub fn spread(
        base: &Settings,
        token: &str,
        addr: &str,
        tuning: &Tuning,
    ) -> io::Result<Vec<Self>> {
        let mut dials = Vec::with_capacity(KINDS.len());
        for kind in KINDS {
            let at = addr_for(kind, addr)?;
            let dialer = Dialer::new(&settings_for(base, kind, token), &at, tuning)?;
            dials.push(Self::fixed(kind, dialer));
        }
        Ok(dials)
    }

    /// Connects and authenticates, within `wait` (an `auto` tunnel takes longer when that is
    /// not enough to try every way). For an `auto` or `multi` tunnel the way that got through
    /// comes back too; the last error, if none did.
    pub async fn connect(
        &self,
        crypto: &Crypto,
        wait: Duration,
    ) -> io::Result<(Link, Option<Via>)> {
        match self {
            Self::One(dialer) => timeout(wait, channel::connect(dialer, crypto, &[]))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))?
                .map(|link| (link, None)),
            Self::Fixed(kind, dialer) => timeout(wait, channel::connect(dialer, crypto, &[]))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("{} handshake timed out", kind.name()),
                    )
                })?
                .map(|link| (link, Some(Via::accepted(kind.name())))),
            Self::Auto(ways) => {
                let (link, via) = ways.connect(crypto, wait).await?;
                Ok((link, Some(via)))
            }
        }
    }

    /// To be told of every session that comes up over a link of [`Dial::connect`].
    pub fn watch(&self, session: &Arc<Session>) {
        if let Self::Auto(ways) = self {
            ways.watch(session);
        }
    }

    /// Changes when every session is to be made again (over a better way, see
    /// [`crate::session::maintain`]).
    pub fn moves(&self) -> Option<watch::Receiver<u64>> {
        match self {
            Self::One(_) | Self::Fixed(_, _) => None,
            Self::Auto(ways) => Some(ways.moves.subscribe()),
        }
    }

    /// The task that takes an `auto` tunnel back to a better way; `None` when there is
    /// nothing to go back to.
    pub fn come_back<F>(&self, crypto: Crypto, open: F) -> Option<impl Future<Output = ()> + Send>
    where
        F: Fn(Link, Via) -> Arc<Session> + Send + Sync + 'static,
    {
        match self {
            Self::One(_) | Self::Fixed(_, _) => None,
            Self::Auto(ways) => Some(ways.clone().come_back(crypto, open)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Encryption, Profile};
    use crate::crypto::ReplayFilter;
    use crate::mux::{tests::config, MuxSession, Side};
    use crate::session::maintain;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
    use tokio::task::JoinHandle;

    const TOKEN: &str = "auto-test-token-0123456789";
    const FOREVER: Duration = Duration::from_secs(3600);

    /// Everything happens in moments.
    const QUICK: Timing = Timing {
        attempt: Duration::from_secs(4),
        stagger: Duration::from_millis(700),
        short: Duration::from_secs(5),
        rest: Duration::from_secs(60),
        rest_max: Duration::from_secs(600),
        retry: Duration::from_secs(1),
        hold: Duration::from_millis(700),
    };

    /// A port that is free for TCP and UDP, with the next one free for TCP.
    async fn ports() -> (TcpListener, u16) {
        loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = tcp.local_addr().unwrap().port();
            if port < u16::MAX
                && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
                && std::net::TcpListener::bind(("127.0.0.1", port + 1)).is_ok()
            {
                return (tcp, port);
            }
        }
    }

    fn crypto() -> Crypto {
        Crypto::new(TOKEN, Encryption::Auto).with_mux(true)
    }

    /// The accepting side of one transport of the tunnel on `addr`; it drops each session
    /// after `lives`.
    async fn serve(kind: TransportKind, addr: &str, lives: Duration) -> JoinHandle<()> {
        let tuning = Tuning::for_profile(Profile::Balanced);
        let at = addr_for(kind, addr).unwrap();
        let settings = settings_for(&Settings::default(), kind, TOKEN);
        // Another test's connection may hold the port for a moment.
        let mut tries = 0;
        let listener = loop {
            match Listener::bind(&settings, &at, &tuning).await {
                Ok(listener) => break listener,
                Err(e) if tries == 50 => panic!("{at}: {e}"),
                Err(_) => tries += 1,
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        tokio::spawn(async move {
            let replay = Arc::new(ReplayFilter::default());
            while let Ok((incoming, _)) = listener.accept().await {
                let (replay, wait) = (replay.clone(), tuning.handshake_timeout);
                tokio::spawn(async move {
                    // A try that another way overtook ends here.
                    let Ok(link) = channel::accept(incoming, &crypto(), &replay, wait).await else {
                        return;
                    };
                    let session = MuxSession::over(link, Side::Server, config());
                    let _ = timeout(lives, session.closed()).await;
                });
            }
        })
    }

    fn dial(remotes: &[&str], timing: Timing) -> Dial {
        let tuning = Tuning::for_profile(Profile::Balanced);
        Dial::auto_with(&Settings::default(), TOKEN, remotes, &tuning, timing).unwrap()
    }

    /// Keeps one session up the way a tunnel does, and tells of each that comes up.
    fn keep(dial: Dial) -> UnboundedReceiver<Arc<Session>> {
        let dial = Arc::new(dial);
        let (tx, up) = unbounded_channel();
        let over = |link, via| {
            let session = MuxSession::over(link, Side::Client, config());
            session.set_via(via);
            session
        };
        let come_back = dial.come_back(crypto(), move |link, via| {
            Arc::new(Session::Kmux(over(link, via)))
        });
        tokio::spawn(come_back.unwrap());
        let d = dial.clone();
        let connect = move || {
            let d = d.clone();
            async move {
                let (link, via) = d.connect(&crypto(), Duration::from_secs(20)).await?;
                Ok(Session::Kmux(over(link, via.unwrap())))
            }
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
    fn ws_is_on_the_next_port_with_a_path_from_the_token() {
        assert_eq!(
            addr_for(TransportKind::Tcpmux, "0.0.0.0:4000").unwrap(),
            "0.0.0.0:4000"
        );
        assert_eq!(
            addr_for(TransportKind::Kcp, "[::]:4000").unwrap(),
            "[::]:4000"
        );
        assert_eq!(
            addr_for(TransportKind::Ws, "[2001:db8::1]:4000").unwrap(),
            "[2001:db8::1]:4001"
        );
        assert!(addr_for(TransportKind::Ws, "0.0.0.0:65535").is_err());

        let base = Settings::default();
        let ws = settings_for(&base, TransportKind::Ws, TOKEN).ws.unwrap();
        assert_eq!(ws.path.len(), 17);
        assert!(ws.path.starts_with('/'));
        assert_ne!(ws.path, ws_path("another-token"));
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
        let (_, via) = dial.connect(&crypto(), FOREVER).await.unwrap();
        assert_eq!(via.unwrap().transport, "kcp");
        assert!(started.elapsed() >= QUICK.stagger, "TCP was tried first");
        // The next connect starts with it: no wait for the stalled TCP.
        let started = Instant::now();
        assert!(dial.connect(&crypto(), FOREVER).await.is_ok());
        assert!(started.elapsed() < QUICK.stagger);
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
        let (_, via) = dial.connect(&crypto(), FOREVER).await.unwrap();
        let via = via.unwrap();
        assert_eq!((via.transport, &*via.remote), ("tcpmux", live.as_str()));
        // With every way dead the error comes back, without waiting for the deadline.
        let none = self::dial(&[&dead], QUICK);
        let crypto = crypto();
        let failed = timeout(Duration::from_secs(10), none.connect(&crypto, FOREVER)).await;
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
        let (_, via) = dial
            .connect(&crypto(), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(&*via.unwrap().remote, remotes[2]);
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

    #[test]
    fn a_way_is_left_alone_longer_each_time_and_trusted_again_when_it_holds() {
        let Dial::Auto(ways) = dial(&["127.0.0.1:1000"], TIMING) else {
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

    /// `mux.spread` keeps simultaneous sessions across all 3 transports and reports their
    /// names.
    #[tokio::test(flavor = "multi_thread")]
    async fn spread_keeps_each_transport_fixed() {
        let (tcp, port) = ports().await;
        drop(tcp);
        let addr = format!("127.0.0.1:{port}");
        let tuning = Tuning::for_profile(Profile::Balanced);
        let base = Settings::default();
        let listeners = bind_all(&base, TOKEN, &addr, &tuning).await.unwrap();
        assert_eq!(listeners.len(), 3);
        let crypto = crypto();
        for (_, listener) in listeners {
            let c = crypto.clone();
            tokio::spawn(async move {
                let replay = Arc::new(ReplayFilter::default());
                while let Ok((inc, _)) = listener.accept().await {
                    let _ = channel::accept(inc, &c, &replay, Duration::from_secs(5)).await;
                }
            });
        }
        let dials = Dial::spread(&base, TOKEN, &addr, &tuning).unwrap();
        assert_eq!(dials.len(), 3);
        let mut names = Vec::new();
        for d in dials {
            let (_, via) = d.connect(&crypto, Duration::from_secs(5)).await.unwrap();
            names.push(via.unwrap().transport);
        }
        assert_eq!(names, ["tcpmux", "kcp", "ws"]);
    }
}
