//! Session management: which sessions a tunnel has, where new streams go, and keeping
//! sessions up on the dialing side. Works for any [`Session`] kind.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{watch, Notify};
use tokio::time::{sleep, timeout_at, Instant};
use tracing::{debug, error, info, warn};

use super::{Session, SessionStream};
use crate::crypto::random_below;
use crate::stats::Peer;

const BACKOFF_MIN: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(10);
/// A session that closes sooner than this after connecting counts as a failed attempt.
const MIN_HEALTHY: Duration = Duration::from_secs(1);
/// A session that drops unexpectedly sooner than this adds a strike to its transport.
const SHORT_SESSION: Duration = Duration::from_secs(30);
/// Time between automatic decay steps of a transport's strike counter once it stays up.
const STRIKE_DECAY: Duration = Duration::from_secs(20);
/// Simultaneous drops of sessions on the same transport within this window count once.
const STRIKE_DEBOUNCE: Duration = Duration::from_secs(1);
/// How often a waiting `open` looks again (a full session may have freed a slot).
const RETRY: Duration = Duration::from_millis(100);
/// Round trips below this weigh the same: on a LAN or loopback the differences are noise,
/// and sessions there are chosen by how busy they are alone.
const RTT_FLOOR: Duration = Duration::from_millis(5);
/// Warmup age during which an unmeasured session is scored cautiously when measured ones exist.
const WARMUP_WINDOW: Duration = Duration::from_secs(4);
/// Minimum elapsed window before refreshing a transport's recent throughput sample.
const RATE_WINDOW: Duration = Duration::from_millis(500);

/// A stream opened from a [`SessionPool`], paired with the pool's id for the session it
/// came from so early transport failures can penalize that session and retry elsewhere.
#[derive(Debug)]
pub struct PooledStream {
    pub stream: SessionStream,
    pub session_id: u64,
}

struct PoolEntry {
    id: u64,
    session: Arc<Session>,
    added_at: Instant,
    /// Per-session strikes from early stream drops before the session itself has closed.
    local_strikes: u32,
}

/// Rolling health & throughput memory for one transport name in a `multi` or `spread` pool.
struct TransportHealth {
    name: &'static str,
    strikes: u32,
    last_strike: Option<Instant>,
    last_bytes: u64,
    last_sampled: Instant,
    /// Smoothed payload rate in bytes/sec across this transport's sessions.
    ewma_bps: u64,
}

impl TransportHealth {
    fn new(name: &'static str, now: Instant) -> Self {
        Self {
            name,
            strikes: 0,
            last_strike: None,
            last_bytes: 0,
            last_sampled: now,
            ewma_bps: 0,
        }
    }

    fn add_strike(&mut self, now: Instant) {
        self.decay(now);
        if self
            .last_strike
            .is_some_and(|at| now.saturating_duration_since(at) < STRIKE_DEBOUNCE)
        {
            return;
        }
        self.strikes = (self.strikes + 1).min(6);
        self.last_strike = Some(now);
    }

    fn decay(&mut self, now: Instant) {
        let Some(at) = self.last_strike else {
            return;
        };
        let elapsed = now.saturating_duration_since(at);
        if elapsed >= STRIKE_DECAY {
            let steps = (elapsed.as_secs() / STRIKE_DECAY.as_secs()) as u32;
            self.strikes = self.strikes.saturating_sub(steps);
            if self.strikes == 0 {
                self.last_strike = None;
            } else {
                self.last_strike = Some(at + STRIKE_DECAY.saturating_mul(steps));
            }
        }
    }

    fn update_throughput(&mut self, total_bytes: u64, now: Instant) {
        let dt = now.saturating_duration_since(self.last_sampled);
        if dt < RATE_WINDOW {
            return;
        }
        let delta = total_bytes.saturating_sub(self.last_bytes);
        let sample_bps = (delta as f64 / dt.as_secs_f64()) as u64;
        self.ewma_bps = if self.ewma_bps == 0 {
            sample_bps
        } else {
            (self.ewma_bps * 3 + sample_bps) / 4
        };
        self.last_bytes = total_bytes;
        self.last_sampled = now;
    }

    /// Penalty multiplier in hundredths (`100` = `1.0x`).
    fn penalty_pct(&mut self, now: Instant) -> u64 {
        self.decay(now);
        strike_penalty_pct(self.strikes)
    }

    /// Throughput affinity multiplier in hundredths (`85..=100`): transports actively
    /// sustaining higher bandwidth pull proportionally more concurrent streams so total
    /// multi-transport throughput grows.
    fn throughput_pct(&self) -> u64 {
        match self.ewma_bps {
            b if b >= 4 * 1024 * 1024 => 85,
            b if b >= 1024 * 1024 => 90,
            b if b >= 256 * 1024 => 95,
            _ => 100,
        }
    }
}

fn strike_penalty_pct(strikes: u32) -> u64 {
    match strikes {
        0 => 100,
        1 => 250,
        2 => 650,
        3 => 1600,
        _ => 3200,
    }
}

#[derive(Default)]
struct PoolState {
    next_id: u64,
    entries: Vec<PoolEntry>,
    health: Vec<TransportHealth>,
}

impl PoolState {
    fn health_mut(&mut self, name: &'static str, now: Instant) -> &mut TransportHealth {
        if let Some(pos) = self.health.iter().position(|h| h.name == name) {
            return &mut self.health[pos];
        }
        self.health.push(TransportHealth::new(name, now));
        self.health.last_mut().expect("just pushed")
    }

    /// Removes closed sessions and records strikes for any that died unexpectedly soon.
    fn reap(&mut self, now: Instant) {
        let mut dropped_transports = Vec::new();
        self.entries.retain(|entry| {
            if !entry.session.is_closed() {
                return true;
            }
            if !entry.session.closed_locally()
                && now.saturating_duration_since(entry.added_at) < SHORT_SESSION
            {
                if let Some(name) = entry.session.transport() {
                    dropped_transports.push(name);
                }
            }
            false
        });
        for name in dropped_transports {
            self.health_mut(name, now).add_strike(now);
        }
    }
}

/// The live sessions of one tunnel. New streams are balanced with fuzzy multi-metric
/// scoring across all healthy sessions and transports.
#[derive(Default)]
pub struct SessionPool {
    state: Mutex<PoolState>,
    added: Notify,
}

impl SessionPool {
    fn lock(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn add(&self, session: Arc<Session>) {
        {
            let now = Instant::now();
            let mut st = self.lock();
            st.reap(now);
            st.next_id += 1;
            let id = st.next_id;
            if let Some(name) = session.transport() {
                let _ = st.health_mut(name, now);
            }
            st.entries.push(PoolEntry {
                id,
                session,
                added_at: now,
                local_strikes: 0,
            });
        }
        self.added.notify_waiters();
    }

    /// Sessions that currently take new streams.
    pub fn available(&self) -> usize {
        let now = Instant::now();
        let mut st = self.lock();
        st.reap(now);
        st.entries
            .iter()
            .filter(|e| !e.session.is_draining())
            .count()
    }

    /// Whether there is at least one live, non-draining session not in `exclude`.
    pub fn has_alternative(&self, exclude: &[u64]) -> bool {
        let now = Instant::now();
        let mut st = self.lock();
        st.reap(now);
        st.entries
            .iter()
            .any(|e| !exclude.contains(&e.id) && !e.session.is_draining())
    }

    /// Whether `session_id` has had an unanswered ping and total receive silence for at
    /// least `limit`.
    pub fn is_session_stalled(&self, session_id: u64, limit: Duration) -> bool {
        let st = self.lock();
        st.entries
            .iter()
            .find(|e| e.id == session_id)
            .is_some_and(|e| {
                e.session.is_closed() || e.session.stalled_for().is_some_and(|d| d >= limit)
            })
    }

    /// Records that a stream on `session_id` failed due to a session/transport drop before
    /// delivering data, so subsequent streams steer away from that session and transport.
    pub fn report_stream_failure(&self, session_id: u64) {
        let now = Instant::now();
        let mut st = self.lock();
        let mut transport = None;
        if let Some(entry) = st.entries.iter_mut().find(|e| e.id == session_id) {
            entry.local_strikes = (entry.local_strikes + 1).min(6);
            transport = entry.session.transport();
        }
        if let Some(name) = transport {
            st.health_mut(name, now).add_strike(now);
        }
    }

    /// Opens a stream on the best available live session, waiting until `deadline` for one
    /// to become available. When none did because every session was full, the error is
    /// [`is_full`].
    pub async fn open(&self, syn: Bytes, deadline: Instant) -> io::Result<SessionStream> {
        self.open_tracked(syn, deadline, &[])
            .await
            .map(|p| p.stream)
    }

    /// Like [`Self::open`], returning the session's pool id and skipping any session ids
    /// listed in `exclude` (unless no other session arrives before `deadline`).
    pub async fn open_tracked(
        &self,
        syn: Bytes,
        deadline: Instant,
        exclude: &[u64],
    ) -> io::Result<PooledStream> {
        loop {
            let added = self.added.notified();
            tokio::pin!(added);
            added.as_mut().enable();
            let streams = match self.try_open(&syn, exclude) {
                Ok(opened) => return Ok(opened),
                Err(streams) => streams,
            };
            if Instant::now() >= deadline {
                return Err(match streams {
                    Some(streams) => io::Error::other(Full { streams }),
                    None => io::Error::new(
                        io::ErrorKind::TimedOut,
                        "no tunnel connection available (is the other side running?)",
                    ),
                });
            }
            let _ = timeout_at(deadline.min(Instant::now() + RETRY), added).await;
        }
    }

    /// `Err(Some(streams))`: there are sessions, but none took the stream (they carry
    /// `streams` in all); `Err(None)`: there is no session to try.
    fn try_open(&self, syn: &Bytes, exclude: &[u64]) -> Result<PooledStream, Option<usize>> {
        let now = Instant::now();
        let mut st = self.lock();
        st.reap(now);

        // Refresh transport throughput samples first.
        let mut samples = Vec::new();
        for entry in &st.entries {
            if let (Some(name), Some(bytes)) =
                (entry.session.transport(), entry.session.transport_bytes())
            {
                if !samples.iter().any(|(n, _)| *n == name) {
                    samples.push((name, bytes));
                }
            }
        }
        for (name, bytes) in samples {
            st.health_mut(name, now).update_throughput(bytes, now);
        }

        let slowest = st
            .entries
            .iter()
            .filter(|e| !exclude.contains(&e.id) && !e.session.is_draining())
            .filter_map(|e| rtt_micros(&e.session))
            .max();

        let mut candidates: Vec<(u128, usize, u64, Arc<Session>)> = Vec::new();
        for i in 0..st.entries.len() {
            if exclude.contains(&st.entries[i].id) || st.entries[i].session.is_draining() {
                continue;
            }
            let id = st.entries[i].id;
            let session = st.entries[i].session.clone();
            let added_at = st.entries[i].added_at;
            let local_strikes = st.entries[i].local_strikes;
            let streams = session.stream_count();
            let measured = rtt_micros(&session);
            // Brand-new unmeasured sessions warm up cautiously at 1.5x of the slowest
            // measured RTT so a freshly reconnected flapping link never grabs a burst.
            let rtt = match (measured, slowest) {
                (Some(r), _) => r,
                (None, Some(max_r))
                    if now.saturating_duration_since(added_at) < WARMUP_WINDOW =>
                {
                    max_r.saturating_mul(3) / 2
                }
                (None, Some(max_r)) => max_r,
                (None, None) => RTT_FLOOR.as_micros() as u64,
            };

            let (transport_penalty, bw_pct) = match session.transport() {
                Some(name) => {
                    let h = st.health_mut(name, now);
                    (h.penalty_pct(now), h.throughput_pct())
                }
                None => (100, 100),
            };
            let penalty = transport_penalty.max(strike_penalty_pct(local_strikes));
            // Fuzzy jitter (±15 %: 850..=1150 / 1000) spreads concurrent bursts smoothly
            // across all healthy transports while still guaranteeing an idle session (load
            // 100 * 1150 = 115_000) beats a busy equal-RTT session (load 200 * 850 = 170_000).
            let fuzzy = 850 + u128::from(random_below(301).unwrap_or(150));
            let load = (streams as u128) * 100 + 100;
            let score = load
                .saturating_mul(u128::from(rtt))
                .saturating_mul(u128::from(penalty))
                .saturating_mul(u128::from(bw_pct))
                .saturating_mul(fuzzy);
            candidates.push((score, streams, id, session));
        }

        candidates.sort_by_key(|(score, streams, _, _)| (*score, *streams));
        let streams = (!candidates.is_empty()).then(|| candidates.iter().map(|c| c.1).sum());
        candidates
            .into_iter()
            .find_map(|(_, _, session_id, s)| {
                s.open(syn.clone())
                    .ok()
                    .map(|stream| PooledStream { stream, session_id })
            })
            .ok_or(streams)
    }
}

/// A session's round trip to weigh it by, in microseconds (at least [`RTT_FLOOR`]), once
/// it has one.
fn rtt_micros(session: &Session) -> Option<u64> {
    session
        .load_rtt()
        .map(|d| u64::try_from(d.max(RTT_FLOOR).as_micros()).unwrap_or(u64::MAX))
}

/// Every session to the other side had `mux.max_streams` open for as long as a new one
/// was waited for.
#[derive(Debug)]
struct Full {
    streams: usize,
}

impl std::fmt::Display for Full {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "every tunnel connection is full ({} streams open); raise tunnel.mux.max_streams \
             or tunnel.mux.connections",
            self.streams
        )
    }
}

impl std::error::Error for Full {}

/// Whether `e` says every session was full (see [`SessionPool::open`]).
pub fn is_full(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<Full>())
}

/// Keeps one session up on the dialing side. `connect` opens, authenticates and starts a
/// session; each new one is handed to `on_session`. A closed session is replaced, with
/// backoff while connecting fails.
///
/// With `lifetime`, a session is also replaced after roughly that long (±10 %, so
/// several sessions do not rotate in lockstep): the replacement is connected first, then
/// the old session stops taking streams and closes once its streams are done.
///
/// The same happens whenever `moves` changes (an `auto` tunnel going back to a better way).
///
/// Sessions coming up and failed attempts are counted in `link`.
pub async fn maintain<C, Fut>(
    peer: &'static str,
    link: Arc<Peer>,
    mut connect: C,
    lifetime: Option<Duration>,
    mut moves: Option<watch::Receiver<u64>>,
    on_session: impl Fn(Arc<Session>),
) where
    C: FnMut() -> Fut,
    Fut: Future<Output = io::Result<Session>>,
{
    let mut backoff = BACKOFF_MIN;
    let mut retiring: Option<Arc<Session>> = None;
    loop {
        if let Some(moves) = &mut moves {
            moves.mark_unchanged();
        }
        let session = match connect().await {
            Ok(session) => Arc::new(session),
            Err(e) => {
                link.failed(&e);
                match e.kind() {
                    io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported => {
                        error!(error = %e, "{peer} rejected the tunnel connection")
                    }
                    _ => warn!(error = %e, "could not connect to {peer}"),
                }
                sleep(backoff).await;
                backoff = (backoff * 2).min(BACKOFF_MAX);
                continue;
            }
        };
        let kind = session.kind();
        let started = Instant::now();
        link.session_up(&session);
        on_session(session.clone());
        info!("{kind} session to {peer} established");
        if let Some(old) = retiring.take() {
            tokio::spawn(async move { old.drain().await });
        }

        let rotate = async {
            match lifetime {
                Some(l) => sleep(jitter(l)).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = session.closed() => {
                let reason = session.close_reason().unwrap_or_default();
                if started.elapsed() < MIN_HEALTHY {
                    warn!(%reason, "{kind} session to {peer} closed right after connecting");
                    sleep(backoff).await;
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                } else {
                    info!(%reason, "{kind} session to {peer} closed, reconnecting");
                    backoff = BACKOFF_MIN;
                }
            }
            _ = async { tokio::select! { _ = rotate => {}, _ = moved(&mut moves) => {} } } => {
                debug!("rotating {kind} session to {peer}");
                backoff = BACKOFF_MIN;
                retiring = Some(session);
            }
        }
    }
}

/// Resolves when `moves` changes; never without one.
async fn moved(moves: &mut Option<watch::Receiver<u64>>) {
    if let Some(moves) = moves {
        if moves.changed().await.is_ok() {
            return;
        }
    }
    std::future::pending().await
}

fn jitter(d: Duration) -> Duration {
    let tenth = d / 10;
    let spread = random_below(1000).unwrap_or(500);
    d - tenth + tenth * 2 * spread / 1000
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mux::tests::config;
    use crate::mux::{MuxSession, Side};
    use crate::session::Via;

    fn session_pair() -> (Arc<Session>, MuxSession) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        (
            Arc::new(Session::Kmux(MuxSession::new(a, Side::Client, config()))),
            MuxSession::new(b, Side::Server, config()),
        )
    }

    fn named_pair(name: &'static str) -> (Arc<Session>, MuxSession) {
        let (s, peer) = session_pair();
        s.set_via(Via::accepted(name));
        (s, peer)
    }

    #[tokio::test]
    async fn open_waits_for_a_session_then_balances() {
        let pool = Arc::new(SessionPool::default());
        let deadline = Instant::now() + Duration::from_secs(5);

        // No session yet: open waits until one is added.
        let p = pool.clone();
        let waiting = tokio::spawn(async move { p.open(Bytes::from_static(b"t"), deadline).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (s1, _peer1) = session_pair();
        pool.add(s1.clone());
        let first = waiting.await.unwrap().unwrap();

        // The next stream goes to the emptier session.
        let (s2, _peer2) = session_pair();
        pool.add(s2.clone());
        let second = pool.open(Bytes::from_static(b"t"), deadline).await.unwrap();
        assert_eq!((s1.stream_count(), s2.stream_count()), (1, 1));

        // Draining and closed sessions take no new streams.
        s1.goaway();
        s2.close();
        let err = pool
            .open(
                Bytes::from_static(b"t"),
                Instant::now() + Duration::from_millis(200),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(!is_full(&err), "no session is not a full session");
        assert_eq!(pool.available(), 0);
        drop((first, second));
    }

    #[tokio::test]
    async fn flapping_transport_is_penalized_and_healthy_transports_share_load() {
        let pool = SessionPool::default();
        let deadline = Instant::now() + Duration::from_secs(5);

        // `ws` connects and drops twice (peer closes it, not closed_locally).
        for _ in 0..2 {
            let (flaky, peer) = named_pair("ws");
            pool.add(flaky.clone());
            drop(peer);
            flaky.closed().await;
            let _ = pool.available();
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }

        // Now `ws` reconnects alongside healthy `tcpmux` and `kcp`.
        let (ws, _ws_peer) = named_pair("ws");
        let (tcp, _tcp_peer) = named_pair("tcpmux");
        let (kcp, _kcp_peer) = named_pair("kcp");
        pool.add(ws.clone());
        pool.add(tcp.clone());
        pool.add(kcp.clone());

        let mut held = Vec::new();
        for _ in 0..10 {
            held.push(pool.open(Bytes::from_static(b"t"), deadline).await.unwrap());
        }
        // Both healthy transports share the burst, while flapping `ws` (6.5x penalty) is
        // avoided while healthy capacity exists.
        assert!(tcp.stream_count() >= 3, "tcp={}", tcp.stream_count());
        assert!(kcp.stream_count() >= 3, "kcp={}", kcp.stream_count());
        assert!(ws.stream_count() <= 1, "ws={}", ws.stream_count());
        drop(held);
    }

    #[tokio::test]
    async fn a_pool_whose_sessions_are_all_full_says_so() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let one_stream = crate::mux::SessionConfig {
            max_streams: 1,
            ..config()
        };
        let session = Arc::new(Session::Kmux(MuxSession::new(a, Side::Client, one_stream)));
        let _peer = MuxSession::new(b, Side::Server, config());
        let pool = SessionPool::default();
        pool.add(session);
        let soon = || Instant::now() + Duration::from_millis(200);
        let held = pool.open(Bytes::from_static(b"t"), soon()).await.unwrap();
        let err = pool
            .open(Bytes::from_static(b"t"), soon())
            .await
            .unwrap_err();
        assert!(is_full(&err), "{err}");
        assert!(err.to_string().contains("1 streams open"), "{err}");
        // A slot that frees up while waiting is taken.
        let wait = Instant::now() + Duration::from_secs(5);
        let (next, ()) = tokio::join!(pool.open(Bytes::from_static(b"t"), wait), async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop(held);
        });
        assert!(next.is_ok());
    }

    #[tokio::test]
    async fn maintain_reconnects_and_rotates() {
        let pool = Arc::new(SessionPool::default());
        let (peers_tx, mut peers_rx) = tokio::sync::mpsc::unbounded_channel();
        let connect = move || {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let _ = peers_tx.send(MuxSession::new(b, Side::Server, config()));
            async move { Ok(Session::Kmux(MuxSession::new(a, Side::Client, config()))) }
        };
        let p = pool.clone();
        let lifetime = Some(Duration::from_millis(300));
        let link = Arc::new(Peer::default());
        tokio::spawn(maintain(
            "test peer",
            link,
            connect,
            lifetime,
            None,
            move |s| p.add(s),
        ));

        // First session comes up.
        let first = peers_rx.recv().await.unwrap();
        // Rotation: a second session is connected, and the first one drains and closes.
        let second = tokio::time::timeout(Duration::from_secs(2), peers_rx.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), first.closed())
            .await
            .unwrap();
        assert!(!second.is_closed());

        // Killing the peer of a session makes maintain reconnect.
        drop(second);
        let third = tokio::time::timeout(Duration::from_secs(3), peers_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!third.is_closed());
    }
}
