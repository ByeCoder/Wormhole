//! A speed test through the live tunnel: the most it carries right now, with the
//! transport, encryption, mux and profile in use.
//!
//! The entry side opens test streams to the exit side ([`KIND_SPEEDTEST`]
//! (crate::proto::KIND_SPEEDTEST) opens, the target says what to do) and measures:
//!
//! * `down`: the exit sends data as fast as it can, until the entry hangs up;
//! * `upload`: the exit reads, discards and says how much has arrived, so that what counts is
//!   what got through and not what the buffers on the way took in;
//! * `up`: the same without the answers, for an exit older than 1.5 (what was sent counts);
//! * `echo`: the exit sends back what it gets: latency, idle and under load;
//! * `udp`: the exit echoes datagrams (mux sessions only): loss and jitter of the
//!   datagram path UDP forwarding uses.
//!
//! There is one kind of test, the fastest: enough streams to fill the tunnel whatever its
//! window ([`MAX_STREAMS`]), and the speed is the best stretch of a few seconds
//! ([`SUSTAINED`]), so slow start and a passing dip do not pull it down.
//!
//! The exit dials nothing and keeps nothing: a test stream ends when the entry ends it,
//! and after [`MAX_STREAM`] at the latest.

use std::future::{poll_fn, Future};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::{interval, sleep_until, timeout, timeout_at, Instant, MissedTickBehavior};

use crate::channel::{Channel, Link};
use crate::session::SessionStream;
use crate::wire;

/// Longest a test stream lives on the exit side, whatever the entry does.
pub const MAX_STREAM: Duration = Duration::from_secs(120);
/// Bounds for a test's settings.
pub const MAX_SECONDS: u64 = 60;
pub const MAX_STREAMS: usize = 64;
/// The most streams a daemon older than 1.5 takes.
pub const OLD_MAX_STREAMS: usize = 32;
/// The speed is the best stretch this long (half the phase in a shorter one). Long enough that
/// data held back by a loss and handed over at once does not count as speed.
pub const SUSTAINED: Duration = Duration::from_secs(5);

const CHUNK: usize = 64 * 1024;
const PING_EVERY: Duration = Duration::from_millis(100);
const PING_TIMEOUT: Duration = Duration::from_secs(2);
const SAMPLE_EVERY: Duration = Duration::from_millis(250);
/// How often the exit says how much of an upload has arrived.
const COUNT_EVERY: Duration = Duration::from_millis(50);
/// How long the exit may take to show that it counts uploads.
const COUNT_WAIT: Duration = Duration::from_secs(5);
/// Longest wait for the data of one phase to leave the path before the next one.
const SETTLE: Duration = Duration::from_secs(3);
const UDP_RATE: u64 = 64;
const UDP_PACKET: usize = 128;
const UDP_GRACE: Duration = Duration::from_millis(1500);
const UDP_MAX_SECONDS: u64 = 5;
/// The exit gives up on a datagram echo stream that has been silent this long.
const UDP_IDLE: Duration = Duration::from_secs(5);

/// What one side of a test stream reads and writes: a session stream or a whole tunnel
/// connection (mux off).
pub enum Pipe {
    Stream(SessionStream),
    Link(Box<Link>, BytesMut),
}

impl From<Channel> for Pipe {
    fn from(channel: Channel) -> Self {
        match channel {
            Channel::Stream(s) => Self::Stream(s),
            Channel::Link(l) => Self::Link(Box::new(l), BytesMut::new()),
        }
    }
}

impl Pipe {
    /// Its two directions, to send and receive at the same time.
    fn split(self) -> (Sender, Receiver) {
        match self {
            Self::Stream(s) => {
                let s = Arc::new(s);
                (Sender::Stream(s.clone()), Receiver::Stream(s))
            }
            Self::Link(l, buf) => {
                let (read, write) = tokio::io::split(*l);
                (Sender::Link(write), Receiver::Link(read, buf))
            }
        }
    }

    /// Datagrams need a session stream.
    fn datagrams(&self) -> Option<&SessionStream> {
        match self {
            Self::Stream(s) => Some(s),
            Self::Link(..) => None,
        }
    }
}

/// The sending half of a [`Pipe`].
enum Sender {
    Stream(Arc<SessionStream>),
    Link(WriteHalf<Link>),
}

impl Sender {
    /// Sends `data`; what a test moves is counted apart in the wire counters
    /// ([`wire::Meter::tested`]), on both sides.
    async fn send(&mut self, data: Bytes) -> io::Result<()> {
        let len = data.len();
        match self {
            Self::Stream(s) => s.send(data).await?,
            Self::Link(l) => {
                l.write_all(&data).await?;
                l.flush().await?;
            }
        }
        wire::meter().tested(len);
        Ok(())
    }
}

/// The receiving half of a [`Pipe`].
enum Receiver {
    Stream(Arc<SessionStream>),
    Link(ReadHalf<Link>, BytesMut),
}

impl Receiver {
    /// The next chunk; `None` at the end of the stream.
    async fn recv(&mut self) -> io::Result<Option<Bytes>> {
        let chunk = match self {
            Self::Stream(s) => s.recv().await?,
            Self::Link(l, buf) => {
                buf.reserve(CHUNK);
                if l.read_buf(buf).await? == 0 {
                    return Ok(None);
                }
                Some(buf.split().freeze())
            }
        };
        if let Some(chunk) = &chunk {
            wire::meter().tested(chunk.len());
        }
        Ok(chunk)
    }
}

/// 64 KiB of data that does not compress, made once.
fn payload() -> Bytes {
    static PAYLOAD: OnceLock<Bytes> = OnceLock::new();
    PAYLOAD
        .get_or_init(|| {
            let mut x = 0x9e37_79b9_7f4a_7c15u64;
            let bytes: Vec<u8> = (0..CHUNK)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x >> 24) as u8
                })
                .collect();
            Bytes::from(bytes)
        })
        .clone()
}

// ---- Exit side ----

/// Serves one test stream: `command` is the target of the open request.
pub async fn serve(pipe: Pipe, command: &str) -> io::Result<()> {
    let until = Instant::now() + MAX_STREAM;
    match command {
        "down" => {
            let (mut tx, _rx) = pipe.split();
            let chunk = payload();
            while Instant::now() < until {
                tx.send(chunk.clone()).await?;
            }
            Ok(())
        }
        "up" => {
            let (_tx, mut rx) = pipe.split();
            while let Ok(Ok(Some(_))) = timeout_at(until, rx.recv()).await {}
            Ok(())
        }
        "upload" => {
            let (mut tx, mut rx) = pipe.split();
            let (mut arrived, mut told) = (0u64, None::<Instant>);
            while let Ok(Ok(Some(chunk))) = timeout_at(until, rx.recv()).await {
                arrived += chunk.len() as u64;
                if told.map_or(true, |t| t.elapsed() >= COUNT_EVERY) {
                    told = Some(Instant::now());
                    tx.send(Bytes::copy_from_slice(&arrived.to_be_bytes()))
                        .await?;
                }
            }
            Ok(())
        }
        "echo" => {
            let (mut tx, mut rx) = pipe.split();
            while let Ok(Ok(Some(chunk))) = timeout_at(until, rx.recv()).await {
                tx.send(chunk).await?;
            }
            Ok(())
        }
        "udp" => {
            let Some(stream) = pipe.datagrams() else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "datagram tests need mux",
                ));
            };
            loop {
                let deadline = (Instant::now() + UDP_IDLE).min(until);
                match timeout_at(deadline, stream.recv_datagram()).await {
                    Ok(Ok(Some(datagram))) => {
                        stream.send_datagram(datagram);
                    }
                    _ => return Ok(()),
                }
            }
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown speed test command {other:?}"),
        )),
    }
}

// ---- Entry side ----

/// A test's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Seconds each of the download and upload phases lasts.
    pub seconds: u64,
    /// Most parallel streams in those phases.
    pub streams: usize,
    /// Also test UDP (needs mux).
    pub udp: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            seconds: 15,
            streams: MAX_STREAMS,
            udp: true,
        }
    }
}

impl Options {
    pub fn validate(&self) -> io::Result<()> {
        if !(1..=MAX_SECONDS).contains(&self.seconds) {
            return Err(invalid(format!("seconds must be 1 to {MAX_SECONDS}")));
        }
        if !(1..=MAX_STREAMS).contains(&self.streams) {
            return Err(invalid(format!("streams must be 1 to {MAX_STREAMS}")));
        }
        Ok(())
    }
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

/// Round trips of a series of small messages.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Latency {
    pub sent: u32,
    pub received: u32,
    pub p50_ms: f64,
    pub p99_ms: f64,
    pub jitter_ms: f64,
}

impl Latency {
    /// `rtts` in the order the messages were sent (the lost ones are missing).
    fn from_samples(sent: u32, rtts: &[Duration]) -> Self {
        let mut sorted: Vec<f64> = rtts.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
        let jitter = if sorted.len() > 1 {
            sorted.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (sorted.len() - 1) as f64
        } else {
            0.0
        };
        sorted.sort_by(f64::total_cmp);
        let pick = |p: f64| {
            if sorted.is_empty() {
                0.0
            } else {
                sorted[((sorted.len() - 1) as f64 * p).round() as usize]
            }
        };
        Self {
            sent,
            received: rtts.len() as u32,
            p50_ms: round1(pick(0.5)),
            p99_ms: round1(pick(0.99)),
            jitter_ms: round1(jitter),
        }
    }

    /// Share of the messages that never came back, in percent.
    pub fn loss_percent(&self) -> f64 {
        if self.sent == 0 {
            0.0
        } else {
            100.0 * f64::from(self.sent - self.received.min(self.sent)) / f64::from(self.sent)
        }
    }
}

/// Bytes moved in one direction.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Rate {
    /// The speed: the best stretch of [`SUSTAINED`].
    pub mbps: f64,
    /// Best second.
    pub peak_mbps: f64,
    pub bytes: u64,
}

/// Everything a test measured.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub seconds: u64,
    pub streams: usize,
    pub idle: Latency,
    pub download: Rate,
    pub download_latency: Latency,
    pub upload: Rate,
    pub upload_latency: Latency,
    /// `None` when UDP was not tested.
    pub udp: Option<Latency>,
    pub notes: Vec<String>,
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn mbps(bytes: u64, over: Duration) -> f64 {
    if over.is_zero() {
        return 0.0;
    }
    round1(bytes as f64 * 8.0 / over.as_secs_f64() / 1e6)
}

/// Prefix of the progress lines meant for programs (the panel), not for a person: `@idle`,
/// `@download`, `@upload` and `@udp`, then the phase's result as JSON. `wormhole speedtest`
/// does not print them.
pub const RESULT_LINE: char = '@';

fn result_line(phase: &str, result: &impl Serialize) -> String {
    format!(
        "{RESULT_LINE}{phase} {}",
        serde_json::to_string(result).unwrap_or_default()
    )
}

/// Runs a whole test. `open` opens a test stream for a command (`down`, `up`, `echo`,
/// `udp`) through the tunnel; `progress` gets a line now and then (the phases are
/// `latency, idle`, `download, N streams`, `upload, N streams`, `UDP datagrams`; a rate is
/// `↓ N Mbit/s` or `↑ N Mbit/s`, every half second; a finished phase sends its
/// [`RESULT_LINE`] too).
pub async fn run<O, F>(
    open: O,
    options: Options,
    mut progress: impl FnMut(String),
) -> io::Result<Report>
where
    O: Fn(&'static str) -> F,
    F: Future<Output = io::Result<Pipe>>,
{
    options.validate()?;
    let mut report = Report {
        seconds: options.seconds,
        streams: options.streams,
        ..Default::default()
    };

    progress("latency, idle".into());
    let idle_for = Duration::from_secs(options.seconds.min(2));
    report.idle = ping_loop(open("echo").await?, Instant::now() + idle_for).await;
    progress(result_line("idle", &report.idle));
    if report.idle.received == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the exit side did not answer the test streams: it is older than v0.6, has \
             `speedtest = false`, or the tunnel is down",
        ));
    }

    progress(format!("download, {} streams", options.streams));
    (report.download, report.download_latency) =
        measure_rate(&open, "down", options, &mut progress, "↓").await?;
    progress(result_line("download", &report.download));
    progress(format!("upload, {} streams", options.streams));
    settle(&open, Some(report.idle.p50_ms)).await;
    (report.upload, report.upload_latency) =
        measure_rate(&open, "up", options, &mut progress, "↑").await?;
    progress(result_line("upload", &report.upload));

    if options.udp {
        progress("UDP datagrams".into());
        settle(&open, Some(report.idle.p50_ms)).await;
        match open("udp").await {
            Ok(pipe) if pipe.datagrams().is_some() => {
                let udp = udp_test(pipe, options.seconds.min(UDP_MAX_SECONDS)).await;
                progress(result_line("udp", &udp));
                report.udp = Some(udp);
            }
            _ => report
                .notes
                .push("UDP was not tested: it needs mux on this tunnel".into()),
        }
    }
    Ok(report)
}

/// Round trips on one test stream (`open("echo")`) for `over`: what a benchmark's quick
/// probe measures of a link.
pub async fn latency(pipe: Pipe, over: Duration) -> Latency {
    ping_loop(pipe, Instant::now() + over).await
}

/// The download and upload phases of a test without its idle and UDP phases (a benchmark
/// measured the idle latency already): each direction's rate and the latency under it.
pub async fn rates<O, F>(
    open: O,
    options: Options,
    mut progress: impl FnMut(String),
) -> io::Result<((Rate, Latency), (Rate, Latency))>
where
    O: Fn(&'static str) -> F,
    F: Future<Output = io::Result<Pipe>>,
{
    options.validate()?;
    let down = measure_rate(&open, "down", options, &mut progress, "↓").await?;
    settle(&open, None).await;
    let up = measure_rate(&open, "up", options, &mut progress, "↑").await?;
    Ok((down, up))
}

/// Aborts its tasks when it is dropped: a test that is cut off (its client went away, or
/// pressed stop) must not leave streams pumping data behind it.
struct Reap(Vec<tokio::task::AbortHandle>);

impl Drop for Reap {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Runs all of `futures` at once; their results, in no order.
async fn all<F: Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
    let mut waiting: Vec<_> = futures.map(Box::pin).collect();
    let mut done = Vec::with_capacity(waiting.len());
    poll_fn(|cx| {
        waiting.retain_mut(|f| match f.as_mut().poll(cx) {
            Poll::Ready(result) => {
                done.push(result);
                false
            }
            Poll::Pending => true,
        });
        if waiting.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    done
}

/// Waits until the data of the phase before has left the path, [`SETTLE`] at most: a round
/// trip is back near `idle_ms` (not known: it no longer falls). What is still on its way would
/// slow the next phase down, and the exit frees the streams that ended by then.
async fn settle<O, F>(open: &O, idle_ms: Option<f64>)
where
    O: Fn(&'static str) -> F,
    F: Future<Output = io::Result<Pipe>>,
{
    let until = Instant::now() + SETTLE;
    let _ = timeout_at(until, async {
        let mut before = f64::INFINITY;
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let Ok(pipe) = open("echo").await else {
                continue;
            };
            let now = ping_loop(pipe, Instant::now() + Duration::from_millis(1)).await;
            if now.received == 0 {
                continue;
            }
            let calm = match idle_ms {
                Some(idle) => now.p50_ms <= idle * 1.5 + 10.0,
                None => now.p50_ms >= before * 0.8,
            };
            if calm {
                return;
            }
            before = now.p50_ms;
        }
    })
    .await;
}

/// Whether the exit counts what arrives (`upload`); one older than 1.5 ends the stream.
async fn counts_uploads(pipe: io::Result<Pipe>) -> bool {
    let Ok(pipe) = pipe else { return false };
    let (mut tx, mut rx) = pipe.split();
    tx.send(Bytes::from_static(&[0; 64])).await.is_ok()
        && matches!(timeout(COUNT_WAIT, rx.recv()).await, Ok(Ok(Some(_))))
}

/// Moves data on one stream until it is dropped, adding what got through to `moved`.
async fn pump(pipe: Pipe, command: &'static str, moved: Arc<AtomicU64>) {
    let (mut tx, mut rx) = pipe.split();
    let send = async {
        let chunk = payload();
        while tx.send(chunk.clone()).await.is_ok() {
            if command == "up" {
                moved.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
        }
    };
    match command {
        "down" => {
            while let Ok(Some(chunk)) = rx.recv().await {
                moved.fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
        }
        "up" => send.await,
        _ => {
            let count = async {
                let (mut inbox, mut last) = (BytesMut::new(), 0u64);
                while let Ok(Some(chunk)) = rx.recv().await {
                    inbox.extend_from_slice(&chunk);
                    while inbox.len() >= 8 {
                        let total = u64::from_be_bytes(inbox.split_to(8)[..].try_into().unwrap());
                        moved.fetch_add(total.saturating_sub(last), Ordering::Relaxed);
                        last = last.max(total);
                    }
                }
            };
            tokio::join!(send, count);
        }
    }
}

/// The best rate over any stretch of at least `over` in `readings` (when, bytes so far).
fn best_stretch(readings: &[(Instant, u64)], over: Duration) -> f64 {
    let mut best = 0.0;
    let mut end = 0;
    for (from, before) in readings {
        while end < readings.len() && readings[end].0.duration_since(*from) < over {
            end += 1;
        }
        let Some((to, after)) = readings.get(end) else {
            break;
        };
        best = f64::max(best, mbps(after - before, to.duration_since(*from)));
    }
    best
}

/// One phase in one direction (`down` or `up`): `streams` streams moving data for `seconds`
/// while another stream measures latency under that load.
async fn measure_rate<O, F>(
    open: &O,
    direction: &'static str,
    options: Options,
    progress: &mut impl FnMut(String),
    arrow: &str,
) -> io::Result<(Rate, Latency)>
where
    O: Fn(&'static str) -> F,
    F: Future<Output = io::Result<Pipe>>,
{
    // First, while the exit surely has room for it.
    let echo = open("echo").await?;
    let command = if direction == "up" && counts_uploads(open("upload").await).await {
        "upload"
    } else {
        direction
    };
    // All at once: without mux each one is a connection with its handshake. One that cannot be
    // opened is missed little among many.
    let (mut pipes, mut refused) = (Vec::new(), None);
    for opened in all((0..options.streams).map(|_| open(command))).await {
        match opened {
            Ok(pipe) => pipes.push(pipe),
            Err(e) => refused = Some(e),
        }
    }
    if let (true, Some(e)) = (pipes.is_empty(), refused) {
        return Err(e);
    }

    // The clock starts now that everything is open.
    let moved = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let length = Duration::from_secs(options.seconds);
    let end = start + length;
    let mut tasks: Vec<_> = pipes
        .into_iter()
        .map(|pipe| tokio::spawn(pump(pipe, command, moved.clone())))
        .collect();
    let prober = tokio::spawn(ping_loop(echo, end));
    let _reap = Reap(
        tasks
            .iter()
            .map(|t| t.abort_handle())
            .chain([prober.abort_handle()])
            .collect(),
    );

    // The first part of a transfer is slow start and window growth, and buffers that fill at
    // once: it is not looked at.
    let warm = start + (length / 4).min(Duration::from_secs(1));
    let mut readings = vec![(start, 0u64)];
    let mut tick = interval(SAMPLE_EVERY);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tick.tick().await;
        let (now, bytes) = (Instant::now(), moved.load(Ordering::Relaxed));
        readings.push((now, bytes));
        let n = readings.len();
        if n > 4 && (n - 1) % 2 == 0 {
            let (at, before) = readings[n - 5];
            let recent = mbps(bytes - before, now.duration_since(at));
            progress(format!("{arrow} {recent:.0} Mbit/s"));
        }
        if now >= end {
            break;
        }
    }
    for task in tasks.drain(..) {
        task.abort();
    }
    let bytes = readings.last().map_or(0, |r| r.1);
    readings.retain(|(at, _)| *at >= warm);
    let speed = best_stretch(&readings, SUSTAINED.min(length / 2));
    let peak = best_stretch(&readings, Duration::from_secs(1).min(length / 2));
    let latency = prober.await.unwrap_or_default();
    Ok((
        Rate {
            mbps: speed,
            peak_mbps: peak.max(speed),
            bytes,
        },
        latency,
    ))
}

/// Sends a small numbered message every [`PING_EVERY`] until `until`, waiting for each
/// echo; the messages that never come back count as lost.
async fn ping_loop(pipe: Pipe, until: Instant) -> Latency {
    let (mut tx, mut rx) = pipe.split();
    let (mut rtts, mut sent, mut seq) = (Vec::new(), 0u32, 0u64);
    let mut inbox = BytesMut::new();
    let mut next = Instant::now();
    'pings: while Instant::now() < until {
        sleep_until(next).await;
        next += PING_EVERY;
        let started = Instant::now();
        sent += 1;
        if tx
            .send(Bytes::copy_from_slice(&seq.to_be_bytes()))
            .await
            .is_err()
        {
            break;
        }
        let answered = timeout(PING_TIMEOUT, async {
            loop {
                while inbox.len() >= 8 {
                    let got = u64::from_be_bytes(inbox.split_to(8)[..].try_into().unwrap());
                    // Older echoes that arrived late are skipped.
                    if got == seq {
                        return true;
                    }
                }
                match rx.recv().await {
                    Ok(Some(chunk)) => inbox.extend_from_slice(&chunk),
                    _ => return false,
                }
            }
        })
        .await;
        match answered {
            Ok(true) => rtts.push(started.elapsed()),
            // The stream ended or failed: nothing more will come.
            Ok(false) => break 'pings,
            Err(_) => {}
        }
        seq += 1;
    }
    Latency::from_samples(sent, &rtts)
}

/// Numbered datagrams at game rate, echoed by the exit: loss and jitter.
async fn udp_test(pipe: Pipe, seconds: u64) -> Latency {
    let Some(stream) = pipe.datagrams() else {
        return Latency::default();
    };
    let count = seconds * UDP_RATE;
    let begin = Instant::now();
    let mut rtts: Vec<Option<Duration>> = vec![None; count as usize];
    let mut tick = interval(Duration::from_micros(1_000_000 / UDP_RATE));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut sent = 0u64;
    let mut done = None;
    loop {
        tokio::select! {
            _ = tick.tick(), if sent < count => {
                let mut packet = vec![0u8; UDP_PACKET];
                packet[..4].copy_from_slice(&(sent as u32).to_be_bytes());
                packet[4..12].copy_from_slice(&(begin.elapsed().as_micros() as u64).to_be_bytes());
                stream.send_datagram(Bytes::from(packet));
                sent += 1;
                if sent == count {
                    done = Some(Instant::now() + UDP_GRACE);
                }
            }
            received = stream.recv_datagram() => match received {
                Ok(Some(d)) if d.len() >= 12 => {
                    let seq = u32::from_be_bytes(d[..4].try_into().unwrap()) as usize;
                    let sent_at = u64::from_be_bytes(d[4..12].try_into().unwrap());
                    if let Some(slot) = rtts.get_mut(seq).filter(|s| s.is_none()) {
                        *slot = Some(begin.elapsed().saturating_sub(Duration::from_micros(sent_at)));
                    }
                }
                Ok(Some(_)) => {}
                _ => break,
            },
            _ = async { sleep_until(done.unwrap_or_else(Instant::now)).await }, if done.is_some() => break,
        }
    }
    let answered: Vec<Duration> = rtts.into_iter().flatten().collect();
    Latency::from_samples(count as u32, &answered)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::mux::{MuxSession, SessionConfig, Side};
    use crate::proto::Open;

    fn config() -> SessionConfig {
        SessionConfig {
            stream_window: 256 * 1024,
            max_streams: 64,
            keepalive: Duration::from_secs(30),
            idle_timeout: None,
            coalesce: true,
            datagram_buffer: 256 * 1024,
            datagram_queue: 128,
        }
    }

    /// An entry and an exit over an in-memory link, the exit serving test streams.
    pub(crate) fn tunnel() -> Arc<MuxSession> {
        let (a, b) = tokio::io::duplex(1 << 20);
        let client = Arc::new(MuxSession::new(a, Side::Client, config()));
        let server = MuxSession::new(b, Side::Server, config());
        tokio::spawn(async move {
            while let Some((stream, syn)) = server.accept().await {
                let open = Open::decode(&syn).unwrap();
                tokio::spawn(async move {
                    let pipe = Pipe::Stream(SessionStream::from(stream));
                    let _ = serve(pipe, &open.target).await;
                });
            }
        });
        client
    }

    fn opener(
        client: Arc<MuxSession>,
    ) -> impl Fn(&'static str) -> std::future::Ready<io::Result<Pipe>> {
        move |command| {
            let mut syn = Vec::new();
            Open::speedtest(command).encode(&mut syn);
            std::future::ready(
                client
                    .open(Bytes::from(syn))
                    .map(|s| Pipe::Stream(SessionStream::from(s))),
            )
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_whole_test_measures_speed_latency_and_udp() {
        let client = tunnel();
        let options = Options {
            seconds: 2,
            streams: 2,
            udp: true,
        };
        let mut lines = Vec::new();
        let report = run(opener(client), options, |l| lines.push(l))
            .await
            .unwrap();
        assert!(report.download.mbps > 1.0, "{report:?}");
        assert!(report.upload.mbps > 1.0, "{report:?}");
        assert!(report.download.peak_mbps >= report.download.mbps);
        assert!(report.download.bytes > 0 && report.upload.bytes > 0);
        // A message every 100 ms for 2 s, all answered on an in-memory link.
        assert!(
            report.idle.received >= 10 && report.idle.loss_percent() < 10.0,
            "{report:?}"
        );
        assert!(report.download_latency.received > 5, "{report:?}");
        assert!(report.upload_latency.received > 5, "{report:?}");
        let udp = report.udp.clone().expect("udp was tested");
        assert_eq!(udp.sent, 128);
        assert!(udp.received >= 120, "{udp:?}");
        assert!(udp.p50_ms < 500.0);
        assert!(lines.iter().any(|l| l.contains("Mbit/s")), "{lines:?}");
        // Each phase tells its result as it ends, for the panel to show at once.
        for phase in ["idle", "download", "upload", "udp"] {
            let prefix = format!("{RESULT_LINE}{phase} {{");
            assert!(
                lines.iter().any(|l| l.starts_with(&prefix)),
                "{phase}: {lines:?}"
            );
        }
        let download = lines.iter().find(|l| l.starts_with("@download ")).unwrap();
        let rate: Rate = serde_json::from_str(&download["@download ".len()..]).unwrap();
        assert_eq!(rate, report.download);
        assert!(report.notes.is_empty(), "{:?}", report.notes);
        // The report survives the trip the control socket gives it.
        let text = toml::to_string(&report).unwrap();
        assert_eq!(toml::from_str::<Report>(&text).unwrap(), report);
    }

    /// An exit older than 1.5 does not know `upload`: what was sent is counted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_old_exit_still_gets_an_upload_measured() {
        let (a, b) = tokio::io::duplex(1 << 20);
        let client = Arc::new(MuxSession::new(a, Side::Client, config()));
        let server = MuxSession::new(b, Side::Server, config());
        tokio::spawn(async move {
            while let Some((stream, syn)) = server.accept().await {
                let open = Open::decode(&syn).unwrap();
                tokio::spawn(async move {
                    if open.target != "upload" {
                        let pipe = Pipe::Stream(SessionStream::from(stream));
                        let _ = serve(pipe, &open.target).await;
                    }
                });
            }
        });
        let options = Options {
            seconds: 1,
            streams: 4,
            udp: false,
        };
        let report = run(opener(client), options, |_| {}).await.unwrap();
        assert!(report.upload.mbps > 1.0, "{report:?}");
    }

    /// Streams that take their time to open, and one that does not open at all, neither
    /// shorten the test nor end it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn opening_the_streams_is_not_part_of_the_measurement() {
        let open = opener(tunnel());
        let opened = std::sync::atomic::AtomicUsize::new(0);
        let slow = |command: &'static str| {
            let (pipe, n) = (open(command), opened.fetch_add(1, Ordering::Relaxed));
            async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if n == 5 {
                    return Err(io::Error::other("refused"));
                }
                pipe.await
            }
        };
        let options = Options {
            seconds: 1,
            streams: 16,
            udp: false,
        };
        let begun = Instant::now();
        let ((down, latency), (up, _)) = rates(slow, options, |_| {}).await.unwrap();
        assert!(down.mbps > 1.0 && up.mbps > 1.0, "{down:?} {up:?}");
        assert!(latency.received > 3, "{latency:?}");
        // One after the other the 32 streams alone would take 9.6 s.
        assert!(begun.elapsed() < Duration::from_secs(9));
    }

    #[test]
    fn the_speed_is_the_best_stretch() {
        let start = Instant::now();
        // Mbit/s in each quarter second: slow start, a steady 100 with a dip, and a burst.
        let rates = [10, 40, 100, 100, 100, 20, 100, 100, 100, 100, 180, 100];
        let mut bytes = 0;
        let mut readings = vec![(start, 0)];
        for (i, rate) in rates.iter().enumerate() {
            bytes += rate * 1_000_000 / 8 / 4;
            readings.push((start + SAMPLE_EVERY * (i as u32 + 1), bytes));
        }
        // The last second: 100, 100, 180, 100.
        assert_eq!(best_stretch(&readings, Duration::from_secs(1)), 120.0);
        assert_eq!(best_stretch(&readings, SAMPLE_EVERY), 180.0);
        // Longer than there are readings: nothing to say.
        assert_eq!(best_stretch(&readings, Duration::from_secs(9)), 0.0);
        // A late reading is divided by the time it really took.
        let late = [(start, 0), (start + Duration::from_secs(2), 25_000_000)];
        assert_eq!(best_stretch(&late, Duration::from_secs(1)), 100.0);
    }

    #[tokio::test]
    async fn a_test_that_is_cut_off_leaves_no_task_behind() {
        let task = tokio::spawn(std::future::pending::<()>());
        let reap = Reap(vec![task.abort_handle()]);
        drop(reap);
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn a_silent_peer_is_reported() {
        // Streams nobody serves: no echo ever comes back.
        let (a, b) = tokio::io::duplex(1 << 16);
        let client = Arc::new(MuxSession::new(a, Side::Client, config()));
        let server = MuxSession::new(b, Side::Server, config());
        tokio::spawn(async move {
            while let Some((_stream, _syn)) = server.accept().await {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        let options = Options {
            seconds: 1,
            streams: 1,
            udp: false,
        };
        let err = run(opener(client), options, |_| {}).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported, "{err}");
        assert!(err.to_string().contains("older than v0.6"), "{err}");
    }

    #[test]
    fn settings_are_bounded() {
        let ok = Options::default();
        assert!(ok.validate().is_ok());
        for bad in [
            Options { seconds: 0, ..ok },
            Options {
                seconds: MAX_SECONDS + 1,
                ..ok
            },
            Options { streams: 0, ..ok },
            Options {
                streams: MAX_STREAMS + 1,
                ..ok
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn latency_statistics() {
        let ms = Duration::from_millis;
        let l = Latency::from_samples(5, &[ms(10), ms(20), ms(10), ms(30)]);
        assert_eq!((l.sent, l.received), (5, 4));
        assert_eq!(l.p50_ms, 20.0);
        assert_eq!(l.p99_ms, 30.0);
        // |20-10|, |10-20|, |30-10| over 3 gaps.
        assert_eq!(l.jitter_ms, round1(40.0 / 3.0));
        assert_eq!(l.loss_percent(), 20.0);
        assert_eq!(Latency::from_samples(0, &[]), Latency::default());
    }
}
