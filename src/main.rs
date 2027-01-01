use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use wormhole::config::{mode_name, role_name, Config, Dscp, Encryption, TransportKind};
use wormhole::crypto::Cipher;
use wormhole::speedtest::Options;

mod logging;
// Shown only by `wormhole speedtest` and `wormhole status`, which are Unix only (their tests
// run everywhere).
#[cfg_attr(not(unix), allow(dead_code))]
mod report;
#[cfg_attr(not(unix), allow(dead_code))]
mod status_view;

/// musl's allocator is built for size, not speed; mimalloc is much faster on the
/// many small allocations of the packet path.
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(name = "wormhole", version, about = "High-performance tunnel core")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run one side of the tunnel.
    Run {
        #[arg(short, long, default_value = "/etc/wormhole/config.toml")]
        config: PathBuf,
    },
    /// Validate a config file and print a summary.
    Check {
        /// The config file, or `-` to read it from standard input.
        #[arg(short, long, default_value = "/etc/wormhole/config.toml")]
        config: PathBuf,
        /// Print one JSON document instead: the settings, or the error and where it is.
        #[arg(long)]
        json: bool,
    },
    /// Show a running tunnel: whether the other side is connected, the round-trip time,
    /// the last error, and the traffic of each forwarded port. Works on either side.
    Status {
        #[arg(short, long, default_value = "/etc/wormhole/config.toml")]
        config: PathBuf,
        /// Redraw every second until Ctrl+C.
        #[arg(long)]
        watch: bool,
        /// Print the daemon's status document (JSON) as is.
        #[arg(long)]
        json: bool,
    },
    /// Generate a random token for `tunnel.token`.
    Token,
    /// Print the `tunnel.tls.pin_sha256` value of a certificate (PEM file), for dialing
    /// a `wss` server with a self-signed certificate.
    Pin {
        /// The certificate file (`tunnel.tls.cert` of the listening side).
        cert: PathBuf,
    },
    /// Measure the most a running tunnel carries, and its latency, through its own
    /// sessions. Run it on the entry side, in either mode, while the tunnel is up.
    Speedtest {
        #[arg(short, long, default_value = "/etc/wormhole/config.toml")]
        config: PathBuf,
        /// Seconds each of the download and upload phases lasts (1-60).
        #[arg(long, default_value_t = Options::default().seconds)]
        seconds: u64,
        /// Parallel streams in those phases (1-64). The default fills any tunnel; fewer show
        /// what a few connections get.
        #[arg(long, default_value_t = Options::default().streams)]
        streams: usize,
        /// Skip the UDP test.
        #[arg(long)]
        no_udp: bool,
    },
    /// Test the resolvers of a `dns` tunnel's dialing side (`[tunnel.dns]`) through its
    /// listener, and list the ones that answer with the sizes they pass, quickest first.
    /// The listener must be up; the tunnel itself need not be.
    DnsScan {
        #[arg(short, long, default_value = "/etc/wormhole/config.toml")]
        config: PathBuf,
        /// Also write the list to this file, in the form `resolvers_file` reads.
        #[arg(long)]
        save: Option<PathBuf>,
    },
    /// Test which forged source IPv4 addresses reach the other server unblocked (run
    /// `recv` on the target server first, then `send` on the source server).
    SpoofScan {
        #[command(subcommand)]
        action: SpoofScanCmd,
    },
}

#[derive(Subcommand)]
enum SpoofScanCmd {
    /// Send forged probe packets from each IP in `--sources` to `--dst`.
    Send {
        /// File path or inline IPv4 / `A-B` range / `CIDR` list of forged source IPs.
        #[arg(long)]
        sources: String,
        /// Real IPv4 address of the receiving server.
        #[arg(long)]
        dst: std::net::Ipv4Addr,
        /// Carrier protocol: `tcp` (SYN), `tcp-ack`, `udp`, `icmp`, or `icmpv6`.
        #[arg(long, default_value = "tcp")]
        protocol: String,
        /// Destination port (or ICMP identifier) on `--dst`.
        #[arg(long, default_value_t = 8090)]
        port: u16,
        /// Forged source port for TCP/UDP probes.
        #[arg(long, default_value_t = 443)]
        src_port: u16,
        /// Probes sent per forged source IP.
        #[arg(long, default_value_t = 10)]
        count: u16,
        /// Max packets per second (0 = unthrottled).
        #[arg(long, default_value_t = 2000)]
        pps: u32,
    },
    /// Listen for forged probe packets and report which source IPs arrived within
    /// `--max-loss`.
    Recv {
        /// Optional file path or inline IPv4 / `A-B` range / `CIDR` filter of candidate
        /// source IPs (omit to report any valid probe that arrives).
        #[arg(long)]
        sources: Option<String>,
        /// Carrier protocol: `tcp` (SYN), `tcp-ack`, `udp`, `icmp`, or `icmpv6`.
        #[arg(long, default_value = "tcp")]
        protocol: String,
        /// Local port (or ICMP identifier) to listen on.
        #[arg(long, default_value_t = 8090)]
        port: u16,
        /// Expected probes per source IP (matches `--count` on `send`).
        #[arg(long, default_value_t = 10)]
        count: u16,
        /// Maximum acceptable packet loss percentage (0–100).
        #[arg(long, default_value_t = 20.0)]
        max_loss: f64,
        /// Seconds to listen before printing results.
        #[arg(long, default_value_t = 30)]
        timeout: u64,
        /// Write passing IPv4 addresses (one per line) to this file, ready for
        /// `spoof_ips_file` or pasting into the panel.
        #[arg(long)]
        save: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    wormhole::allocator::tune();
    match Cli::parse().command {
        Command::Run { config } => run(Config::load(&config)?),
        Command::Check { config, json } => check(&config, json),
        Command::Status {
            config,
            watch,
            json,
        } => status(&config, watch, json),
        Command::Token => {
            let mut bytes = [0u8; 24];
            getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!(
                "{}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
            Ok(())
        }
        Command::Pin { cert } => {
            println!("{}", wormhole::transport::tls::pin_of_file(&cert)?);
            Ok(())
        }
        Command::Speedtest {
            config,
            seconds,
            streams,
            no_udp,
        } => {
            let options = Options {
                seconds,
                streams,
                udp: !no_udp,
            };
            speedtest(&Config::load(&config)?, options)
        }
        Command::DnsScan { config, save } => dns_scan(&Config::load(&config)?, save),
        Command::SpoofScan { action } => spoof_scan(action),
    }
}

/// `wormhole dns-scan`: tests every resolver of the config through its listener and prints
/// the ones that answered.
#[cfg(feature = "kcp")]
fn dns_scan(config: &Config, save: Option<PathBuf>) -> Result<()> {
    use wormhole::transport::dns::resolver;

    let Some(dns) = config.tunnel.dns.as_ref().filter(|_| !config.is_acceptor()) else {
        bail!("dns-scan needs the dialing side of a dns tunnel with [tunnel.dns] resolvers");
    };
    let mut cfg = dns.pool_config()?;
    cfg.scan = true;
    cfg.save = None;
    let total = cfg.resolvers.len();
    println!(
        "testing {total} resolver{} through {} ...",
        if total == 1 { "" } else { "s" },
        dns.domain
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let answering = runtime.block_on(async {
        let pool = resolver::Pool::idle(cfg);
        pool.scan_now().await;
        pool.answering()
    });
    println!(
        "{} of {total} answered{}",
        answering.len(),
        if answering.is_empty() { "" } else { ":" }
    );
    for (addr, up, down, rtt) in &answering {
        println!(
            "  {addr:<44} up {up:>4} B  down {down:>4} B  {:>5} ms",
            rtt.map_or(0, |r| r.round() as u64)
        );
    }
    if let Some(path) = save {
        std::fs::write(&path, resolver::scan_report(&answering))
            .with_context(|| format!("writing {}", path.display()))?;
        println!("saved to {}", path.display());
    }
    if answering.is_empty() {
        bail!(
            "no resolver brought an answer back: check that the domain is delegated to the \
             listener (its NS record) and that the listener is up on port 53"
        );
    }
    Ok(())
}

#[cfg(not(feature = "kcp"))]
fn dns_scan(_: &Config, _: Option<PathBuf>) -> Result<()> {
    bail!("this build has no KCP, which dns through resolvers runs on")
}

#[cfg(all(target_os = "linux", feature = "kcp"))]
fn spoof_scan(action: SpoofScanCmd) -> Result<()> {
    use wormhole::transport::paqet::{packet::SpoofProto, scan};

    match action {
        SpoofScanCmd::Send {
            sources,
            dst,
            protocol,
            port,
            src_port,
            count,
            pps,
        } => {
            let proto = SpoofProto::parse(&protocol).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown protocol {protocol:?} (expected tcp, tcp-ack, udp, icmp, or icmpv6)"
                )
            })?;
            let pool = scan::load_sources(&sources).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!(
                "sending {} {} probe(s) per IP across {} forged source IP(s) to {dst}:{port} ...",
                count.max(1),
                proto.name(),
                pool.len()
            );
            let (sent, errs) = scan::run_sender(&pool, dst, port, src_port, proto, count, pps)?;
            println!("done: {sent} probe(s) sent, {errs} send error(s)");
            Ok(())
        }
        SpoofScanCmd::Recv {
            sources,
            protocol,
            port,
            count,
            max_loss,
            timeout,
            save,
        } => {
            let proto = SpoofProto::parse(&protocol).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown protocol {protocol:?} (expected tcp, tcp-ack, udp, icmp, or icmpv6)"
                )
            })?;
            let pool = match &sources {
                Some(s) => Some(scan::load_sources(s).map_err(|e| anyhow::anyhow!("{e}"))?),
                None => None,
            };
            println!(
                "listening for {} probes on port/id {port} for {timeout}s (max loss {max_loss:.1}%) ...",
                proto.name()
            );
            let results = scan::run_receiver(
                pool.as_ref(),
                port,
                proto,
                count,
                max_loss,
                std::time::Duration::from_secs(timeout.max(1)),
            )?;
            let passed: Vec<_> = results.iter().filter(|r| r.passed).collect();
            for r in &passed {
                println!(
                    "{:<16} {:>3}/{}  {:>5.1}% loss",
                    r.ip, r.received, r.sent, r.loss_pct
                );
            }
            println!(
                "{} IP(s) passed ({} heard in total)",
                passed.len(),
                results.len()
            );
            if let Some(path) = save {
                let mut body = String::new();
                for r in &passed {
                    body.push_str(&format!("{}\n", r.ip));
                }
                std::fs::write(&path, body)
                    .with_context(|| format!("writing {}", path.display()))?;
                println!("saved {} passing IP(s) to {}", passed.len(), path.display());
            }
            Ok(())
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "kcp")))]
fn spoof_scan(_: SpoofScanCmd) -> Result<()> {
    bail!("spoof-scan is only supported on Linux builds with the `kcp` feature")
}

/// `wormhole check`: validates a config (a file, or standard input for `-`) and prints its
/// summary, or with `json` one document for tools (the web panel).
fn check(path: &Path, json: bool) -> Result<()> {
    let name = if path == Path::new("-") {
        "standard input".to_string()
    } else {
        path.display().to_string()
    };
    let text = if path == Path::new("-") {
        std::io::read_to_string(std::io::stdin()).context("failed to read standard input")
    } else {
        std::fs::read_to_string(path).with_context(|| format!("failed to read config file {name}"))
    };
    if !json {
        let text = text?;
        let config = Config::parse(&text).with_context(|| format!("invalid config file {name}"))?;
        print_summary(&config);
        return Ok(());
    }
    let doc = match text {
        Err(e) => check_error(&e, None),
        Ok(text) => match Config::parse(&text) {
            Ok(config) => check_ok(&config),
            Err(e) => check_error(&e, Some(&text)),
        },
    };
    println!("{doc}");
    if doc["ok"] == false {
        std::process::exit(1);
    }
    Ok(())
}

/// `wormhole check --json` for a valid config.
fn check_ok(config: &Config) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "role": role_name(config.role),
        "mode": mode_name(config.mode),
        "profile": config.profile.name(),
        "transport": config.tunnel.transport.name(),
        "listen": config.tunnel.listen,
        "remote": config.tunnel.remote,
        "separate_download": config.tunnel.separate_download,
        "download_listen": config.tunnel.download_listen,
        "download_remote": config.tunnel.download_remote,
        "download_transport": config.tunnel.download_transport.map(TransportKind::name),
        "mux": config.mux().enabled,
        "forwards": config.forward.iter().map(|f| serde_json::json!({
            "listen": f.listen,
            "target": f.target,
            "protocol": f.protocol.name(),
        })).collect::<Vec<_>>(),
        "warnings": config.warnings(),
    })
}

/// `wormhole check --json` for an invalid config: the message, the setting it names (every
/// validation message starts with one) and, for TOML syntax, where in the text it is.
fn check_error(e: &anyhow::Error, text: Option<&str>) -> serde_json::Value {
    let mut doc = serde_json::json!({ "ok": false, "error": format!("{e:#}") });
    let root = e.root_cause().to_string();
    let token: String = root
        .trim_start_matches('[')
        .chars()
        .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.'))
        .collect();
    if token.contains('.') && !token.ends_with('.') {
        doc["key"] = token.into();
    }
    if let Some(toml) = e.chain().find_map(|c| c.downcast_ref::<toml::de::Error>()) {
        doc["error"] = toml.message().into();
        if let (Some(span), Some(text)) = (toml.span(), text) {
            let before = &text[..span.start.min(text.len())];
            let line = before.matches('\n').count() + 1;
            let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
            doc["line"] = line.into();
            doc["column"] = column.into();
        }
    }
    doc
}

/// `wormhole status`: asks the running daemon of this config for its status and shows it.
#[cfg(unix)]
fn status(path: &Path, watch: bool, json: bool) -> Result<()> {
    use std::io::Write;
    use std::time::{Duration, Instant};

    let config = Config::load(path)?;
    let socket = config
        .control_socket()
        .context("this config has no control socket")?;
    let name = path
        .file_stem()
        .map_or("tunnel".into(), |s| s.to_string_lossy().into_owned());
    let style = logging::Style::detect(config.log.color, logging::local_offset());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let ask = || {
        runtime.block_on(async {
            let connection = wormhole::control::connect(&socket).await?;
            wormhole::control::status(connection).await
        })
    };
    let first = match ask() {
        Ok(status) => (status, Instant::now()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            eprintln!(
                "wormhole status: {name} is not running (nothing answers on {}); \
                 see `systemctl status wormhole@{name}`",
                socket.display()
            );
            std::process::exit(3);
        }
        Err(e) => return Err(e).context("could not read the status"),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&first.0)?);
        return Ok(());
    }
    let mut before = first;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let now = ask().context("could not read the status")?;
        let secs = before.1.elapsed().as_secs_f64();
        let view = status_view::render(&style, &name, &now, Some((&before.0, secs)));
        if watch && style.color {
            print!("\x1b[2J\x1b[H");
        }
        print!("\n{view}");
        std::io::stdout().flush()?;
        if !watch {
            return Ok(());
        }
        before = (now, Instant::now());
    }
}

#[cfg(not(unix))]
fn status(_: &Path, _: bool, _: bool) -> Result<()> {
    bail!(
        "`wormhole status` needs a Linux server: it talks to the running daemon over a Unix socket"
    )
}

/// `wormhole speedtest`: asks the running daemon of this config for a test and shows it.
#[cfg(unix)]
fn speedtest(config: &Config, options: Options) -> Result<()> {
    use std::io::Write;

    use anyhow::Context;
    use wormhole::config::Role;

    if config.role != Role::Entry {
        bail!(
            "run the speed test on the entry side (this is the exit side): the entry is where \
             users connect, and it is the one that can open test streams through the tunnel"
        );
    }
    options.validate()?;
    let socket = config
        .control_socket()
        .context("this config has no control socket")?;
    let style = logging::Style::detect(config.log.color, logging::local_offset());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let live = style.color;
    let report = runtime.block_on(async {
        let connection = wormhole::control::connect(&socket).await?;
        wormhole::control::request(connection, options, |line| {
            // Lines for programs (the panel) are not for a person.
            if line.starts_with(wormhole::speedtest::RESULT_LINE) {
                return;
            }
            // One line, rewritten, on a terminal.
            if live {
                print!("\r\x1b[2K  {} {line}", style.paint(logging::TEAL, "⋯"));
                let _ = std::io::stdout().flush();
            } else {
                println!("  ⋯ {line}");
            }
        })
        .await
    });
    if live {
        print!("\r\x1b[2K");
    }
    let report = report.context("the speed test failed")?;
    print!("{}", report::render(&style, config, &report));
    Ok(())
}

#[cfg(not(unix))]
fn speedtest(_: &Config, _: Options) -> Result<()> {
    bail!(
        "`wormhole speedtest` needs a Linux server: it talks to the running daemon over a Unix \
         socket"
    )
}

fn run(config: Config) -> Result<()> {
    // Still one thread here: the only time the local offset can be read.
    let style = logging::Style::detect(config.log.color, logging::local_offset());
    print!("{}", logging::banner(&style, &config));
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&config.log.level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .event_format(logging::Pretty(style))
        .init();
    for warning in config.warnings() {
        tracing::warn!("{warning}");
    }

    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if let Some(threads) = config.tuning().threads {
        builder.worker_threads(threads);
    }
    let runtime = builder.enable_all().build()?;

    runtime.block_on(async move {
        tokio::select! {
            result = wormhole::run(config) => result,
            _ = shutdown_signal() => {
                tracing::info!("shutting down");
                Ok(())
            }
        }
    })
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => return std::future::pending().await,
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn print_summary(config: &Config) {
    let tuning = config.tuning();
    println!("config OK");
    println!("  role      : {}", role_name(config.role));
    println!("  mode      : {}", mode_name(config.mode));
    println!("  profile   : {}", config.profile.name());
    println!("  transport : {}", config.tunnel.transport.name());
    if let Some(listen) = &config.tunnel.listen {
        println!("  listen    : {listen}");
    }
    if let Some(remote) = &config.tunnel.remote {
        println!("  remote    : {remote}");
    }
    if config.tunnel.separate_download {
        let dt = config.download_transport().name();
        if let Some(dr) = &config.tunnel.download_remote {
            println!("  download  : {dr} ({dt})");
        } else {
            let dl = config
                .tunnel
                .download_listen
                .as_deref()
                .or(config.tunnel.listen.as_deref())
                .unwrap_or("-");
            println!("  download  : {dl} ({dt})");
        }
    }
    if !config.tunnel.fallback_remotes.is_empty() {
        let remotes: Vec<&str> = config.remotes().collect();
        println!("  remotes   : {} (in this order)", remotes.join(", "));
    }
    if let Some(dns) = &config.tunnel.dns {
        if config.is_acceptor() {
            println!(
                "  dns       : the authoritative server of {} (resolvers ask here)",
                dns.domain
            );
        } else {
            let count = dns.resolver_addrs().map_or(0, |r| r.len());
            println!(
                "  dns       : through {count} resolver{} to {} ({} cop{} of each packet, \
                 {}{})",
                if count == 1 { "" } else { "s" },
                dns.domain,
                dns.duplicate,
                if dns.duplicate == 1 { "y" } else { "ies" },
                dns.balance,
                if dns.scan { ", tested first" } else { "" }
            );
        }
    }
    let cipher = Cipher::for_config(config.tunnel.encryption);
    match config.tunnel.encryption {
        _ if config.tunnel.transport == TransportKind::Quic => {
            println!("  encryption: TLS 1.3 (QUIC), both sides authenticated by the token")
        }
        Encryption::Auto if config.is_acceptor() => {
            println!("  encryption: auto (accepts chacha20-poly1305 and aes-256-gcm)")
        }
        Encryption::Auto => println!("  encryption: auto ({} on this CPU)", cipher.name()),
        e => println!("  encryption: {}", e.name()),
    }
    let mux = config.mux();
    if mux.enabled {
        println!(
            "  mux       : connections={} max_streams={} window={}B ping={}s coalesce={}",
            mux.connections,
            mux.max_streams,
            mux.stream_window,
            mux.ping_interval.as_secs(),
            if mux.coalesce { "on" } else { "off" }
        );
        let lowat = mux
            .notsent_lowat
            .map_or("off".to_string(), |v| format!("{v}B"));
        println!(
            "              datagram_buffer={}B datagram_queue={} notsent_lowat={lowat}",
            mux.datagram_buffer, mux.datagram_queue
        );
    } else {
        println!("  mux       : off");
    }
    if matches!(
        config.tunnel.transport,
        TransportKind::Ws | TransportKind::Wss
    ) {
        let ws = config.tunnel.ws.as_ref();
        let path = ws.map_or("/", |w| w.path.as_str());
        let host = ws.and_then(|w| w.host.as_deref()).unwrap_or("-");
        println!("  ws        : path={path} host={host}");
    }
    if config.tunnel.transport == TransportKind::Quic {
        let quic = config.tunnel.quic.clone().unwrap_or_default();
        let sni = match &quic.sni {
            Some(sni) => format!(" sni={sni}"),
            None => String::new(),
        };
        let obfs = if quic.obfs { " obfs=on" } else { "" };
        println!(
            "  quic      : congestion={} alpn={}{sni}{obfs}",
            quic.congestion.name(),
            quic.alpn
        );
    }
    if config.tunnel.transport == TransportKind::Auto {
        let names: Vec<&str> = config
            .auto_transports()
            .iter()
            .map(|k| k.name())
            .collect();
        println!(
            "  auto      : {} together; the dialing side moves to the one that gets through",
            names.join(", ")
        );
    }
    if config.tunnel.transport == TransportKind::Multi {
        if let Ok(members) = config.multi_members() {
            let each = wormhole::multi::connections_each(mux.connections, members.len());
            for (kind, addr) in members {
                println!("  multi     : {} on {addr} ({each} sessions)", kind.name());
            }
        }
    }
    if matches!(
        config.tunnel.transport,
        TransportKind::Kcp | TransportKind::Paqet | TransportKind::Spoof
    ) {
        let kcp = config.kcp();
        let t = kcp.timing();
        let carrier = match config.tunnel.transport {
            TransportKind::Paqet => "raw IPv4 TCP".to_string(),
            TransportKind::Spoof => match &config.tunnel.spoof {
                Some(sp) => format!(
                    "forged IPv4 (send={}, recv={}, {} source IP(s))",
                    sp.effective_send_protocol().name(),
                    sp.effective_recv_protocol().name(),
                    sp.source_pool().map_or(0, |p| p.len())
                ),
                None => "forged IPv4".to_string(),
            },
            _ => "UDP".to_string(),
        };
        println!(
            "  {}      : mode={} (nodelay={} interval={}ms resend={} no_congestion={}) \
             window={}/{} mtu={} fec={}, packets sealed with the token, carried over {}",
            config.tunnel.transport.name(),
            kcp.mode.name(),
            t.nodelay,
            t.interval_ms,
            t.resend,
            t.no_congestion,
            kcp.send_window,
            kcp.recv_window,
            kcp.mtu,
            match kcp.fec() {
                Some((data, parity)) => format!("{data}+{parity}"),
                None => "off".into(),
            },
            carrier,
        );
    }
    if config.tunnel.transport == TransportKind::Wss {
        let tls = config.tunnel.tls.clone().unwrap_or_default();
        if let Some(cert) = &tls.cert {
            println!(
                "  tls cert  : {} (reloaded when it changes)",
                cert.display()
            );
        } else {
            let verify = if tls.pin_sha256.is_some() {
                "pinned certificate (pin_sha256)"
            } else if tls.insecure {
                "none (insecure)"
            } else {
                "Mozilla root certificates"
            };
            println!("  tls verify: {verify}");
            if let Some(sni) = &tls.sni {
                println!("  tls sni   : {sni}");
            }
        }
    }
    println!(
        "  tuning    : nodelay={} buffer={}B keepalive={}s",
        tuning.nodelay,
        tuning.buffer_size,
        tuning.keepalive.as_secs()
    );
    if let Some(s) = &tuning.sockopt {
        let set = [
            s.mss.map(|v| format!("mss={v}")),
            s.user_timeout_secs.map(|v| format!("user_timeout={v}s")),
            s.congestion.as_ref().map(|v| format!("congestion={v}")),
            s.interface.as_ref().map(|v| format!("interface={v}")),
            s.mark.map(|v| format!("mark={v}")),
            (!s.custom.is_empty()).then(|| format!("custom={}", s.custom.len())),
        ];
        let set: Vec<String> = set.into_iter().flatten().collect();
        println!("  sockopt   : {} on tunnel connections", set.join(" "));
        if let Err(e) = wormhole::transport::sockopt::probe(s) {
            println!("  warning   : {e}");
        }
    }
    if let Some(dscp) = tuning.dscp {
        let name = Dscp::name_of(dscp).map_or(String::new(), |n| format!(" ({n})"));
        let sockets = if config.tunnel.transport == TransportKind::Quic {
            "UDP sockets to targets (not QUIC's)"
        } else {
            "tunnel sockets and UDP sockets to targets"
        };
        println!("  dscp      : {dscp}{name} on {sockets}");
    }
    if config.forward.iter().any(|f| f.protocol.has_udp()) {
        println!(
            "  udp       : timeout={}s max_flows={} per rule",
            tuning.udp.timeout.as_secs(),
            tuning.udp.max_flows
        );
    }
    for f in &config.forward {
        let copies = f
            .duplication()
            .map(|d| format!(", {} copies {} ms apart", d.copies, d.gap_ms))
            .unwrap_or_default();
        println!(
            "  forward   : {} -> {} ({}{copies})",
            f.listen,
            f.target,
            f.protocol.name()
        );
    }
    for warning in config.warnings() {
        println!("warning: {warning}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "role = \"entry\"\nmode = \"direct\"\n[tunnel]\ntransport = \"tcpmux\"\n\
                        remote = \"203.0.113.1:3080\"\ntoken = \"test-token-0123456789\"\n\
                        [[forward]]\nlisten = \"0.0.0.0:53\"\ntarget = \"127.0.0.1:53\"\n\
                        protocol = \"udp\"\n";

    #[test]
    fn check_json_describes_a_good_config() {
        let doc = check_ok(&Config::parse(GOOD).unwrap());
        assert_eq!(doc["ok"], true);
        assert_eq!(doc["role"], "entry");
        assert_eq!(doc["transport"], "tcpmux");
        assert_eq!(doc["remote"], "203.0.113.1:3080");
        assert_eq!(doc["listen"], serde_json::Value::Null);
        assert_eq!(doc["mux"], true);
        assert_eq!(doc["forwards"][0]["protocol"], "udp");
        assert!(doc["warnings"].as_array().unwrap().is_empty());
    }

    #[test]
    fn check_json_names_the_setting_at_fault() {
        let bad = GOOD.replace("test-token-0123456789", "short");
        let doc = check_error(&Config::parse(&bad).unwrap_err(), Some(&bad));
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["key"], "tunnel.token");
        assert!(
            doc["error"].as_str().unwrap().contains("16 characters"),
            "{doc}"
        );
        assert!(doc.get("line").is_none(), "{doc}");

        let exit = GOOD.replace("role = \"entry\"", "role = \"exit\"");
        let doc = check_error(&Config::parse(&exit).unwrap_err(), Some(&exit));
        assert_eq!(doc["key"], "tunnel.listen", "{doc}");

        // A message that names no setting has no key.
        let bare = &GOOD[..GOOD.find("[[forward]]").unwrap()];
        let doc = check_error(&Config::parse(bare).unwrap_err(), Some(bare));
        assert!(
            doc["error"].as_str().unwrap().contains("[[forward]]"),
            "{doc}"
        );
        assert!(doc.get("key").is_none(), "{doc}");
    }

    #[test]
    fn check_json_points_at_a_syntax_error() {
        let broken = GOOD.replace("mode = \"direct\"", "mode = direct");
        let doc = check_error(&Config::parse(&broken).unwrap_err(), Some(&broken));
        assert_eq!(doc["ok"], false);
        assert_eq!(doc["line"], 2, "{doc}");
        assert_eq!(doc["column"], 8, "{doc}");
    }
}
