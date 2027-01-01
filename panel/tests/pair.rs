//! Making a tunnel as a pair, through the hub and a real agent, with real `wormhole` daemons
//! (run as child processes instead of systemd units): create, traffic, edit, stop, delete,
//! and a create that cannot connect leaving nothing behind. The daemons' status comes over their control sockets, which are Unix only.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wormhole_panel::agent::{self, Agent};
use wormhole_panel::db::Db;
use wormhole_panel::hub::{Hub, LOCAL};
use wormhole_panel::manage::Processes;
use wormhole_panel::pair::{self, PairRequest};
use wormhole_panel::standby::{self, AddRequest};
use wormhole_panel::wire::ForwardInfo;

/// The `wormhole` program, next to the test programs (built by `cargo build -p wormhole`).
fn wormhole_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bin = exe.parent()?.parent()?.join("wormhole");
    bin.exists().then_some(bin)
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn echo_server() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

async fn through(port: u16, what: &[u8]) -> bool {
    for _ in 0..40 {
        if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            if s.write_all(what).await.is_ok() {
                let mut back = vec![0u8; what.len()];
                let read = tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut back));
                if matches!(read.await, Ok(Ok(_))) && back == what {
                    return true;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}

async fn finished(hub: &Hub, id: &str) -> wormhole_panel::pair::Op {
    for _ in 0..600 {
        let op = hub.ops.get(id).expect("the operation is known");
        if op.state != "running" {
            return op;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the operation did not finish");
}

/// Waits until the panel has heard from both servers that they have this tunnel.
async fn seen_on_both(hub: &Hub, name: &str) {
    for _ in 0..100 {
        let on = hub.snapshot().unwrap();
        let sides = on
            .iter()
            .filter(|s| s.tunnels.iter().any(|t| t.info.name == name));
        if sides.count() == 2 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{name} is not on two servers");
}

fn files(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

#[tokio::test]
async fn a_pair_is_made_edited_stopped_deleted_and_a_failure_leaves_nothing() {
    let Some(binary) = wormhole_binary() else {
        eprintln!("skipped: build the wormhole program first (cargo build -p wormhole)");
        return;
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter("wormhole_panel=debug,wormhole=warn")
        .with_test_writer()
        .try_init();

    // The panel's own server (entry) and an agent (exit), each with its own tunnel directory.
    let root = tempfile::tempdir().unwrap();
    let local_dir = root.path().join("local");
    let agent_dir = root.path().join("agent");
    std::fs::create_dir_all(&local_dir).unwrap();
    std::fs::create_dir_all(&agent_dir).unwrap();

    let hub = Hub::with_options(
        Db::in_memory().unwrap(),
        local_dir.clone(),
        Arc::new(Processes::new(&local_dir, &binary)),
        Duration::from_secs(8),
        None,
        None,
    );
    tokio::spawn(hub.clone().run_local());
    let acceptor = wormhole::link::Acceptor::bind("127.0.0.1:0", &hub.link_token().unwrap())
        .await
        .unwrap();
    let addr = acceptor.local_addr().unwrap().to_string();
    tokio::spawn(hub.clone().serve_agents(acceptor));

    let code = hub.create_join(Some("far-away"), &addr).unwrap();
    let agent_file = root.path().join("agent.toml");
    let mut config = agent::enroll_from_code(&code, &agent_file).unwrap();
    config.wormhole_dir = agent_dir.clone();
    config.save(&agent_file).unwrap();
    let agent = Agent::with_services(
        &agent_file,
        config,
        Arc::new(Processes::new(&agent_dir, &binary)),
    );
    tokio::spawn(agent.run());
    let exit_id = {
        let mut id = None;
        for _ in 0..100 {
            id = hub
                .snapshot()
                .unwrap()
                .into_iter()
                .find(|s| !s.local && s.online)
                .map(|s| s.id);
            if id.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        id.expect("the agent joined")
    };

    let target = echo_server().await;
    let listen = free_port();
    let front = free_port();
    let request = |front: u16, dial_port: u16| PairRequest {
        dns_domain: None,
        dns_resolvers: None,
        dns_duplicate: None,
        dns_balance: None,
        dns_base64: None,
        name: "pair-1".into(),
        entry: LOCAL.into(),
        exit: exit_id.clone(),
        mode: "reverse".into(),
        transport: "tcpmux".into(),
        profile: None,
        listen: format!("127.0.0.1:{listen}"),
        dial: format!("127.0.0.1:{dial_port}"),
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
        forwards: vec![ForwardInfo {
            listen: format!("127.0.0.1:{front}"),
            target: format!("127.0.0.1:{target}"),
            protocol: "tcp".into(),
        }],
        rotate: false,
        network: None,
        spoof: None,
        ..Default::default()
    };

    // ---- a check names a taken port ----
    let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = holder.local_addr().unwrap().port();
    let mut clash = request(taken, listen);
    clash.name = "clash".into();
    let (entry_check, _) = pair::check(&hub, &clash).await.unwrap();
    if cfg!(target_os = "linux") {
        assert!(!entry_check.ok, "{entry_check:?}");
        assert_eq!(entry_check.conflicts[0].port, taken);
    }
    drop(holder);

    // ---- create ----
    let op = pair::create(&hub, request(front, listen)).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(done.steps.iter().all(|s| s.state == "ok"), "{done:?}");
    assert!(local_dir.join("pair-1.toml").exists());
    assert!(agent_dir.join("pair-1.toml").exists());
    assert!(through(front, b"hello through the pair").await);
    // the entry's numbers are being remembered for the charts
    let mut points = 0;
    for _ in 0..50 {
        points = hub
            .history
            .series("tun:pair-1:rate", wormhole_panel::history::Range::Hour)
            .unwrap()
            .len();
        if points > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(points > 0, "no history was recorded for the tunnel");
    // the same name again is refused while it exists (once the servers have reported it)
    for _ in 0..60 {
        let known = hub
            .snapshot()
            .unwrap()
            .iter()
            .filter(|s| s.tunnels.iter().any(|t| t.info.name == "pair-1"))
            .count();
        if known == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let again = pair::create(&hub, request(front, listen)).unwrap();
    assert_eq!(
        finished(&hub, &again).await.error.as_deref(),
        Some("name_taken")
    );

    // ---- edit: another front port, the token kept ----
    let new_front = free_port();
    let op = pair::edit(&hub, request(new_front, listen)).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(through(new_front, b"after the edit").await);

    // ---- a new token on both sides ----
    let mut rotate = request(new_front, listen);
    rotate.rotate = true;
    let op = pair::edit(&hub, rotate).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(through(new_front, b"after the new token").await);

    // ---- stop ----
    let op = pair::control(&hub, "pair-1", "stop").unwrap();
    assert_eq!(finished(&hub, &op).await.state, "done");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", new_front))
        .await
        .is_err());

    // ---- delete ----
    let op = pair::delete(&hub, "pair-1").unwrap();
    assert_eq!(finished(&hub, &op).await.state, "done");
    assert!(files(&local_dir).is_empty(), "{:?}", files(&local_dir));
    assert!(files(&agent_dir).is_empty(), "{:?}", files(&agent_dir));

    // ---- a tunnel that cannot connect is undone on both sides ----
    let dead = free_port();
    let mut broken = request(free_port(), dead);
    broken.name = "broken".into();
    let op = pair::create(&hub, broken).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "failed", "{done:?}");
    assert_eq!(done.undone, Some(true));
    assert_eq!(done.steps.last().unwrap().id, "connect");
    assert!(files(&local_dir).is_empty(), "{:?}", files(&local_dir));
    assert!(files(&agent_dir).is_empty(), "{:?}", files(&agent_dir));
}

/// An agent of its own in `dir`, joined to the hub: its server id once it is connected.
async fn join_agent(
    hub: &Arc<Hub>,
    addr: &str,
    root: &Path,
    name: &str,
    binary: &Path,
) -> (String, PathBuf) {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let before: Vec<String> = hub.snapshot().unwrap().into_iter().map(|s| s.id).collect();
    let code = hub.create_join(Some(name), addr).unwrap();
    let file = root.join(format!("{name}.toml"));
    let mut config = agent::enroll_from_code(&code, &file).unwrap();
    config.wormhole_dir = dir.clone();
    config.save(&file).unwrap();
    let agent = Agent::with_services(&file, config, Arc::new(Processes::new(&dir, binary)));
    tokio::spawn(agent.run());
    for _ in 0..100 {
        if let Some(s) = hub
            .snapshot()
            .unwrap()
            .into_iter()
            .find(|s| s.online && !before.contains(&s.id))
        {
            return (s.id, dir);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{name} did not join");
}

/// A tunnel's exit moves to another server: set up there first, taken off the server it
/// left once the new pair is connected, and the traffic goes on. A move whose new pair does
/// not connect changes nothing: the panel's side gets its old config back (token and all),
/// the server it was to move to loses it, and the old pair carries traffic again.
#[tokio::test]
async fn a_tunnel_moves_to_another_server_and_a_move_that_fails_changes_nothing() {
    let Some(binary) = wormhole_binary() else {
        eprintln!("skipped: build the wormhole program first (cargo build -p wormhole)");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let local_dir = root.path().join("local");
    std::fs::create_dir_all(&local_dir).unwrap();
    let hub = Hub::with_options(
        Db::in_memory().unwrap(),
        local_dir.clone(),
        Arc::new(Processes::new(&local_dir, &binary)),
        Duration::from_secs(8),
        None,
        None,
    );
    tokio::spawn(hub.clone().run_local());
    let acceptor = wormhole::link::Acceptor::bind("127.0.0.1:0", &hub.link_token().unwrap())
        .await
        .unwrap();
    let addr = acceptor.local_addr().unwrap().to_string();
    tokio::spawn(hub.clone().serve_agents(acceptor));
    let (a, a_dir) = join_agent(&hub, &addr, root.path(), "a", &binary).await;
    let (b, b_dir) = join_agent(&hub, &addr, root.path(), "b", &binary).await;

    let target = echo_server().await;
    let (listen, front) = (free_port(), free_port());
    // reverse: the panel's server (entry) listens, the exit dials it
    let request = |exit: &str, dial_port: u16| PairRequest {
        dns_domain: None,
        dns_resolvers: None,
        dns_duplicate: None,
        dns_balance: None,
        dns_base64: None,
        name: "moving".into(),
        entry: LOCAL.into(),
        exit: exit.into(),
        mode: "reverse".into(),
        transport: "tcpmux".into(),
        profile: None,
        listen: format!("127.0.0.1:{listen}"),
        dial: format!("127.0.0.1:{dial_port}"),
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
        forwards: vec![ForwardInfo {
            listen: format!("127.0.0.1:{front}"),
            target: format!("127.0.0.1:{target}"),
            protocol: "tcp".into(),
        }],
        rotate: false,
        network: None,
        spoof: None,
        ..Default::default()
    };
    let op = pair::create(&hub, request(&a, listen)).unwrap();
    assert_eq!(finished(&hub, &op).await.state, "done");
    assert!(through(front, b"on a").await);
    // the panel knows both sides before the move
    for _ in 0..60 {
        let sides = hub
            .snapshot()
            .unwrap()
            .iter()
            .filter(|s| s.tunnels.iter().any(|t| t.info.name == "moving"))
            .count();
        if sides == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // ---- the exit moves from a to b ----
    let op = pair::edit(&hub, request(&b, listen)).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "done", "{done:?}");
    assert!(
        done.steps.iter().any(|s| s.id.starts_with("drop_exit:")),
        "{:?}",
        done.steps
    );
    assert!(done.offline.is_empty());
    assert!(b_dir.join("moving.toml").exists());
    assert!(!a_dir.join("moving.toml").exists(), "a lost it");
    assert!(through(front, b"on b").await);
    for _ in 0..60 {
        let on_a = hub
            .snapshot()
            .unwrap()
            .iter()
            .any(|s| s.id == a && s.tunnels.iter().any(|t| t.info.name == "moving"));
        if !on_a {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // ---- a move back to a that cannot connect (its exit dials a closed port) ----
    let op = pair::edit(&hub, request(&a, free_port())).unwrap();
    let done = finished(&hub, &op).await;
    assert_eq!(done.state, "failed", "{done:?}");
    assert_eq!(done.undone, Some(true), "{done:?}");
    assert!(!a_dir.join("moving.toml").exists(), "a lost it again");
    assert!(b_dir.join("moving.toml").exists(), "b was never touched");
    // b still has the token the panel's side had before: the pair works again
    assert!(through(front, b"back on b").await);
}

/// A tunnel gets a backup from a second entry server. Both entry sides are on this one
/// machine here and want the same user port, so the main tunnel is stopped (as if its server
/// was gone) while the backup carries the traffic.
#[tokio::test]
async fn a_backup_server_takes_over_follows_the_ports_and_goes_with_its_tunnel() {
    let Some(binary) = wormhole_binary() else {
        eprintln!("skipped: build the wormhole program first (cargo build -p wormhole)");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let local_dir = root.path().join("local");
    std::fs::create_dir_all(&local_dir).unwrap();
    let db = Db::in_memory().unwrap();
    let hub = Hub::with_options(
        db.clone(),
        local_dir.clone(),
        Arc::new(Processes::new(&local_dir, &binary)),
        Duration::from_secs(8),
        None,
        None,
    );
    tokio::spawn(hub.clone().run_local());
    let acceptor = wormhole::link::Acceptor::bind("127.0.0.1:0", &hub.link_token().unwrap())
        .await
        .unwrap();
    let addr = acceptor.local_addr().unwrap().to_string();
    tokio::spawn(hub.clone().serve_agents(acceptor));
    let (exit, exit_dir) = join_agent(&hub, &addr, root.path(), "exit", &binary).await;
    let (second, second_dir) = join_agent(&hub, &addr, root.path(), "second", &binary).await;

    let target = echo_server().await;
    let (listen, front) = (free_port(), free_port());
    let request = |front: u16| PairRequest {
        name: "main".into(),
        entry: LOCAL.into(),
        exit: exit.clone(),
        mode: "reverse".into(),
        transport: "tcpmux".into(),
        listen: format!("127.0.0.1:{listen}"),
        dial: format!("127.0.0.1:{listen}"),
        forwards: vec![ForwardInfo {
            listen: format!("127.0.0.1:{front}"),
            target: format!("127.0.0.1:{target}"),
            protocol: "tcp".into(),
        }],
        ..Default::default()
    };
    let add = |entry: &str, port: u16| AddRequest {
        main: "main".into(),
        name: "spare".into(),
        entry: entry.into(),
        dial: "127.0.0.1".into(),
        port,
    };
    let done = |op: pair::Op| assert_eq!(op.state, "done", "{op:?}");
    let ports = |dir: &Path| std::fs::read_to_string(dir.join("spare.toml")).unwrap();

    done(finished(&hub, &pair::create(&hub, request(front)).unwrap()).await);
    assert!(through(front, b"through the main one").await);

    // ---- what cannot be a backup server ----
    for (entry, why) in [
        (LOCAL, "backup_same_entry"),
        (exit.as_str(), "same_server"),
        ("nobody", "offline:nobody"),
    ] {
        let e = standby::add(&hub, &add(entry, free_port())).await;
        assert_eq!(e.unwrap_err().to_string(), why);
    }

    // ---- a backup that cannot be made leaves the main tunnel as it was ----
    let op = standby::add(&hub, &add(&second, free_port()))
        .await
        .unwrap();
    let failed = finished(&hub, &op).await;
    assert_eq!(failed.state, "failed", "the user port is taken: {failed:?}");
    assert_eq!(failed.undone, Some(true));
    assert!(standby::all(&db).unwrap().is_empty());
    assert!(files(&second_dir).is_empty());
    assert!(through(front, b"still through the main one").await);

    // ---- the main one stops, and the backup carries the same port ----
    done(finished(&hub, &pair::control(&hub, "main", "stop").unwrap()).await);
    let op = standby::add(&hub, &add(&second, free_port()))
        .await
        .unwrap();
    done(finished(&hub, &op).await);
    seen_on_both(&hub, "spare").await;
    assert_eq!(standby::backup_of(&db, "main").as_deref(), Some("spare"));
    assert!(through(front, b"through the backup").await);
    let again = standby::add(&hub, &add(&second, free_port())).await;
    assert_eq!(again.unwrap_err().to_string(), "has_backup");

    // ---- an edit of the main tunnel's ports is made on the backup too ----
    // (Here the main one holds the new port on the same machine, so it cannot be: the edit
    // stands, and the backup keeps what it had.)
    let new_front = free_port();
    let edited = finished(&hub, &pair::edit(&hub, request(new_front)).unwrap()).await;
    done(edited.clone());
    let step = edited.steps.last().unwrap();
    assert_eq!((step.id.as_str(), step.state), ("backup_ports", "fail"));
    assert!(ports(&second_dir).contains(&format!("127.0.0.1:{front}")));
    assert!(through(front, b"the backup is as it was").await);
    // With the port free it can be done again.
    done(finished(&hub, &pair::control(&hub, "main", "stop").unwrap()).await);
    done(finished(&hub, &standby::sync(&hub, "main").unwrap()).await);
    assert!(ports(&second_dir).contains(&format!("127.0.0.1:{new_front}")));
    assert!(through(new_front, b"the backup has the new port").await);

    // ---- deleted together ----
    done(finished(&hub, &pair::delete(&hub, "main").unwrap()).await);
    assert!(standby::all(&db).unwrap().is_empty());
    for dir in [&local_dir, &exit_dir, &second_dir] {
        assert!(files(dir).is_empty(), "{:?}", files(dir));
    }
}
