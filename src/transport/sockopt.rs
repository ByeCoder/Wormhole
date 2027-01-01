//! `[tunnel.sockopt]`: kernel options for the tunnel's own TCP connections.
//!
//! They are set on a socket before it connects or listens. The maximum segment size, the
//! interface and the mark have to be there for the first packet; connections a listener
//! accepts take over what the listener has. Nothing here touches the connections of users
//! or to targets.
//!
//! An option that cannot be set is an error that names it, because an interface or a mark
//! left out without a word would send the tunnel another way than the admin chose. The one
//! exception is the congestion control: a kernel without it (a module gone after an update)
//! still carries the tunnel with its own, so that is logged once and left.

use std::io;

use socket2::{Domain, Protocol, SockRef, Socket, Type};

use crate::config::SockoptConfig;

/// Sets every option of `options` on a socket that is not connected or listening yet.
pub fn apply(sock: &SockRef<'_>, options: &SockoptConfig) -> io::Result<()> {
    if let Err(e) = os::congestion(sock, options) {
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(
            || tracing::warn!(error = %e, "the kernel's own congestion control is used instead"),
        );
    }
    os::required(sock, options)
}

/// Tries `options` on a socket of its own, so a wrong interface or a congestion control the
/// kernel does not have is found before a tunnel is written with it.
pub fn probe(options: &SockoptConfig) -> io::Result<()> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    let sock = SockRef::from(&socket);
    os::congestion(&sock, options)?;
    os::required(&sock, options)
}

/// `e` with the option it is about.
#[cfg(target_os = "linux")]
fn named(what: impl std::fmt::Display) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("tunnel.sockopt.{what}: {e}"))
}

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use crate::config::{CustomSockopt, SockoptValue};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    pub fn congestion(sock: &SockRef<'_>, o: &SockoptConfig) -> io::Result<()> {
        let Some(name) = &o.congestion else {
            return Ok(());
        };
        sock.set_tcp_congestion(name.as_bytes())
            .map_err(named(format_args!("congestion = \"{name}\"")))
    }

    pub fn required(sock: &SockRef<'_>, o: &SockoptConfig) -> io::Result<()> {
        if let Some(v) = o.mss {
            sock.set_tcp_mss(v)
                .map_err(named(format_args!("mss = {v}")))?;
        }
        if let Some(v) = o.user_timeout_secs {
            sock.set_tcp_user_timeout(Some(Duration::from_secs(v)))
                .map_err(named(format_args!("user_timeout_secs = {v}")))?;
        }
        if let Some(name) = &o.interface {
            sock.bind_device(Some(name.as_bytes()))
                .map_err(named(format_args!("interface = \"{name}\"")))?;
        }
        if let Some(v) = o.mark {
            sock.set_mark(v)
                .map_err(named(format_args!("mark = {v}")))?;
        }
        for c in &o.custom {
            custom(sock, c).map_err(named(format_args!(
                "custom (level {}, opt {})",
                c.level, c.opt
            )))?;
        }
        Ok(())
    }

    fn custom(sock: &SockRef<'_>, c: &CustomSockopt) -> io::Result<()> {
        let number;
        let bytes: &[u8] = match &c.value {
            SockoptValue::Int(v) => {
                number = v.to_ne_bytes();
                &number
            }
            SockoptValue::Text(s) => s.as_bytes(),
        };
        // SAFETY: the pointer and length are those of a live slice, which the kernel only
        // reads; the descriptor belongs to `sock`.
        let r = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                c.level,
                c.opt,
                bytes.as_ptr().cast(),
                bytes.len() as libc::socklen_t,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod os {
    use super::*;

    pub fn congestion(_: &SockRef<'_>, _: &SockoptConfig) -> io::Result<()> {
        Ok(())
    }

    pub fn required(_: &SockRef<'_>, _: &SockoptConfig) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "[tunnel.sockopt] works on Linux only",
        ))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::config::{CustomSockopt, Profile, SockoptValue, Tuning};
    use crate::transport::tcp::{TcpTransportDialer, TcpTransportListener};
    use std::time::Duration;

    fn tuning(sockopt: SockoptConfig) -> Tuning {
        Tuning {
            sockopt: Some(sockopt.into()),
            ..Tuning::for_profile(Profile::Balanced)
        }
    }

    #[tokio::test]
    async fn both_ends_of_a_connection_have_the_options() {
        for listen in ["127.0.0.1:0", "[::1]:0", "0.0.0.0:0"] {
            let options = SockoptConfig {
                mss: Some(1000),
                user_timeout_secs: Some(20),
                // Built into every kernel.
                congestion: Some("reno".into()),
                // Needs no privilege, and stays with accepted sockets: SO_PRIORITY.
                custom: vec![CustomSockopt {
                    level: libc::SOL_SOCKET,
                    opt: libc::SO_PRIORITY,
                    value: SockoptValue::Int(3),
                }],
                ..Default::default()
            };
            let tuning = tuning(options);
            let Ok(listener) = TcpTransportListener::bind(listen, &tuning).await else {
                assert!(listen.starts_with('['), "{listen}");
                continue; // no IPv6 here
            };
            let port = listener.local_addr().unwrap().port();
            let host = if listen.starts_with('[') {
                "[::1]"
            } else {
                "127.0.0.1"
            };
            let dialer = TcpTransportDialer::new(&format!("{host}:{port}"), &tuning);
            let (dialed, accepted) = tokio::join!(dialer.dial(), listener.accept());
            for stream in [&dialed.unwrap(), &accepted.unwrap().0] {
                let sock = SockRef::from(stream);
                assert!(sock.tcp_mss().unwrap() <= 1000);
                assert_eq!(
                    sock.tcp_user_timeout().unwrap(),
                    Some(Duration::from_secs(20))
                );
                assert!(sock.tcp_congestion().unwrap().starts_with(b"reno"));
            }
        }
    }

    /// One side with a smaller segment size is enough: the other sends no larger ones.
    #[tokio::test]
    async fn the_segment_size_of_one_side_holds_for_both() {
        let plain = Tuning::for_profile(Profile::Balanced);
        let small = tuning(SockoptConfig {
            mss: Some(1000),
            ..Default::default()
        });
        for (l, d) in [(&small, &plain), (&plain, &small)] {
            let listener = TcpTransportListener::bind("127.0.0.1:0", l).await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let dialer = TcpTransportDialer::new(&addr, d);
            let (dialed, accepted) = tokio::join!(dialer.dial(), listener.accept());
            for stream in [&dialed.unwrap(), &accepted.unwrap().0] {
                assert!(SockRef::from(stream).tcp_mss().unwrap() <= 1000);
            }
        }
    }

    #[tokio::test]
    async fn an_option_that_cannot_be_set_is_named() {
        let gone = SockoptConfig {
            interface: Some("wh-not-there".into()),
            ..Default::default()
        };
        let e = probe(&gone).unwrap_err().to_string();
        assert!(e.contains("interface = \"wh-not-there\""), "{e}");
        let dialer = TcpTransportDialer::new("127.0.0.1:9", &tuning(gone.clone()));
        let e = dialer.dial().await.unwrap_err().to_string();
        assert!(e.contains("wh-not-there"), "{e}");
        assert!(TcpTransportListener::bind("127.0.0.1:0", &tuning(gone))
            .await
            .is_err());
    }

    /// The congestion control is found missing by the probe, but does not stop a tunnel.
    #[tokio::test]
    async fn a_missing_congestion_control_does_not_stop_the_tunnel() {
        let options = SockoptConfig {
            congestion: Some("wh_none".into()),
            ..Default::default()
        };
        assert!(probe(&options).unwrap_err().to_string().contains("wh_none"));
        TcpTransportListener::bind("127.0.0.1:0", &tuning(options))
            .await
            .unwrap();
    }
}
