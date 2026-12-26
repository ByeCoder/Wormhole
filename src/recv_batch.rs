//! Reading a UDP forward rule's socket: on Linux several packets per system call
//! (`recvmmsg`), elsewhere one.
//!
//! Every slot has room for the largest UDP payload, so no packet is ever cut short. The
//! slots after the first are only allocated once the socket has shown a backlog (a call
//! filled every slot it had), and freed again after a long run of calls that read one
//! packet each: a quiet rule keeps the one buffer it always had, so a server with a
//! thousand forwarded ports does not pay for batches it does not use.

use std::io;
use std::net::SocketAddr;

use tokio::net::UdpSocket;

/// Largest UDP payload: the first slot of every call.
const FIRST: usize = 64 * 1024;
/// Every other slot of a call: the largest UDP payload too.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const SLOT: usize = FIRST;
/// Packets per call at most (the first slot and the others).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BATCH: usize = 8;
/// Calls in a row that read one packet each before the extra slots are freed.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const QUIET_CALLS: u32 = 4096;

pub struct Receiver {
    first: Box<[u8]>,
    /// `(BATCH - 1) * SLOT` bytes while the socket has a backlog; empty otherwise.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    more: Vec<u8>,
    /// Calls in a row that read a single packet.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    quiet: u32,
}

impl Receiver {
    pub fn new() -> Self {
        Self {
            first: vec![0; FIRST].into_boxed_slice(),
            more: Vec::new(),
            quiet: 0,
        }
    }

    /// Waits for packets and hands each one that one call read to `each`, in order, with
    /// its sender (at least one, unless every packet it read was cut short). `each` may
    /// change the packet in place (to open it).
    #[cfg(not(target_os = "linux"))]
    pub async fn recv(
        &mut self,
        socket: &UdpSocket,
        mut each: impl FnMut(&mut [u8], SocketAddr),
    ) -> io::Result<()> {
        let (n, from) = socket.recv_from(&mut self.first).await?;
        each(&mut self.first[..n], from);
        Ok(())
    }

    /// Waits for packets and hands each one that one call read to `each`, in order, with
    /// its sender (at least one, unless every packet it read was cut short). `each` may
    /// change the packet in place (to open it).
    #[cfg(target_os = "linux")]
    pub async fn recv(
        &mut self,
        socket: &UdpSocket,
        mut each: impl FnMut(&mut [u8], SocketAddr),
    ) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let fd = socket.as_raw_fd();
        let slots = 1 + self.more.len() / SLOT;
        let read = socket
            .async_io(tokio::io::Interest::READABLE, || {
                self.recvmmsg(fd, slots, &mut each)
            })
            .await?;
        if read == slots && self.more.is_empty() {
            // A backlog: the next calls read up to BATCH packets.
            self.more = vec![0; (BATCH - 1) * SLOT];
        }
        if read > 1 {
            self.quiet = 0;
        } else if !self.more.is_empty() {
            self.quiet += 1;
            if self.quiet >= QUIET_CALLS {
                self.more = Vec::new();
                self.quiet = 0;
            }
        }
        Ok(())
    }

    /// One `recvmmsg` call that does not block; returns how many packets it read.
    #[cfg(target_os = "linux")]
    fn recvmmsg(
        &mut self,
        fd: std::os::fd::RawFd,
        slots: usize,
        each: &mut impl FnMut(&mut [u8], SocketAddr),
    ) -> io::Result<usize> {
        use std::mem::{size_of, zeroed};

        // SAFETY: plain C structs, valid when zeroed.
        let mut names: [libc::sockaddr_storage; BATCH] = unsafe { zeroed() };
        let mut iov: [libc::iovec; BATCH] = unsafe { zeroed() };
        let mut msgs: [libc::mmsghdr; BATCH] = unsafe { zeroed() };
        iov[0] = libc::iovec {
            iov_base: self.first.as_mut_ptr().cast(),
            iov_len: self.first.len(),
        };
        for (i, chunk) in self.more.chunks_exact_mut(SLOT).take(slots - 1).enumerate() {
            iov[i + 1] = libc::iovec {
                iov_base: chunk.as_mut_ptr().cast(),
                iov_len: SLOT,
            };
        }
        for i in 0..slots {
            let hdr = &mut msgs[i].msg_hdr;
            hdr.msg_name = (&mut names[i] as *mut libc::sockaddr_storage).cast();
            hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
            hdr.msg_iov = &mut iov[i];
            hdr.msg_iovlen = 1 as _;
        }
        // SAFETY: `msgs` describes `slots` buffers that live for the whole call, each
        // with its own address storage.
        let n = unsafe {
            libc::recvmmsg(
                fd,
                msgs.as_mut_ptr(),
                slots as _,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        for i in 0..n {
            let msg = &msgs[i];
            if msg.msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                continue;
            }
            let Some(from) = socket_addr(&names[i]) else {
                continue;
            };
            let len = msg.msg_len as usize;
            let data = if i == 0 {
                &mut self.first[..len]
            } else {
                &mut self.more[(i - 1) * SLOT..(i - 1) * SLOT + len]
            };
            each(data, from);
        }
        Ok(n)
    }
}

/// The address the kernel wrote for a received packet.
#[cfg(target_os = "linux")]
fn socket_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: the family says the storage holds a sockaddr_in, which it is large
            // and aligned enough for.
            let a =
                unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
            Some(SocketAddrV4::new(ip, u16::from_be(a.sin_port)).into())
        }
        libc::AF_INET6 => {
            // SAFETY: as above, for a sockaddr_in6.
            let a = unsafe {
                &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
            let port = u16::from_be(a.sin6_port);
            Some(SocketAddrV6::new(ip, port, a.sin6_flowinfo, a.sin6_scope_id).into())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_a_burst_and_large_packets() {
        tokio::time::timeout(std::time::Duration::from_secs(20), bursts())
            .await
            .expect("packets were lost");
    }

    async fn bursts() {
        // Room for every burst below, so none of it is dropped before it is read.
        let std_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket2::SockRef::from(&std_socket)
            .set_recv_buffer_size(4 << 20)
            .unwrap();
        std_socket.set_nonblocking(true).unwrap();
        let socket = UdpSocket::from_std(std_socket).unwrap();
        let addr = socket.local_addr().unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut rx = Receiver::new();
        let mut got = Vec::new();

        // One large packet first: it always fits.
        sender.send_to(&vec![9u8; 60_000], addr).unwrap();
        rx.recv(&socket, |p, from| got.push((p.to_vec(), from)))
            .await
            .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0.len(), 60_000);
        assert_eq!(got[0].1, sender.local_addr().unwrap());

        // A burst, read in as few calls as the platform allows, in order, nothing lost.
        got.clear();
        for i in 0..200u32 {
            sender.send_to(&i.to_be_bytes(), addr).unwrap();
        }
        while got.len() < 200 {
            rx.recv(&socket, |p, from| got.push((p.to_vec(), from)))
                .await
                .unwrap();
        }
        for (i, (packet, _)) in got.iter().enumerate() {
            assert_eq!(packet[..], (i as u32).to_be_bytes());
        }

        // A burst of large packets: none is cut short, whichever slot it lands in.
        got.clear();
        for i in 0..40u8 {
            sender.send_to(&vec![i; 8000], addr).unwrap();
        }
        while got.len() < 40 {
            rx.recv(&socket, |p, from| got.push((p.to_vec(), from)))
                .await
                .unwrap();
        }
        for (i, (packet, _)) in got.iter().enumerate() {
            assert_eq!(packet.len(), 8000);
            assert!(packet.iter().all(|&b| b == i as u8));
        }
    }
}
