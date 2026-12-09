//! Multi-socket UDP hole punching (P2 of the EasyTier-inspired plan).
//!
//! Off by default (`p2p-mode` unset/`off`): every entry point here is only reached from the
//! feature-gated hooks in `client.rs` / `rendezvous_mediator.rs`, so the established single-socket
//! punch path runs untouched unless a user opts in.
//!
//! The engine opens several UDP sockets, learns each one's public mapping from hbbs
//! (`TestNatResponse.socket_addr`), publishes those as punch candidates, and then punches from
//! every socket at every peer candidate (plus predicted ports). The first socket that gets a
//! reply for its own probe, or any non-probe datagram from the peer, has an open hole and is
//! handed to KCP.

use hbb_common::{
    anyhow::anyhow,
    bytes::Bytes,
    futures::{
        future::{select_ok, BoxFuture},
        FutureExt,
    },
    log,
    protobuf::Message as _,
    rendezvous_proto::{rendezvous_message, RendezvousMessage, TestNatRequest},
    tokio::{self, net::UdpSocket},
    AddrMangle, ResultType,
};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

const PUNCH_PROBE: [u8; 4] = *b"RDP?";
const PUNCH_ACK: [u8; 4] = *b"RDP!";

pub mod upnp;

/// `p2p-mode`: `off` (default) / `auto` / `force`. Anything unrecognised means off.
pub fn enabled() -> bool {
    matches!(
        crate::common::get_local_option("p2p-mode")
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "auto" | "force"
    )
}

/// How many sockets to open. `p2p-udp-sockets` overrides; the default is small on mobile and a
/// modest fan-out on desktop, since each socket is a NAT mapping and a file descriptor.
pub fn socket_count() -> usize {
    if let Ok(n) = crate::common::get_local_option("p2p-udp-sockets")
        .trim()
        .parse::<usize>()
    {
        if n > 0 {
            return n.min(96);
        }
    }
    if cfg!(any(target_os = "android", target_os = "ios")) {
        4
    } else {
        8
    }
}

/// Ports around `base` to also try, for an EasySym-style NAT whose mapping ports increment or
/// decrement predictably. `p2p-port-predict` overrides the default span.
pub fn predict(base: SocketAddr, range: u16, out: &mut Vec<SocketAddr>) {
    let p = base.port();
    let lo = p.saturating_sub(range);
    let hi = p.saturating_add(range);
    for port in lo..=hi {
        if port != 0 && port != p {
            out.push(SocketAddr::new(base.ip(), port));
        }
    }
}

pub fn predict_range() -> u16 {
    crate::common::get_local_option("p2p-port-predict")
        .trim()
        .parse::<u16>()
        .unwrap_or(20)
        .min(64)
}

fn packet(tag: &[u8; 4], tid: u64) -> [u8; 12] {
    let mut p = [0u8; 12];
    p[..4].copy_from_slice(tag);
    p[4..].copy_from_slice(&tid.to_le_bytes());
    p
}

fn packet_tid(data: &[u8], tag: &[u8; 4]) -> Option<u64> {
    if data.len() != 12 || &data[..4] != tag {
        return None;
    }
    data[4..].try_into().ok().map(u64::from_le_bytes)
}

/// A set of bound sockets plus the public mapping observed for each.
pub struct PunchPool {
    sockets: Vec<Arc<UdpSocket>>,
    mapped: Vec<SocketAddr>,
}

impl PunchPool {
    /// Bind `n` sockets and ask hbbs for each one's public mapping. A socket that never answers
    /// is dropped, so a half-dead pool does not advertise addresses nothing will answer on.
    pub async fn new(rendezvous_server: &str, n: usize) -> ResultType<Self> {
        let server = resolve(rendezvous_server).await?;
        let mut sockets = Vec::with_capacity(n);
        let mut mapped = Vec::with_capacity(n);
        for _ in 0..n.max(1) {
            let socket = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => Arc::new(s),
                Err(err) => {
                    log::debug!("p2p: bind failed: {err}");
                    continue;
                }
            };
            if let Some(addr) = mapped_addr(&socket, server).await {
                mapped.push(addr);
                sockets.push(socket);
            }
        }
        if sockets.is_empty() {
            return Err(anyhow!("p2p: no usable UDP socket"));
        }
        if crate::common::get_local_option("enable-upnp")
            .trim()
            .eq_ignore_ascii_case("y")
        {
            if let Some(port) = sockets
                .first()
                .and_then(|s| s.local_addr().ok())
                .map(|a| a.port())
            {
                if let Ok(local_ip) = crate::common::get_local_option("local-ip-addr")
                    .trim()
                    .parse::<std::net::IpAddr>()
                {
                    if let Some(ext) = upnp::map_udp(local_ip, port).await {
                        if !mapped.contains(&ext) {
                            mapped.push(ext);
                        }
                    }
                }
            }
        }
        Ok(Self { sockets, mapped })
    }

    /// The encoded public candidates to publish in `PunchHoleRequest` / `PunchHoleSent`.
    pub fn candidates(&self) -> Vec<Bytes> {
        let mut out: Vec<Bytes> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for addr in &self.mapped {
            if seen.insert(*addr) {
                out.push(AddrMangle::encode(*addr).into());
            }
        }
        out
    }

    /// Punch from every socket at `targets` and return the first socket that completes a
    /// two-way exchange with the peer, already `connect`ed to it.
    pub async fn punch(
        &self,
        targets: &[SocketAddr],
        timeout_ms: u64,
    ) -> ResultType<(Arc<UdpSocket>, SocketAddr)> {
        if targets.is_empty() {
            return Err(anyhow!("p2p: no punch targets"));
        }
        let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
        let mut futs: Vec<BoxFuture<'static, ResultType<(Arc<UdpSocket>, SocketAddr)>>> =
            Vec::new();
        for socket in &self.sockets {
            let socket = socket.clone();
            let targets = targets.to_vec();
            futs.push(
                async move {
                    let peer = punch_one(socket.clone(), &targets, deadline).await?;
                    Ok((socket, peer))
                }
                .boxed(),
            );
        }
        let ((socket, peer), _) = select_ok(futs).await?;
        socket.connect(peer).await?;
        Ok((socket, peer))
    }
}

async fn resolve(rendezvous_server: &str) -> ResultType<SocketAddr> {
    let host = hbb_common::socket_client::check_port(
        rendezvous_server,
        hbb_common::config::RENDEZVOUS_PORT,
    );
    let mut addrs = tokio::net::lookup_host(host.as_str()).await?;
    addrs
        .next()
        .ok_or_else(|| anyhow!("p2p: cannot resolve {host}"))
}

/// Ask hbbs, over this exact socket, what public address it sees.
async fn mapped_addr(socket: &Arc<UdpSocket>, server: SocketAddr) -> Option<SocketAddr> {
    let mut msg = RendezvousMessage::new();
    msg.set_test_nat_request(TestNatRequest::new());
    let data = msg.write_to_bytes().ok()?;
    socket.send_to(&data, server).await.ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_millis(1500), socket.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    match RendezvousMessage::parse_from_bytes(&buf[..n]).ok()?.union {
        Some(rendezvous_message::Union::TestNatResponse(resp)) => {
            if resp.socket_addr.is_empty() {
                None
            } else {
                let addr = AddrMangle::decode(&resp.socket_addr[..]);
                (addr.port() > 0).then_some(addr)
            }
        }
        _ => None,
    }
}

/// Punch one socket against a set of targets until the deadline. Returns the peer address once a
/// reply proves the hole is open in both directions.
async fn punch_one(
    socket: Arc<UdpSocket>,
    targets: &[SocketAddr],
    deadline: std::time::Instant,
) -> ResultType<SocketAddr> {
    let tid = next_tid();
    let probe = packet(&PUNCH_PROBE, tid);
    let mut buf = [0u8; 1500];
    let mut interval = Duration::from_millis(60);
    let mut next_send = tokio::time::Instant::now();
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(anyhow!("p2p: punch timed out"));
        }
        let now = tokio::time::Instant::now();
        if now >= next_send {
            for t in targets {
                socket.send_to(&probe, t).await.ok();
            }
            next_send = now + interval;
            interval = std::cmp::min(interval.mul_f32(1.4), Duration::from_millis(220));
        }
        let wait = std::cmp::min(
            Duration::from_millis(50),
            deadline.saturating_duration_since(std::time::Instant::now()),
        );
        let recv = tokio::time::timeout(wait, socket.recv_from(&mut buf)).await;
        let Ok(Ok((n, src))) = recv else { continue };
        if packet_tid(&buf[..n], &PUNCH_ACK) == Some(tid) {
            return Ok(src);
        }
        if let Some(peer_tid) = packet_tid(&buf[..n], &PUNCH_PROBE) {
            socket.send_to(&packet(&PUNCH_ACK, peer_tid), src).await.ok();
            continue;
        }
        if packet_tid(&buf[..n], &PUNCH_ACK).is_none() && n > 0 {
            // The peer already speaks KCP on this path.
            return Ok(src);
        }
    }
}

fn next_tid() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
    SEQ.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predict_covers_both_sides_and_skips_base() {
        let base: SocketAddr = "203.0.113.9:5000".parse().unwrap();
        let mut out = Vec::new();
        predict(base, 3, &mut out);
        assert!(out.contains(&"203.0.113.9:4999".parse().unwrap()));
        assert!(out.contains(&"203.0.113.9:5003".parse().unwrap()));
        assert!(!out.contains(&base));
    }

    #[test]
    fn packet_round_trips() {
        let p = packet(&PUNCH_PROBE, 42);
        assert_eq!(packet_tid(&p, &PUNCH_PROBE), Some(42));
        assert_eq!(packet_tid(&p, &PUNCH_ACK), None);
    }
}
