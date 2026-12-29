use crate::common::*;
use crate::peer::*;
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::future::join_all,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::{
        register_pk_response::Result::{INVALID_ID_FORMAT, TOO_FREQUENT, UUID_MISMATCH},
        *,
    },
    sodiumoxide::crypto::{
        box_, box_::PublicKey, box_::SecretKey, secretbox, sign,
    },
    sodiumoxide::hex,
    tcp::Encrypt,
    tcp::{listen_any, FramedStream},
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex, RwLock},
        time::{interval, Duration},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::Ipv4Network;

use crate::jwt;
use std::io::Error;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

use chrono::{Local, Timelike};
use ip2region::{CachePolicy, Searcher};
use once_cell::sync::Lazy;

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
    RelayServers(RelayServers),
}

const REG_TIMEOUT: i64 = 30_000;
/// Server-initiated keep-alive on TCP/WS rendezvous connections. Must stay
/// well below REG_TIMEOUT so a connected peer's registration never expires.
/// The RustDesk client never initiates keep-alives on a TCP/WS rendezvous
/// connection, it only answers an empty message with an empty message.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
/// Close a TCP/WS rendezvous connection after this long without any message.
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Bound for taking the sink lock of an already registered connection. Another
/// task (punch/relay/ICE response) writes the same sink without a timeout of its
/// own, so this only has to outlast one normal frame write. Missing it touches
/// nothing on the stream, so the beat is simply skipped.
const HEARTBEAT_LOCK_TIMEOUT: u64 = 1_000;
/// Upper bound for one keep-alive write. Cancelling it leaves a possibly
/// half-written frame on the stream, so hitting it closes the connection. It runs
/// on the connection's own read loop, which is why the bound is also what keeps
/// the idle check of that loop alive.
const HEARTBEAT_SEND_TIMEOUT: u64 = 15_000;
/// Window for per-id heartbeat source-address statistics used by duplicate
/// id detection.
/// All heartbeat paths (UDP RegisterPeer and WS/TCP echo) beat every 15s, so
/// this is 20 beats per source; long enough to ride out packet loss and
/// short reconnects, short enough that a roaming stale count ages out soon.
const SOURCE_IP_WINDOW: Duration = Duration::from_secs(300);
/// A source address silent for ~2.7 heartbeat periods (40s — roomy enough to
/// ride out a delayed or lost beat on weak links) is considered gone — e.g.
/// the device switched networks or its socket was rebuilt on reconnect — and
/// is dropped from the stats, so neither can look like a duplicate id. The
/// detection threshold (>8, 9 beats ≈ 135s) guarantees the newest address
/// only reaches it after this expiry has already evicted the previous one.
const SOURCE_IP_EXPIRE: Duration = Duration::from_secs(40);
/// The most an IPv4 datagram carries; the UDP socket serves IPv4 peers too.
const MAX_UDP_PAYLOAD: u64 = 65_507;
/// An online query for about 5000 ids is the largest message a client sends here.
const DEFAULT_MAX_MESSAGE_KB: usize = 64;
/// A knob that can be turned to unbounded is not a bound.
const MAX_MESSAGE_KB_CAP: usize = 64 << 10;
/// tungstenite's default, so raising MAX_MESSAGE_KB does not widen a frame past it.
const WS_DEFAULT_MAX_FRAME_SIZE: usize = 16 << 20;
/// Every connection pays its read buffer up front, and tungstenite's default is 128 KiB.
const WS_BUFFER_SIZE: usize = 8 << 10;
static MAX_MESSAGE: Lazy<usize> =
    Lazy::new(|| max_message_kb(&get_arg("MAX_MESSAGE_KB")) << 10);

fn max_message_kb(arg: &str) -> usize {
    match arg.parse::<usize>() {
        Ok(kb) if kb > 0 => kb.min(MAX_MESSAGE_KB_CAP),
        _ => DEFAULT_MAX_MESSAGE_KB,
    }
}

type TcpStreamSink = SplitSink<Framed<TcpStream, BytesCodec>, Bytes>;
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;
struct SafeWsSink {
    sink: WsSink,
    encrypt: Option<Encrypt>,
}

struct SafeTcpStreamSink {
    sink: TcpStreamSink,
    encrypt: Option<Encrypt>,
}
enum Sink {
    // TcpStream(TcpStreamSink),
    // Ws(WsSink),
    Wss(SafeWsSink),
    Tss(SafeTcpStreamSink),
}

impl Sink {
    async fn send(&mut self, msg: &RendezvousMessage) {
        if let Ok(mut bytes) = msg.write_to_bytes() {
            match self {
                // Sink::TcpStream(mut s) => allow_err!(s.send(Bytes::from(bytes)).await),
                // Sink::Ws(mut s) => allow_err!(s.send(tungstenite::Message::Binary(bytes)).await),
                Sink::Wss(s) => {
                    if let Some(key) = s.encrypt.as_mut() {
                        bytes = key.enc(&bytes);
                    }
                    allow_err!(s.sink.send(tungstenite::Message::Binary(Bytes::from(bytes))).await)
                }
                Sink::Tss(s) => {
                    if let Some(key) = s.encrypt.as_mut() {
                        bytes = key.enc(&bytes);
                    }
                    allow_err!(s.sink.send(Bytes::from(bytes)).await)
                }
            }
        }
    }
}
type Sender = mpsc::UnboundedSender<Data>;
type Receiver = mpsc::UnboundedReceiver<Data>;
static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;
const CHECK_RELAY_TIMEOUT: u64 = 3_000;
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);
static MUST_LOGIN: AtomicBool = AtomicBool::new(false);
/// Default address of the api server running next to hbbs/hbbr.
const DEFAULT_API_ADDR: &str = "http://127.0.0.1:21114";
/// Address of the api server used for shared-id queries and user checks.
/// Comes from `-a/--api-addr`, or the `API_ADDR` env variable (docker),
/// and falls back to `DEFAULT_API_ADDR` when not set.
static API_ADDR: Lazy<String> = Lazy::new(|| {
    let mut addr = get_arg("api-addr");
    if addr.is_empty() {
        // plain env variable, used by docker-compose
        addr = std::env::var("API_ADDR").unwrap_or_default();
    }
    let addr = addr.trim().trim_end_matches('/');
    if addr.is_empty() {
        DEFAULT_API_ADDR.to_owned()
    } else {
        addr.to_owned()
    }
});
/// The peer picks the relay uuid and hbbs forwards it verbatim to whatever
/// relay server the response names, so keep control bytes out of it.
const MAX_RELAY_UUID_LEN: usize = 128;

fn validate_relay_uuid(value: &str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > MAX_RELAY_UUID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid relay UUID");
    }
    Ok(())
}

/// A peer acknowledging a RequestRelay leaves both fields empty.
fn validate_relay_response(uuid: &str, relay_server: &str) -> Result<(), &'static str> {
    if uuid.is_empty() && relay_server.is_empty() {
        return Ok(());
    }
    validate_relay_uuid(uuid)
}

/// Build the copy of a relay request that is forwarded to the destination peer.
///
/// The address is rewritten to the requester's real one so the peer knows where to punch, and
/// everything needed to join the relay (id, uuid, relay_server, secure, ...) is kept. Dropped:
/// the account token, which only the gateway needs, plus any permission override or audit
/// context the requester filled in itself — a peer must only trust permission overrides that
/// come from the server, never from whoever is asking to control it.
fn relay_request_for_peer(request: RequestRelay, addr: SocketAddr) -> RequestRelay {
    RequestRelay {
        socket_addr: AddrMangle::encode(addr).into(),
        token: Default::default(),
        control_permissions: MessageField::none(),
        controlled_context: MessageField::none(),
        ..request
    }
}

#[derive(Clone)]
struct Inner {
    serial: i32,
    version: String,
    software_url: String,
    mask: Option<Ipv4Network>,
    local_ip: String,
    sk: Option<sign::SecretKey>,
    secure_tcp_pk_b: PublicKey,
    secure_tcp_sk_b: SecretKey,
}

/// Heartbeat source-address statistics of a peer id inside the current
/// window. Two different addresses each counting more than four heartbeats
/// means the id is online from multiple machines at the same time (duplicate
/// id). Addresses that stopped beating for SOURCE_IP_EXPIRE are dropped, so
/// a network switch (or a socket rebuild on reconnect) leaves only the new
/// address counted. The full SocketAddr is used instead of the bare IP so
/// that two machines behind the same NAT are still told apart by their
/// mapped ports (only one heartbeat channel is alive at a time).
#[derive(Default)]
struct IpStats {
    window_start: Option<Instant>,
    warned: bool,
    counts: HashMap<SocketAddr, (u32, Instant)>,
}

impl IpStats {
    /// Count one heartbeat from addr. Returns Some(the duplicate addresses)
    /// the first time in the window that two or more addresses have both
    /// counted more than four heartbeats, None otherwise.
    fn record(&mut self, addr: SocketAddr) -> Option<Vec<SocketAddr>> {
        let now = Instant::now();
        if self
            .window_start
            .map(|t| now.duration_since(t) >= SOURCE_IP_WINDOW)
            .unwrap_or(true)
        {
            self.counts.clear();
            self.warned = false;
            self.window_start = Some(now);
        }
        // Drop addresses silent for two heartbeat periods: they are gone
        // (network switch, socket rebuild), not part of a live duplicate id.
        self.counts
            .retain(|_, (_, last)| now.duration_since(*last) < SOURCE_IP_EXPIRE);
        let entry = self.counts.entry(addr).or_insert((0, now));
        entry.0 += 1;
        entry.1 = now;
        if self.warned {
            return None;
        }
        let mut duplicates: Vec<SocketAddr> = self
            .counts
            .iter()
            .filter(|(_, (c, _))| *c > 8)
            .map(|(a, _)| *a)
            .collect();
        if duplicates.len() >= 2 {
            duplicates.sort();
            self.warned = true;
            Some(duplicates)
        } else {
            None
        }
    }
}

#[derive(Clone)]
pub struct RendezvousServer {
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, Arc<Mutex<Sink>>>>>,
    pm: PeerMap,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
    conn_map: Arc<RwLock<HashMap<SocketAddr, Arc<Mutex<(Sink, String)>>>>>,
    id_ips: Arc<Mutex<HashMap<String, IpStats>>>,
    ipv4_searcher: Arc<Searcher>,
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
}

impl RendezvousServer {
    #[tokio::main(flavor = "multi_thread")]
    pub async fn start(port: i32, serial: i32, key: &str, rmem: usize) -> ResultType<()> {
        let (key, sk) = Self::get_server_sk(key);
        let nat_port = port - 1;
        let ws_port = port + 2;
        let pm = PeerMap::new().await?;
        log::info!("serial={}", serial);
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        log::info!("Listening on tcp/udp :{}", port);
        log::info!("Listening on tcp :{}, extra port for NAT test", nat_port);
        log::info!("Listening on websocket :{}", ws_port);
        log::info!("MAX_MESSAGE_KB={}", *MAX_MESSAGE >> 10);
        let mut socket = create_udp_listener(port, rmem).await?;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("software_url: {}, version: {}", software_url, version);
        }
        let mask = get_arg("mask").parse().ok();
        let local_ip = if mask.is_none() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        // For privacy use per connection key pair
        let (secure_tcp_pk_b, secure_tcp_sk_b) = box_::gen_keypair();
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            pm,
            tx: tx.clone(),
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                version,
                software_url,
                sk,
                mask,
                local_ip,
                secure_tcp_pk_b,
                secure_tcp_sk_b,
            }),
            conn_map: Arc::new(RwLock::new(HashMap::new())),
            id_ips: Arc::new(Mutex::new(HashMap::new())),
            ipv4_searcher: Arc::new(Searcher::new("./ip2region_v4.xdb".to_owned(), CachePolicy::FullMemory).unwrap()),
        };
        log::info!("mask: {:?}", rs.inner.mask);
        log::info!("local-ip: {:?}", rs.inner.local_ip);
        std::env::set_var("PORT_FOR_API", port.to_string());
        rs.parse_relay_servers(&get_arg("relay-servers"));
        let mut listener = create_tcp_listener(port).await?;
        let mut listener2 = create_tcp_listener(nat_port).await?;
        let mut listener3 = create_tcp_listener(ws_port).await?;
        let test_addr = std::env::var("TEST_HBBS").unwrap_or_default();
        if std::env::var("ALWAYS_USE_RELAY")
            .unwrap_or_default()
            .to_uppercase()
            == "Y"
        {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );

        let must_login = get_arg("must-login");
        log::debug!("must_login={}", must_login);
        if must_login.to_uppercase() == "Y"
            || (must_login == ""
                && std::env::var("MUST_LOGIN")
                    .unwrap_or_default()
                    .to_uppercase()
                    == "Y")
        {
            MUST_LOGIN.store(true, Ordering::SeqCst);
        }

        log::info!(
            "MUST_LOGIN={}",
            if MUST_LOGIN.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        log::info!("API_ADDR={}", API_ADDR.as_str());
        if test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            tokio::spawn(async move {
                if let Err(err) = test_hbbs(test_addr).await {
                    if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                        let mut test_addr = test_addr;
                        test_addr.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        if let Err(err) = test_hbbs(test_addr).await {
                            log::error!("Failed to run hbbs test with {test_addr}: {err}");
                            std::process::exit(1);
                        }
                    } else {
                        log::error!("Failed to run hbbs test with {test_addr}: {err}");
                        std::process::exit(1);
                    }
                }
            });
        };
        let main_task = async move {
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut socket,
                        &key,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket);
                        socket = create_udp_listener(port, rmem).await?;
                    }
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(nat_port).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(ws_port).await?;
                    }
                }
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => res,
        )
    }

    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        socket: &mut FramedSocket,
        key: &str,
    ) -> LoopFailure {
        let mut timer_check_relay = interval(Duration::from_millis(CHECK_RELAY_TIMEOUT));
        loop {
            tokio::select! {
                _ = timer_check_relay.tick() => {
                    if self.relay_servers0.len() > 1 {
                        let rs = self.relay_servers0.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            check_relay_servers(rs, tx).await;
                        });
                    }
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(msg, addr) => { allow_err!(forward_udp(socket, msg.as_ref(), addr).await); }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); }
                        Data::RelayServers(rs) => { self.relay_servers = Arc::new(rs); }
                    }
                }
                res = socket.next() => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            if let Err(err) = self.handle_udp(&bytes, addr.into(), socket, key).await {
                                log::error!("udp failure: {}", err);
                                return LoopFailure::UdpSocket;
                            }
                        }
                        Some(Err(err)) => {
                            if is_ignorable_udp_error(&err) {
                                log::debug!("udp ignorable failure: {}", err);
                                continue;
                            }
                            log::error!("udp failure: {}", err);
                            return LoopFailure::UdpSocket;
                        }
                        None => {
                            // unreachable!() ?
                        }
                    }
                }
                res = listener2.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("listener2.accept failed: {}", err);
                           return LoopFailure::Listener2;
                        }
                    }
                }
                res = listener3.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, true).await;
                        }
                        Err(err) => {
                           log::error!("listener3.accept failed: {}", err);
                           return LoopFailure::Listener3;
                        }
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, false).await;
                        }
                       Err(err) => {
                           log::error!("listener.accept failed: {}", err);
                           return LoopFailure::Listener;
                       }
                    }
                }
            }
        }
    }

    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &BytesMut,
        addr: SocketAddr,
        socket: &mut FramedSocket,
        key: &str,
    ) -> ResultType<()> {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        let request_pk = self.update_addr(rp.id, addr).await;
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_peer_response(RegisterPeerResponse {
                            request_pk,
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    let response = self.handle_register_pk(rk, addr, false).await;
                    match response {
                        Err(err) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: err.into(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                        Ok(res) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: res.into(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // UDP PunchHoleRequest is intentionally unsupported.
                    // The supported client path sends PunchHoleRequest over TCP/WS.
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    // UDP PunchHoleSent is intentionally unsupported to avoid UDP reflection/amplification
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    // UDP LocalAddr is intentionally unsupported to avoid UDP reflection/amplification
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if try_into_v4(addr).ip().is_loopback() && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "configure updated: serial={} rendezvous-servers={:?}",
                            self.inner.serial,
                            self.rendezvous_servers
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[inline]
    async fn handle_tcp(
        &mut self,
        bytes: &[u8],
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> bool {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            // log::debug!("Received TCP message from {}: {:?}", addr, msg_in);
            match msg_in.union {
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // there maybe several attempt, so sink can be none
                    if let Some(sink) = sink.take() {
                        self.tcp_punch
                            .lock()
                            .await
                            .insert(try_into_v4(addr), Arc::new(Mutex::new(sink)));
                    }
                    allow_err!(self.handle_tcp_punch_hole_request(addr, ph, key, ws).await);
                    return true;
                }
                Some(rendezvous_message::Union::RequestRelay(rf)) => {
                    if let Err(err) = validate_relay_uuid(&rf.uuid) {
                        log::warn!(
                            "Drop RequestRelay from {}: {} (length {})",
                            addr,
                            err,
                            rf.uuid.len()
                        );
                        return false;
                    }
                    // there maybe several attempt, so sink can be none
                    if let Some(sink) = sink.take() {
                        self.tcp_punch
                            .lock()
                            .await
                            .insert(try_into_v4(addr), Arc::new(Mutex::new(sink)));
                    }
                    if let Some(peer) = self.pm.get_in_memory(&rf.id).await {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_request_relay(relay_request_for_peer(rf, addr));
                        let peer_addr = peer.read().await.socket_addr;
                        self.tx.send(Data::Msg(msg_out.into(), peer_addr)).ok();
                    }
                    return true;
                }
                Some(rendezvous_message::Union::RelayResponse(mut rr)) => {
                    if let Err(err) = validate_relay_response(&rr.uuid, &rr.relay_server) {
                        log::warn!(
                            "Drop RelayResponse from {}: {} (length {})",
                            addr,
                            err,
                            rr.uuid.len()
                        );
                        return false;
                    }
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
                    rr.socket_addr = Default::default();
                    let id = rr.id();
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id.to_owned()).await;
                        rr.set_pk(pk);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    if !rr.relay_server.is_empty() {
                        if self.is_lan(addr_b) {
                            // https://github.com/rustdesk/rustdesk-server/issues/24
                            rr.relay_server = self.inner.local_ip.clone();
                        } else if rr.relay_server == self.inner.local_ip {
                            rr.relay_server = self.get_relay_server(self.to_ip(addr), self.to_ip(addr_b));
                        }
                    }
                    msg_out.set_relay_response(rr);
                    allow_err!(self.send_to_tcp_sync(msg_out, addr_b).await);
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    allow_err!(self.handle_hole_sent(phs, addr, None).await);
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, addr, None).await);
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    Self::send_to_sink(sink, msg_out).await;
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    let response = self.handle_register_pk(rk.clone(), addr, ws).await;
                    match response {
                        Err(err) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: err.into(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                            return false;
                        }
                        Ok(res) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_register_pk_response(RegisterPkResponse {
                                result: res.into(),
                                ..Default::default()
                            });
                            Self::send_to_sink(sink, msg_out).await;
                            if let Some(sink) = sink.take() {
                                self.conn_map.write().await.insert(try_into_v4(addr), Arc::new(Mutex::new((sink, rk.id))));
                            }
                            return true;
                        }
                    }
                }
                Some(rendezvous_message::Union::KeyExchange(ex)) => {
                    log::trace!("KeyExchange {:?} <- bytes: {:?}", addr, hex::encode(&bytes));
                    if ex.keys.len() != 2 {
                        log::error!("Handshake failed: invalid phase 2 key exchange message");
                        return false;
                    }
                    log::trace!("KeyExchange their_pk: {:?}", hex::encode(&ex.keys[0]));
                    log::trace!("KeyExchange box: {:?}", hex::encode(&ex.keys[1]));
                    let their_pk: Option<[u8; 32]> = ex.keys[0].to_vec().try_into().ok();
                    let cryptobox: Option<[u8; 48]> = ex.keys[1].to_vec().try_into().ok();
                    let (their_pk, cryptobox) = match (their_pk, cryptobox) {
                        (Some(p), Some(c)) => (p, c),
                        _ => {
                            log::error!(
                                "Handshake failed: invalid key lengths in phase 2 key exchange message"
                            );
                            return false;
                        }
                    };
                    let symetric_key = match get_symetric_key_from_msg(
                        self.inner.secure_tcp_sk_b.0,
                        their_pk,
                        &cryptobox,
                    ) {
                        Some(key) => key,
                        // The client may hold a stale server public key, or the
                        // message may be crafted; reject this connection only.
                        None => return false,
                    };
                    log::debug!("KeyExchange symetric key: {:?}", hex::encode(&symetric_key));
                    let key = secretbox::Key::from_slice(&symetric_key);
                    match key {
                        Some(key) => {
                            if let Some(sink) = sink.as_mut() {
                                match sink {
                                    Sink::Wss(s) => s.encrypt = Some(Encrypt::new(key)),
                                    Sink::Tss(s) => s.encrypt = Some(Encrypt::new(key)),
                                }
                            }
                            log::debug!("KeyExchange symetric key set");
                            return true;
                        }
                        None => {
                            log::error!("KeyExchange symetric key NOT set");
                            return false;
                        }
                    }
                }
                Some(rendezvous_message::Union::OnlineRequest(or)) => {
                    let states = self.peers_online_state(or.peers).await;
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_online_response(OnlineResponse {
                        states: states.into(),
                        ..Default::default()
                    });
                    Self::send_to_sink(sink, msg_out).await;
                }
                Some(rendezvous_message::Union::IceCandidate(ice)) => {
                    allow_err!(self.handle_ice_candidate(ice, addr).await);
                    // the connection is the ICE bridge route, keep it open for the trickle
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    #[inline]
    async fn peers_online_state(&mut self, peers: Vec<String>) -> BytesMut {
        let mut states = BytesMut::zeroed((peers.len() + 7) / 8);
        for (i, peer_id) in peers.iter().enumerate() {
            if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                let elapsed = peer.read().await.last_reg_time.elapsed().as_millis() as i64;
                // bytes index from left to right
                let states_idx = i / 8;
                let bit_idx = 7 - i % 8;
                if elapsed < REG_TIMEOUT {
                    states[states_idx] |= 0x01 << bit_idx;
                }
            }
        }
        states
    }

    async fn handle_register_pk(
        &mut self,
        rk: RegisterPk,
        addr: SocketAddr,
        _ws: bool,
    ) -> Result<register_pk_response::Result, register_pk_response::Result> {
        if rk.uuid.is_empty() || rk.pk.is_empty() {
            log::warn!("Peer {} uuid/pk empty", rk.id);
            return Err(INVALID_ID_FORMAT);
        }
        let id = rk.id;
        let ip = addr.ip().to_string();
        if id.len() < 6 || id.len() > MAX_PEER_ID_LEN {
            log::warn!("Peer {} id len mismatch", id);
            return Err(UUID_MISMATCH);
            //return Err(send_rk_res(socket, addr, UUID_MISMATCH).await);
        } else if !self.check_ip_blocker(&ip, &id).await {
            log::warn!("Peer {} too frequent", id);
            return Err(TOO_FREQUENT);
            //return Err(send_rk_res(socket, addr, TOO_FREQUENT).await);
        }
        let peer = self.pm.get_or(&id).await;
        let (_changed, ip_changed) = {
            let peer = peer.read().await;
            if peer.uuid.is_empty() {
                (true, false)
            } else {
                if peer.uuid == rk.uuid {
                    if peer.info.ip != ip && peer.pk != rk.pk {
                        log::warn!(
                            "Peer {} ip/pk mismatch: {}/{:?} vs {}/{:?}",
                            id,
                            ip,
                            rk.pk,
                            peer.info.ip,
                            peer.pk,
                        );
                        drop(peer);
                        return Err(UUID_MISMATCH);
                        //return Err(send_rk_res(socket, addr, UUID_MISMATCH).await);
                    }
                } else {
                    log::warn!(
                        "Peer {} uuid mismatch: {:?} vs {:?}",
                        id,
                        rk.uuid,
                        peer.uuid
                    );
                    drop(peer);
                    return Err(UUID_MISMATCH);
                    //return Err(send_rk_res(socket, addr, UUID_MISMATCH).await);
                }
                let ip_changed = peer.info.ip != ip;
                (
                    peer.uuid != rk.uuid || peer.pk != rk.pk || ip_changed,
                    ip_changed,
                )
            }
        };
        let mut req_pk = peer.read().await.reg_pk;
        if req_pk.1.elapsed().as_secs() > 6 {
            req_pk.0 = 0;
        } else if req_pk.0 > 2 {
            return Err(TOO_FREQUENT);
            //return Err(send_rk_res(socket, addr, TOO_FREQUENT).await);
        }
        req_pk.0 += 1;
        req_pk.1 = Instant::now();
        peer.write().await.reg_pk = req_pk;
        if ip_changed {
            let mut lock = IP_CHANGES.lock().await;
            if let Some((tm, ips)) = lock.get_mut(&id) {
                if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                    *tm = Instant::now();
                    ips.clear();
                    ips.insert(ip.clone(), 1);
                } else if let Some(v) = ips.get_mut(&ip) {
                    *v += 1;
                } else {
                    ips.insert(ip.clone(), 1);
                }
            } else {
                lock.insert(
                    id.clone(),
                    (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                );
            }
        }
        self.pm.update_pk(id, peer, addr, rk.uuid, rk.pk, ip).await;
        Ok(register_pk_response::Result::OK)
        // let mut msg_out = RendezvousMessage::new();
        // msg_out.set_register_pk_response(RegisterPkResponse {
        //     result: register_pk_response::Result::OK.into(),
        //     ..Default::default()
        // });
        // Ok(msg_out)
    }

    /// Track the heartbeat source address of a peer id and warn when the id
    /// has been online from multiple addresses in the window (duplicate id).
    async fn record_peer_ip(&self, id: &str, addr: SocketAddr) {
        if let Some(duplicates) = self
            .id_ips
            .lock()
            .await
            .entry(id.to_owned())
            .or_default()
            .record(addr)
        {
            log::warn!(
                "Peer {} duplicate id: online from {} different addresses: {}",
                id,
                duplicates.len(),
                duplicates
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }

    #[inline]
    async fn update_addr(&mut self, id: String, socket_addr: SocketAddr) -> bool {
        self.record_peer_ip(&id, socket_addr).await;
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change;
            if !request_pk {
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
            }
            let ip_change = if ip_change && old.reg_pk.0 <= 2 {
                Some(if old.socket_addr.port() == 0 {
                    old.info.ip.clone()
                } else {
                    old.socket_addr.to_string()
                })
            } else {
                None
            };
            (request_pk, ip_change)
        } else {
            (true, None)
        };
        if let Some(old) = ip_change {
            log::info!("IP change of {} from {} to {}", id, old, socket_addr);
        }
        request_pk
        // let mut msg_out = RendezvousMessage::new();
        // msg_out.set_register_peer_response(RegisterPeerResponse {
        //     request_pk,
        //     ..Default::default()
        // });
        // socket.send(&msg_out, socket_addr).await
    }

    #[inline]
    async fn handle_hole_sent<'a>(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // punch hole sent from B, tell A that B is ready to be connected
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        log::debug!(
            "{} punch hole response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            pk: self.get_pk(&phs.version, phs.id).await,
            relay_server: phs.relay_server.clone(),
            socket_addr_v6: phs.socket_addr_v6,
            webrtc_sdp_answer: phs.webrtc_sdp_answer,
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_local_addr<'a>(
        &mut self,
        la: LocalAddr,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!(
            "{} local addrs response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr.clone(),
            pk: self.get_pk(&la.version, la.id).await,
            relay_server: la.relay_server,
            socket_addr_v6: la.socket_addr_v6,
            ..Default::default()
        };
        p.set_is_local(true);
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn test_user(api_url: &str, token: &str) -> bool {
        let url = format!("{}/api/user/info", api_url);
        let client = reqwest::Client::new();
        if let Ok(resp) = client.get(&url)
            .header("Authorization", format!("Bearer {}", token))
            .header("Accept", "application/json")
            .send().await {
                if resp.status() == reqwest::StatusCode::OK {
                    return true;
                }
        }
        false
    }

    #[inline]
    async fn query_share_peer(api_url: &str, peer_id: &str, conn_type: ConnType) -> bool {
        let conn_type_str = match conn_type {
            ConnType::FILE_TRANSFER => "file_transfer",
            ConnType::TERMINAL => "terminal",
            _ => "default_conn",
        };
        let url = format!("{}/api/query-share-peer?peer_id={}&conn_type={}", api_url, peer_id, conn_type_str);
        let client = reqwest::Client::new();
        if let Ok(resp) = client.get(&url)
            .header("Accept", "application/json")
            .send().await {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    return json["code"].as_i64().unwrap_or(101) == 0;
                }
        }
        false
    }

    #[inline]
    fn to_ip(&self, addr: SocketAddr) -> IpAddr {
        match addr.ip() {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4() {
                    IpAddr::V4(v4)
                } else {
                    IpAddr::V6(v6)
                }
            }
        }
    }

    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<(RendezvousMessage, Option<SocketAddr>)> {
        let mut ph = ph;
        if !key.is_empty() && ph.licence_key != key {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        // 判断是否分享id
        let id = ph.id;
        let conn_type = ph.conn_type.enum_value_or(ConnType::DEFAULT_CONN);
        let is_shared = Self::query_share_peer(API_ADDR.as_str(), id.as_str(), conn_type).await;
        // if secret is not empty check token by jwt
        if !is_shared && MUST_LOGIN.load(Ordering::SeqCst) {
            if ph.token.is_empty() {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    other_failure: String::from("请登录!"),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            } else if !jwt::SECRET.is_empty() {
                let token = ph.token.clone();
                let token = jwt::verify_token(token.as_str());
                if token.is_err() {
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_punch_hole_response(PunchHoleResponse {
                        //提示重新登录
                        other_failure: String::from("登录过期，请重新登录!"),
                        ..Default::default()
                    });
                    return Ok((msg_out, None));
                }
            }
            let token = ph.token;
            if !Self::test_user(API_ADDR.as_str(), token.as_str()).await {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    other_failure: String::from("强制退出，请重新登录!"),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
        }
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        if let Some(peer) = self.pm.get(&id).await {
            let (elapsed, peer_addr) = {
                let r = peer.read().await;
                (r.last_reg_time.elapsed().as_millis() as i64, r.socket_addr)
            };
            if elapsed >= REG_TIMEOUT {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            let mut msg_out = RendezvousMessage::new();
            let peer_is_lan = self.is_lan(peer_addr);
            let is_lan = self.is_lan(addr);
            let mut relay_server = self.get_relay_server(self.to_ip(addr), self.to_ip(peer_addr));
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) || (peer_is_lan ^ is_lan) {
                if peer_is_lan {
                    // https://github.com/rustdesk/rustdesk-server/issues/24
                    relay_server = self.inner.local_ip.clone()
                }
                ph.nat_type = NatType::SYMMETRIC.into(); // will force relay
            }
            let same_intranet: bool = !ws
                && (peer_is_lan && is_lan || {
                    match (peer_addr, addr) {
                        (SocketAddr::V4(a), SocketAddr::V4(b)) => a.ip() == b.ip(),
                        (SocketAddr::V6(a), SocketAddr::V6(b)) => a.ip() == b.ip(),
                        _ => false,
                    }
                });
            let socket_addr = AddrMangle::encode(addr).into();
            if same_intranet {
                log::debug!(
                    "Fetch local addr {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr,
                    relay_server,
                    socket_addr_v6: ph.socket_addr_v6,
                    ..Default::default()
                });
            } else {
                log::debug!(
                    "Punch hole {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_punch_hole(PunchHole {
                    socket_addr,
                    nat_type: ph.nat_type,
                    relay_server,
                    force_relay: ph.force_relay,
                    socket_addr_v6: ph.socket_addr_v6,
                    webrtc_sdp_offer: ph.webrtc_sdp_offer,
                    ..Default::default()
                });
            }
            //
            Ok((msg_out, Some(peer_addr)))
        } else {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        peers: Vec<String>,
    ) -> ResultType<()> {
        let states = self.peers_online_state(peers).await;
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: states.into(),
            ..Default::default()
        });
        stream.send(&msg_out).await?;

        Ok(())
    }

    #[inline]
    async fn send_to_tcp(&mut self, msg: RendezvousMessage, addr: SocketAddr) {
        let addr_v4 = try_into_v4(addr);
        let sink_arc = self.conn_map.read().await.get(&addr_v4).cloned();
        if let Some(sink_arc) = sink_arc {
            let mut sink = sink_arc.lock().await;
            sink.0.send(&msg).await;
            return;
        }

        // the sink stays for later punch attempts on the same socket and the ICE bridge echo
        let tcp = self.tcp_punch.lock().await.get(&try_into_v4(addr)).cloned();
        if let Some(tcp) = tcp {
            tokio::spawn(async move {
                let mut tcp = tcp.lock().await;
                tcp.send(&msg).await;
            });
        }
    }

    #[inline]
    async fn send_to_sink(sink: &mut Option<Sink>, msg: RendezvousMessage) {
        if let Some(sink) = sink.as_mut() {
            sink.send(&msg).await;
        }
    }

    #[inline]
    async fn send_to_tcp_sync(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let addr_v4 = try_into_v4(addr);
        let sink_arc = self.conn_map.read().await.get(&addr_v4).cloned();
        if let Some(sink_arc) = sink_arc {
            let mut sink = sink_arc.lock().await;
            sink.0.send(&msg).await;
            return Ok(());
        }

        let tcp = self.tcp_punch.lock().await.get(&try_into_v4(addr)).cloned();
        if let Some(tcp) = tcp {
            let mut tcp = tcp.lock().await;
            tcp.send(&msg).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_ice_candidate(
        &mut self,
        ice: IceCandidate,
        addr: SocketAddr,
    ) -> ResultType<()> {
        // the controlled side echoes the controller's punch/relay socket address back,
        // while the controller only carries the controlled side's id
        let target = if !ice.socket_addr.is_empty() {
            Some(AddrMangle::decode(&ice.socket_addr))
        } else if !ice.id.is_empty() {
            match self.pm.get_in_memory(&ice.id).await {
                Some(peer) => {
                    let peer = peer.read().await;
                    Some(peer.socket_addr)
                }
                None => None,
            }
        } else {
            None
        };
        let Some(target) = target else {
            log::debug!(
                "IceCandidate from {:?} dropped, no route (id: {:?})",
                addr,
                ice.id
            );
            return Ok(());
        };
        let target = try_into_v4(target);
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_ice_candidate(ice);
        // Both lookups are cloned out into their own statement: a guard created in
        // an `if let` condition lives until the end of that statement, so writing
        // inside the block would hold the table lock across the send below.
        let sink_arc = self.conn_map.read().await.get(&target).cloned();
        if let Some(sink_arc) = sink_arc {
            let mut sink = sink_arc.lock().await;
            sink.0.send(&msg_out).await;
            return Ok(());
        }
        let tcp = self.tcp_punch.lock().await.get(&target).cloned();
        if let Some(tcp) = tcp {
            let mut tcp = tcp.lock().await;
            tcp.send(&msg_out).await;
            return Ok(());
        }
        self.tx.send(Data::Msg(msg_out.into(), target)).ok();
        Ok(())
    }

    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, ws).await?;
        if let Some(addr) = to_addr {
            // Try to send via persistent connection first, then UDP
            let addr_v4 = try_into_v4(addr);
            let sink_arc = self.conn_map.read().await.get(&addr_v4).cloned();
            if let Some(sink_arc) = sink_arc {
                let mut sink = sink_arc.lock().await;
                sink.0.send(&msg).await;
            } else {
                self.tx.send(Data::Msg(msg.into(), addr))?;
            }
        } else {
            self.send_to_tcp_sync(msg, addr).await?;
        }
        Ok(())
    }

    #[inline]
    async fn handle_udp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
    ) -> ResultType<()> {
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, false).await?;
        self.tx.send(Data::Msg(
            msg.into(),
            match to_addr {
                Some(addr) => addr,
                None => addr,
            },
        ))?;
        Ok(())
    }

    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        let mut lock = IP_BLOCKER.lock().await;
        let now = Instant::now();
        if let Some(old) = lock.get_mut(ip) {
            let counter = &mut old.0;
            if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
                counter.0 = 0;
            } else if counter.0 > 30 {
                return false;
            }
            counter.0 += 1;
            counter.1 = now;

            let counter = &mut old.1;
            let is_new = counter.0.get(id).is_none();
            if counter.1.elapsed().as_secs() > DAY_SECONDS {
                counter.0.clear();
            } else if counter.0.len() > 300 {
                return !is_new;
            }
            if is_new {
                counter.0.insert(id.to_owned());
            }
            counter.1 = now;
        } else {
            lock.insert(ip.to_owned(), ((0, now), (Default::default(), now)));
        }
        true
    }

    fn parse_relay_servers(&mut self, relay_servers: &str) {
        let rs = get_servers(relay_servers, "relay-servers");
        self.relay_servers0 = Arc::new(rs);
        self.relay_servers = self.relay_servers0.clone();
    }

    fn query_ip(&self, addr: IpAddr) -> String {
        let ip = addr.to_string();
        let record = self.ipv4_searcher.search(ip.as_str()).unwrap_or_default();

        let parts: Vec<&str> = record.split('|').collect();
        let country = parts.get(0).unwrap_or(&"").trim();
        let mut isp = parts.get(3).unwrap_or(&"").trim();
        if isp.contains("电信") {
            isp = "电信";
        } else if isp.contains("联通") {
            isp = "联通";
        } else if isp.contains("铁通") || isp.contains("移动") {
            isp = "移动";
        }

        format!("{}{}", country, isp)
    }

    fn get_relay_server(&self, pa: IpAddr, pb: IpAddr) -> String {
        if self.relay_servers.is_empty() {
            return "".to_owned();
        } else if self.relay_servers.len() == 1 {
            return self.relay_servers[0].clone();
        }

        // 多个中继时才进行判断
        let keyword = "shuangqingtech";
        let candidates: Vec<&String> = if pa.is_ipv4() && pb.is_ipv4() {
            let isp1 = self.query_ip(pa);
            let isp2 = self.query_ip(pb);
            if isp1 == isp2 && !isp1.is_empty() {
                let mut list: Vec<&String> = self.relay_servers
                    .iter()
                    .filter(|x| x.contains(match isp1.as_str() {
                        "中国联通" => "unicom",
                        "中国电信" => "telecom",
                        "中国移动" => "mobile",
                        _ => keyword,
                    }))
                    .collect();
                if list.is_empty() {
                    list = self.relay_servers
                        .iter()
                        .filter(|x| x.contains(keyword))
                        .collect();
                }
                list
            } else {
                self.relay_servers
                    .iter()
                    .filter(|x| x.contains(keyword))
                    .collect()
            }
        } else {
            let hour = Local::now().hour();
            let is_night = hour >= 18 || hour < 8;
            // 根据时间筛选候选服务器
            self.relay_servers
                .iter()
                .filter(|x| x.contains(keyword) == is_night)
                .collect()
        };

        if candidates.is_empty() {
            // 没有匹配时，用全列表轮询
            let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::Relaxed) % self.relay_servers.len();
            self.relay_servers[i].clone()
        } else if candidates.len() == 1 {
            candidates[0].clone()
        } else {
            // Vec<&String> → Vec<String>
            let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::Relaxed) % candidates.len();
            candidates[i].clone()
        }
    }

    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "always-use-relay(aur) [Y|N]",
                    "test-geo(tg) <ip1> <ip2>",
                    "must-login(ml) [Y|N]",
                )
            }
            Some("relay-servers" | "rs") => {
                if let Some(rs) = fds.next() {
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    for ip in self.relay_servers.iter() {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|&_, (a, b)| {
                    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
                        || b.1.elapsed().as_secs() <= DAY_SECONDS
                });
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        if let Some((a, b)) = lock.get(ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
                    } else {
                        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
                    }
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("test-geo" | "tg") => {
                if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.get_relay_server(a, b));
                            }
                        } else {
                            res = format!("{:?}", self.get_relay_server(a, a));
                        }
                    }
                }
            }
            Some("must-login" | "ml") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        MUST_LOGIN.store(true, Ordering::SeqCst);
                    } else {
                        MUST_LOGIN.store(false, Ordering::SeqCst);
                    }
                } else {
                    let _ = writeln!(res, "MUST_LOGIN: {:?}", MUST_LOGIN.load(Ordering::SeqCst));
                }
            }
            _ => {}
        }
        res
    }

    /// Handles loopback console requests and external NAT or online-status queries.
    async fn handle_listener2(&self, stream: TcpStream, addr: SocketAddr) {
        let mut rs = self.clone();
        let ip = try_into_v4(addr).ip();
        if ip.is_loopback() {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buffer = [0; 1024];
                if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                    if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                        let res = rs.check_cmd(data).await;
                        if let Err(err) = timeout(1000, stream.write_all(res.as_bytes()))
                            .await
                            .unwrap_or_else(|elapsed| Err(elapsed.into()))
                        {
                            log::warn!("Failed to send the console reply: {err}");
                        }
                    }
                }
            });
            return;
        }
        let mut stream = FramedStream::from(stream, addr);
        stream.codec_mut().set_max_packet_length(*MAX_MESSAGE);
        tokio::spawn(async move {
            let mut stream = stream;
            let received = stream.next_timeout(30_000).await;
            if let Some(Err(e)) = &received {
                // BytesCodec signals "Too big packet" via InvalidData; that is the
                // only InvalidData it raises today, so the kind is a sufficient
                // discriminator without string sniffing.
                if e.kind() == std::io::ErrorKind::InvalidData {
                    log::warn!(
                        "Query from {:?} exceeded the {} byte bound: {}",
                        addr,
                        *MAX_MESSAGE,
                        e
                    );
                }
            }
            if let Some(Ok(bytes)) = received {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(rs.handle_online_request(&mut stream, or.peers).await);
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    async fn handle_listener(&self, stream: TcpStream, addr: SocketAddr, key: &str, ws: bool) {
        log::debug!("Tcp connection from {:?}, ws: {}", addr, ws);
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws).await);
        });
    }

    /// Processes rendezvous messages on an accepted TCP or WebSocket connection.
    #[inline]
    async fn handle_listener_inner(
        &mut self,
        stream: TcpStream,
        mut addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let mut sink;
        if ws {
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            let callback = |req: &Request, response: Response| {
                let headers = req.headers();
                let real_ip = headers
                    .get("X-Real-IP")
                    .or_else(|| headers.get("X-Forwarded-For"))
                    .and_then(|header_value| header_value.to_str().ok());
                let real_port = headers
                    .get("X-Real-Port")
                    .and_then(|header_value| header_value.to_str().ok());
                if let Some(ip) = real_ip {
                    let port = real_port
                        .and_then(|p| p.parse::<u16>().ok())
                        .unwrap_or(0);
                    if ip.contains('.') {
                        addr = format!("{ip}:{port}").parse().unwrap_or(addr);
                    } else {
                        addr = format!("[{ip}]:{port}").parse().unwrap_or(addr);
                    }
                }
                Ok(response)
            };
            let ws_config = tungstenite::protocol::WebSocketConfig::default()
                .max_message_size(Some(*MAX_MESSAGE))
                .max_frame_size(Some((*MAX_MESSAGE).min(WS_DEFAULT_MAX_FRAME_SIZE)))
                .read_buffer_size(WS_BUFFER_SIZE)
                .write_buffer_size(WS_BUFFER_SIZE);
            let ws_stream = timeout(
                30_000,
                tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config)),
            )
            .await??;
            let (a, mut b) = ws_stream.split();
            sink = Some(Sink::Wss(SafeWsSink {
                sink: a,
                encrypt: None,
            }));
            let mut last_recv = Instant::now();
            let mut recv_any = false;
            let mut heartbeat = interval(HEARTBEAT_INTERVAL);
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            heartbeat.tick().await;
            loop {
                let res = tokio::select! {
                    res = b.next() => res,
                    _ = heartbeat.tick() => {
                        if last_recv.elapsed() > IDLE_TIMEOUT {
                            log::info!("Ws connection from {:?} idle timeout", addr);
                            break;
                        }
                        // A write that did not finish in time leaves a partial frame
                        // on the stream, so the connection is dropped rather than reused.
                        if recv_any && !self.send_heartbeat(&mut sink, addr).await {
                            break;
                        }
                        continue;
                    }
                };
                let msg = match res {
                    Some(Ok(msg)) => msg,
                    Some(Err(e)) => {
                        // tungstenite raises Error::Capacity for every size-bound trip
                        // (MessageTooLong, FrameTooLong, FrameHeaderTooLong, BufferTooSmall).
                        // Matching the variant is stable across tungstenite versions, unlike
                        // the Display strings.
                        if matches!(e, tungstenite::Error::Capacity(_)) {
                            log::warn!(
                                "Ws message from {:?} exceeded the {} byte bound: {}",
                                addr,
                                *MAX_MESSAGE,
                                e
                            );
                        }
                        break;
                    }
                    None => break,
                };
                last_recv = Instant::now();
                recv_any = true;
                match msg {
                    tungstenite::Message::Binary(bytes) => {
                        // Keep-alive answer: refresh the peer's registration so it
                        // stays online. Do not echo it, the client would echo back
                        // and both sides would ping-pong.
                        if bytes.is_empty() {
                            self.update_peer_registration(addr).await;
                            continue;
                        }
                        if !self.handle_tcp(&bytes, &mut sink, addr, key, ws).await {
                            break;
                        }
                    }
                    tungstenite::Message::Close(_) => break,
                    _ => {}
                }
            }
        } else {
            let mut framed = Framed::new(stream, BytesCodec::new());
            framed.codec_mut().set_max_packet_length(*MAX_MESSAGE);
            let (a, mut b) = framed.split();
            sink = Some(Sink::Tss(SafeTcpStreamSink {
                sink: a,
                encrypt: None,
            }));
            // Avoid key exchange if answering on nat helper port
            if !key.is_empty() {
                self.key_exchange_phase1(addr, &mut sink).await;
            }
            // The sink also holds the decrypt key, but PunchHoleRequest / RequestRelay move it into
            // tcp_punch for address-based response routing. Keep an independent key copy so this loop
            // can still decrypt the controller's later encrypted ICE candidates; otherwise they fail
            // to parse, handle_tcp returns false, and the connection (and remaining candidates) dies.
            let mut dec: Option<Encrypt> = None;
            let mut last_recv = Instant::now();
            let mut recv_any = false;
            let mut heartbeat = interval(HEARTBEAT_INTERVAL);
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            heartbeat.tick().await;
            loop {
                let res = tokio::select! {
                    res = b.next() => res,
                    _ = heartbeat.tick() => {
                        if last_recv.elapsed() > IDLE_TIMEOUT {
                            log::info!("Tcp connection from {:?} idle timeout", addr);
                            break;
                        }
                        // Not before the client's first message: until then the
                        // secure_tcp handshake may still be in progress and the sink
                        // is not encrypted yet.
                        // A write that did not finish in time leaves a partial frame
                        // on the stream, so the connection is dropped rather than reused.
                        if recv_any && !self.send_heartbeat(&mut sink, addr).await {
                            break;
                        }
                        continue;
                    }
                };
                let mut bytes = match res {
                    Some(Ok(bytes)) => bytes,
                    Some(Err(e)) => {
                        if e.kind() == std::io::ErrorKind::InvalidData {
                            log::warn!(
                                "Tcp message from {:?} exceeded the {} byte bound: {}",
                                addr,
                                *MAX_MESSAGE,
                                e
                            );
                        }
                        break;
                    }
                    None => break,
                };
                last_recv = Instant::now();
                recv_any = true;
                // log::debug!("receive tcp data from {:?} {:?}", addr, bytes);
                if dec.is_none() {
                    if let Some(Sink::Tss(s)) = sink.as_mut() {
                        dec = s.encrypt.clone();
                    }
                }
                if let Some(key) = dec.as_mut() {
                    if let Err(err) = key.dec(&mut bytes) {
                        log::error!("dec tcp data from {:?} err: {:?}", addr, err);
                        break;
                    }
                }
                // Keep-alive answer: refresh the peer's registration, do not echo.
                if bytes.is_empty() {
                    self.update_peer_registration(addr).await;
                    continue;
                }
                if !self.handle_tcp(&bytes, &mut sink, addr, key, ws).await {
                    break;
                }
            }
        }
        if sink.is_none() {
            self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        }
        // Clean up conn_map on connection close
        self.conn_map.write().await.remove(&try_into_v4(addr));
        log::debug!("Tcp connection from {:?} closed", addr);
        Ok(())
    }

    /// Sends one empty keep-alive message to the peer of this connection.
    /// After a successful RegisterPk the sink has been moved into conn_map, so
    /// look it up there in that case.
    ///
    /// Returns false when the write did not finish in time. Cancelling it leaves a
    /// possibly half-written frame on the stream, so the caller must drop the
    /// connection instead of reusing it.
    async fn send_heartbeat(&self, sink: &mut Option<Sink>, addr: SocketAddr) -> bool {
        let msg = RendezvousMessage::new();
        if let Some(sink) = sink.as_mut() {
            return Self::send_keep_alive(sink, &msg, addr).await;
        }
        // Clone the Arc out before awaiting the write: holding the table lock
        // across it would let one peer that stopped reading stall every
        // registration and cleanup that needs the write lock.
        let sink = self.conn_map.read().await.get(&try_into_v4(addr)).cloned();
        let Some(sink) = sink else {
            // Sink moved into tcp_punch (punch/relay socket), nothing to keep alive.
            return true;
        };
        // Another task (punch/relay/ICE response) writes this sink without a
        // timeout of its own, so waiting for the lock is bounded too: giving up
        // touches nothing on the stream, so this beat is skipped.
        // Mutex::lock is cancel-safe, unlike the write in send_keep_alive.
        let mut guard = match timeout(HEARTBEAT_LOCK_TIMEOUT, sink.lock()).await {
            Ok(guard) => guard,
            Err(_) => {
                log::warn!("Keep-alive to {:?} skipped, sink lock busy", addr);
                return true;
            }
        };
        Self::send_keep_alive(&mut guard.0, &msg, addr).await
    }

    /// Writes one keep-alive frame with a bounded wait. Only this connection's
    /// own sink lock is held across the write, never the connection table.
    async fn send_keep_alive(sink: &mut Sink, msg: &RendezvousMessage, addr: SocketAddr) -> bool {
        match timeout(HEARTBEAT_SEND_TIMEOUT, sink.send(msg)).await {
            Ok(()) => true,
            Err(_) => {
                log::warn!("Keep-alive to {:?} timed out, closing", addr);
                false
            }
        }
    }

    /// Refreshes the registration of the peer owning this connection when it
    /// answers a server keep-alive with an empty message.
    async fn update_peer_registration(&self, addr: SocketAddr) {
        // Clone the Arc out first: the table lock must not be held while waiting
        // for the peer's sink lock or for the peer map below.
        let sink = self.conn_map.read().await.get(&try_into_v4(addr)).cloned();
        let Some(sink) = sink else {
            return;
        };
        let peer_id = sink.lock().await.1.clone();
        if peer_id.is_empty() {
            return;
        }
        self.record_peer_ip(&peer_id, addr).await;
        if let Some(peer) = self.pm.get_in_memory(&peer_id).await {
            peer.write().await.last_reg_time = Instant::now();
        }
    }

    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            match self.pm.get(&id).await {
                Some(peer) => {
                    let pk = peer.read().await.pk.clone();
                    sign::sign(
                        &hbb_common::rendezvous_proto::IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                _ => Bytes::new(),
            }
        }
    }

    #[inline]
    fn get_server_sk(key: &str) -> (String, Option<sign::SecretKey>) {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                log::info!("The key is a crypto private key");
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk(0);
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Key: {}", key);
        }
        (key, out_sk)
    }

    #[inline]
    fn is_lan(&self, addr: SocketAddr) -> bool {
        if let Some(network) = &self.inner.mask {
            match addr {
                SocketAddr::V4(v4_socket_addr) => {
                    return network.contains(*v4_socket_addr.ip());
                }

                SocketAddr::V6(v6_socket_addr) => {
                    if let Some(v4_addr) = v6_socket_addr.ip().to_ipv4() {
                        return network.contains(v4_addr);
                    }
                }
            }
        }
        false
    }

    async fn key_exchange_phase1(&mut self, addr: SocketAddr, sink: &mut Option<Sink>) {
        let mut msg_out = RendezvousMessage::new();
        log::debug!("KeyExchange phase 1: send our pk for this tcp connection in a message signed with our server key");
        let sk = &self.inner.sk;
        match sk {
            Some(sk) => {
                let our_pk_b = self.inner.secure_tcp_pk_b.clone();
                let sm = sign::sign(&our_pk_b.0, &sk);

                let bytes_sm = Bytes::from(sm);
                msg_out.set_key_exchange(KeyExchange {
                    keys: vec![bytes_sm],
                    ..Default::default()
                });
                log::trace!(
                    "KeyExchange {:?} -> bytes: {:?}",
                    addr,
                    hex::encode(Bytes::from(msg_out.write_to_bytes().unwrap()))
                );
                Self::send_to_sink(sink, msg_out).await;
            }
            None => {}
        }
    }
}

async fn check_relay_servers(rs0: Arc<RelayServers>, tx: Sender) {
    let mut futs = Vec::new();
    let rs = Arc::new(Mutex::new(Vec::new()));
    for x in rs0.iter() {
        let mut host = x.to_owned();
        if !host.contains(':') {
            host = format!("{}:{}", host, config::RELAY_PORT);
        }
        let rs = rs.clone();
        let x = x.clone();
        futs.push(tokio::spawn(async move {
            if FramedStream::new(&host, None, CHECK_RELAY_TIMEOUT)
                .await
                .is_ok()
            {
                rs.lock().await.push(x);
            }
        }));
    }
    join_all(futs).await;
    log::debug!("check_relay_servers");
    let rs = std::mem::take(&mut *rs.lock().await);
    if !rs.is_empty() {
        tx.send(Data::RelayServers(rs)).ok();
    }
}

// temp solution to solve udp socket failure
async fn test_hbbs(addr: SocketAddr) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: "(:test_hbbs:)".to_owned(),
        ..Default::default()
    });
    let mut last_time_recv = Instant::now();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if last_time_recv.elapsed().as_secs() > 12 {
                  bail!("Timeout of test_hbbs");
              }
              socket.send(&msg_out, addr).await?;
          }
          Some(Ok((bytes, _))) = socket.next() => {
              if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                 log::trace!("Recv {:?} of test_hbbs", msg_in);
                 last_time_recv = Instant::now();
              }
          }
        }
    }
}

#[inline]
async fn send_rk_res(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    res: register_pk_response::Result,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        ..Default::default()
    });
    socket.send(&msg_out, addr).await
}

// Windows converts ICMP-related transport failures into fatal socket errors and reports
// them on the next recv/send of the same socket, while linux discards such ICMP silently.
// WSAECONNRESET(10054) comes from ICMP "port unreachable" on a prior send; WSAENETRESET
//(10052) comes from keep-alive detecting a network-level failure. Neither tells anything
// about our own socket's health, recreating it only drops the packets arriving in between,
// so just ignore them as linux does.
fn is_ignorable_udp_error(err: &hbb_common::anyhow::Error) -> bool {
    match err.downcast_ref::<Error>() {
        Some(err) => {
            matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionAborted
            )
                // WSAECONNRESET(10054): ICMP port-unreachable on prior send.
                // WSAENETRESET(10052): keep-alive detected network failure.
                // Both are ICMP-derived, non-fatal to our socket, same as linux silent discard.
                || matches!(
                    err.raw_os_error(),
                    Some(10054 | 10052)
                )
        }
        None => false,
    }
}

async fn create_udp_listener(port: i32, rmem: usize) -> ResultType<FramedSocket> {
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("listen on udp {:?}", s.local_addr());
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("listen on udp {:?}", s.local_addr());
    Ok(s)
}

async fn forward_udp(
    socket: &mut FramedSocket,
    msg: &RendezvousMessage,
    addr: SocketAddr,
) -> ResultType<()> {
    if msg.compute_size() > MAX_UDP_PAYLOAD {
        log::debug!("dropped a forward too large for a datagram, to {addr:?}");
        return Ok(());
    }
    socket.send(msg, addr).await
}

#[inline]
async fn create_tcp_listener(port: i32) -> ResultType<TcpListener> {
    let s = listen_any(port as _).await?;
    log::debug!("listen on tcp {:?}", s.local_addr());
    Ok(s)
}

fn get_symetric_key_from_msg(
    our_sk_b: [u8; 32],
    their_pk_b: [u8; 32],
    sealed_value: &[u8; 48],
) -> Option<[u8; 32]> {
    let their_pk_b = box_::PublicKey(their_pk_b);
    let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
    let sk = box_::SecretKey(our_sk_b);
    let key = box_::open(sealed_value, &nonce, &their_pk_b, &sk);
    match key {
        Ok(key) => {
            let mut key_array = [0u8; 32];
            key_array.copy_from_slice(&key);
            Some(key_array)
        }
        // A client holding a stale server public key (or an attacker) can
        // make this fail; the caller rejects the connection instead of
        // crashing the whole process (release builds use panic=abort).
        Err(e) => {
            log::error!("Handshake failed: failed to open the sealed key: {:?}", e);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[hbb_common::tokio::test]
    async fn forward_udp_skips_a_message_larger_than_a_datagram() {
        let mut socket = FramedSocket::new("127.0.0.1:0").await.unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap();
        let punch_hole = |len: usize| {
            let mut msg = RendezvousMessage::new();
            msg.set_punch_hole(PunchHole {
                socket_addr: vec![0; len].into(),
                ..Default::default()
            });
            msg
        };
        assert!(forward_udp(&mut socket, &punch_hole(70_000), addr)
            .await
            .is_ok());
        let small = punch_hole(16);
        forward_udp(&mut socket, &small, addr).await.unwrap();
        let mut buf = [0; 1024];
        let n = tokio::time::timeout(Duration::from_secs(1), peer.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            RendezvousMessage::parse_from_bytes(&buf[..n]).unwrap(),
            small
        );
    }

    #[test]
    fn max_message_kb_falls_back_to_default_and_is_capped() {
        assert_eq!(max_message_kb(""), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("0"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("abc"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("256"), 256);
        assert_eq!(max_message_kb(&usize::MAX.to_string()), MAX_MESSAGE_KB_CAP);
    }

    #[test]
    fn default_message_bound_holds_an_online_query_for_5000_ids() {
        let mut msg = RendezvousMessage::new();
        msg.set_online_request(OnlineRequest {
            id: "1234567890".to_owned(),
            peers: (0..5000).map(|i| format!("{i:010}")).collect(),
            ..Default::default()
        });
        let len = msg.write_to_bytes().unwrap().len();
        assert!(len <= DEFAULT_MAX_MESSAGE_KB << 10, "{len}");
    }

    #[test]
    fn forwarded_relay_request_omits_token_permissions_and_audit_context() {
        const KEYBOARD_ENABLED: u64 = 2;
        let addr = (Ipv4Addr::LOCALHOST, 12345).into();
        let mut request = RequestRelay::new();
        request.uuid = "relay-session".into();
        request.token = "test-token".into();
        let policy = request.control_permissions.mut_or_insert_default();
        policy.permissions = KEYBOARD_ENABLED;
        let context = request.controlled_context.mut_or_insert_default();
        context.conn_audit_ref = "audit-ref".into();

        let forwarded = relay_request_for_peer(request, addr);
        assert!(forwarded.token.is_empty());
        assert!(forwarded.control_permissions.is_none());
        assert!(forwarded.controlled_context.is_none());
        assert_eq!(forwarded.uuid, "relay-session");
        assert_eq!(AddrMangle::decode(&forwarded.socket_addr), addr);
    }

    #[test]
    fn relay_uuid_validation() {
        let uuid = "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12";
        assert_eq!(validate_relay_response(uuid, "relay.example"), Ok(()));
        assert_eq!(validate_relay_response("", ""), Ok(()));
        let max_len = "a".repeat(MAX_RELAY_UUID_LEN);
        for value in [
            uuid,
            "E4C181D0-41C7-4AE6-8EF0-36581B6B2B12",
            "e4c181d041c74ae68ef036581b6b2b12",
            "01890a5d-ac96-774b-bcce-b302099a8057",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "a_b-c",
            max_len.as_str(),
        ] {
            assert_eq!(validate_relay_uuid(value), Ok(()), "rejected {value:?}");
        }
        let too_long = "a".repeat(MAX_RELAY_UUID_LEN + 1);
        for value in [
            "",
            "\r\nPING\r\n",
            "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12\n",
            "e4c181d0 41c7",
            "{e4c181d0-41c7-4ae6-8ef0-36581b6b2b12}",
            "e4c181d0\0",
            "é",
            too_long.as_str(),
        ] {
            assert!(validate_relay_uuid(value).is_err(), "accepted {value:?}");
            assert!(validate_relay_response(value, "relay.example").is_err());
        }
        // An empty uuid with a named relay server is not the empty ack.
        assert!(validate_relay_response("", "relay.example").is_err());
    }
}
