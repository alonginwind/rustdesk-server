use clap::App;
use hbb_common::{
    allow_err, anyhow::{Context, Result}, get_version_number, log, tokio, ResultType
};
use ini::Ini;
use ipnetwork::IpNetwork;
use sodiumoxide::crypto::sign;
use std::{
    io::prelude::*,
    io::Read,
    net::{IpAddr, SocketAddr},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant, SystemTime},
};
use tungstenite::http::{HeaderMap, HeaderName};

const LOCAL_PROXY_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
];
const DEFAULT_IP_HEADERS: &[&str] = &["X-Real-IP", "X-Forwarded-For"];
const IGNORED_HEADER_WARN_INTERVAL: Duration = Duration::from_secs(3600);
static CLIENT_IP_CONFIG: OnceLock<ClientIpConfig> = OnceLock::new();

/// Where the client IP of a WebSocket connection comes from.
struct ClientIpConfig {
    /// The first one present is read.
    headers: Vec<HeaderName>,
    proxies: Vec<IpNetwork>,
}

impl ClientIpConfig {
    fn parse(header: &str, proxies: &str) -> Result<Self> {
        let mut config = Self {
            headers: Vec::new(),
            proxies: Vec::new(),
        };
        let names = match header {
            "" => DEFAULT_IP_HEADERS,
            _ if header.eq_ignore_ascii_case("none") => &[],
            _ => &[header],
        };
        for name in names {
            config
                .headers
                .push(name.parse().with_context(|| format!("Invalid IP_HEADER `{name}`"))?);
        }
        let proxies = if proxies.trim().is_empty() {
            "local"
        } else {
            proxies
        };
        for entry in proxies.split(',').map(str::trim) {
            let cidrs = if entry.eq_ignore_ascii_case("local") {
                LOCAL_PROXY_CIDRS
            } else {
                &[entry]
            };
            for cidr in cidrs {
                config.proxies.push(parse_cidr(cidr).with_context(|| {
                    format!("Invalid TRUSTED_PROXY_CIDRS entry `{entry}`, expected an IP or CIDR range")
                })?);
            }
        }
        Ok(config)
    }

    /// The header counts only when the socket peer is a trusted proxy, because anyone else could
    /// put an arbitrary IP in it.
    fn client_addr(&self, addr: SocketAddr, headers: &HeaderMap) -> SocketAddr {
        let Some(name) = self.headers.iter().find(|x| headers.contains_key(*x)) else {
            return addr;
        };
        if !self.is_trusted(addr.ip()) {
            warn_ignored_header(name, addr);
            return addr;
        }
        // The fork keeps the client port from X-Real-Port; absent or invalid leaves port 0, which
        // cannot occur for a real client, instead of the proxy hop's ephemeral port.
        let port = headers
            .get("X-Real-Port")
            .and_then(|x| x.to_str().ok())
            .and_then(|x| x.parse::<u16>().ok())
            .unwrap_or(0);
        // In a list each proxy appends the address it got the request from, so the client is the
        // rightmost address that is not a trusted proxy, or the leftmost one when they all are.
        let mut client = addr;
        for value in headers.get_all(name).iter().rev() {
            // Bytes, because `to_str` refuses the whole value when a client puts non-ASCII in it.
            for entry in value.as_bytes().rsplit(|x| *x == b',') {
                let entry = std::str::from_utf8(entry).unwrap_or_default().trim();
                // Some load balancers append the client's port too.
                let Ok(ip) = entry
                    .parse()
                    .or_else(|_| entry.parse::<SocketAddr>().map(|x| x.ip()))
                else {
                    return client;
                };
                // Not `set_ip`, which would keep the scope id of a link-local proxy.
                client = SocketAddr::new(ip, port);
                if !self.is_trusted(ip) {
                    return client;
                }
            }
        }
        client
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        self.proxies.iter().any(|x| x.contains(ip.to_canonical()))
    }
}

/// Peers are compared in IPv4 form when they have one, so an IPv4-mapped entry is turned into it.
fn parse_cidr(value: &str) -> Result<IpNetwork> {
    let cidr = value.parse()?;
    if let IpNetwork::V6(v6) = cidr {
        if let (Some(ip), Some(prefix)) = (v6.ip().to_ipv4_mapped(), v6.prefix().checked_sub(96)) {
            return Ok(IpNetwork::new(ip.into(), prefix)?);
        }
    }
    Ok(cidr)
}

/// Reads `IP_HEADER` and `TRUSTED_PROXY_CIDRS`. An invalid value is an error, so that a typo does
/// not go unnoticed.
pub fn init_client_ip_config() -> Result<()> {
    let config = ClientIpConfig::parse(
        get_arg("IP_HEADER").trim(),
        &get_arg("TRUSTED_PROXY_CIDRS"),
    )?;
    log::info!("IP_HEADER={:?}", config.headers);
    let proxies: Vec<_> = config.proxies.iter().map(ToString::to_string).collect();
    log::info!("TRUSTED_PROXY_CIDRS={}", proxies.join(","));
    CLIENT_IP_CONFIG.set(config).ok();
    Ok(())
}

/// Client address of a WebSocket handshake.
/// https://github.com/rustdesk/rustdesk-server/issues/634
pub fn websocket_client_addr(addr: SocketAddr, headers: &HeaderMap) -> SocketAddr {
    CLIENT_IP_CONFIG
        .get()
        .map_or(addr, |config| config.client_addr(addr, headers))
}

/// The port may be public, so this must not log once per connection.
fn warn_ignored_header(name: &HeaderName, addr: SocketAddr) {
    static LAST_WARNED: Mutex<Option<Instant>> = Mutex::new(None);
    {
        let mut last = LAST_WARNED.lock().unwrap();
        if last.map_or(false, |x| x.elapsed() < IGNORED_HEADER_WARN_INTERVAL) {
            return;
        }
        *last = Some(Instant::now());
    }
    log::warn!(
        "Ignored the {name} header sent from {}, which is not a trusted proxy. If this is your reverse proxy, add it to TRUSTED_PROXY_CIDRS, or all clients behind it show up with its IP.",
        hbb_common::try_into_v4(addr).ip()
    );
}

#[allow(dead_code)]
pub(crate) fn get_expired_time() -> Instant {
    let now = Instant::now();
    now.checked_sub(std::time::Duration::from_secs(3600))
        .unwrap_or(now)
}

/// Secondary log writer that keeps an append-only, never-rotated copy of
/// WARN-and-above log lines, so errors and alerts survive the 7-file
/// rotation of the regular log. Raise the level check to `Error` only if
/// warnings should stay in the regular log only.
struct ErrorLevelWriter {
    inner: flexi_logger::writers::FileLogWriter,
}

impl flexi_logger::writers::LogWriter for ErrorLevelWriter {
    fn write(
        &self,
        now: &mut flexi_logger::DeferredNow,
        record: &log::Record,
    ) -> std::io::Result<()> {
        if record.level() <= log::Level::Warn {
            self.inner.write(now, record)
        } else {
            Ok(())
        }
    }

    fn flush(&self) -> std::io::Result<()> {
        self.inner.flush()
    }

    fn shutdown(&self) {
        self.inner.shutdown()
    }
}

/// Write logs to a `logs` directory next to the executable, rotated daily
/// with 7 files kept, so log retention no longer depends on the process
/// launcher's stdout redirection (e.g. nssm or journald). WARN-and-above
/// lines are additionally kept in a permanent `<name>_error.log`.
/// The returned handle must be kept alive for the process lifetime;
/// dropping it shuts the logger down.
#[allow(dead_code)]
pub fn setup_logger(name: &str) -> ResultType<flexi_logger::LoggerHandle> {
    let log_dir = std::env::current_exe()?
        .parent()
        .map(|d| d.to_path_buf())
        .unwrap_or_default()
        .join("logs");
    std::fs::create_dir_all(&log_dir)?;
    let error_writer = flexi_logger::writers::FileLogWriter::builder(
            flexi_logger::FileSpec::default()
                .directory(log_dir.clone())
                .basename(format!("{name}_error"))
                .suffix("log")
                .suppress_timestamp(),
        )
        .format(flexi_logger::opt_format)
        .append()
        .try_build()?;
    let _logger = flexi_logger::Logger::try_with_env_or_str("info")?
        .log_to_file_and_writer(
            flexi_logger::FileSpec::default()
                .directory(log_dir)
                .basename(name.to_owned())
                .suffix("log"),
            Box::new(ErrorLevelWriter {
                inner: error_writer,
            }),
        )
        .rotate(
            flexi_logger::Criterion::Age(flexi_logger::Age::Day),
            flexi_logger::Naming::Timestamps,
            flexi_logger::Cleanup::KeepLogFiles(7),
        )
        .format(flexi_logger::opt_format)
        .write_mode(flexi_logger::WriteMode::BufferAndFlush)
        .start()?;
    Ok(_logger)
}

#[cfg(test)]
mod logger_tests {
    use hbb_common::log;

    #[test]
    fn setup_logger_routes_warnings_to_error_file() {
        let dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join("logs");
        let _ = std::fs::remove_dir_all(&dir);
        {
            // Dropping the handle at scope end flushes and closes the files.
            let _handle = super::setup_logger("logtest").unwrap();
            log::error!("ERROR_MARKER_123");
            log::warn!("WARN_MARKER_456");
            log::info!("INFO_MARKER_789");
        }
        let err_log = std::fs::read_to_string(dir.join("logtest_error.log")).unwrap();
        assert!(err_log.contains("ERROR_MARKER_123"));
        assert!(err_log.contains("WARN_MARKER_456"));
        assert!(!err_log.contains("INFO_MARKER_789"));
        let main_log = std::fs::read_to_string(dir.join("logtest_rCURRENT.log")).unwrap();
        assert!(main_log.contains("ERROR_MARKER_123"));
        assert!(main_log.contains("WARN_MARKER_456"));
        assert!(main_log.contains("INFO_MARKER_789"));
    }
}

#[cfg(test)]
mod client_ip_tests {
    use super::*;

    fn client_addr(
        (header, proxies): (&str, &str),
        peer: &str,
        headers: &[(&'static str, &str)],
    ) -> SocketAddr {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.append(*name, value.as_bytes().try_into().unwrap());
        }
        let peer = SocketAddr::new(peer.parse().unwrap(), 5000);
        ClientIpConfig::parse(header, proxies)
            .unwrap()
            .client_addr(peer, &map)
    }

    fn client_ip(config: (&str, &str), peer: &str, headers: &[(&'static str, &str)]) -> String {
        client_addr(config, peer, headers).ip().to_string()
    }

    #[test]
    fn client_ip_header_counts_only_from_a_trusted_proxy() {
        let default = ("", "");
        let real_ip = [("X-Real-IP", "198.51.100.7")];
        for proxy in ["127.0.0.1", "::1", "::ffff:172.18.0.1", "192.168.1.2", "100.100.1.2", "fe80::1"] {
            assert_eq!(client_ip(default, proxy, &real_ip), "198.51.100.7");
        }
        // Public, 6to4, Teredo and local-use NAT64 peers can be anyone.
        for peer in ["203.0.113.9", "2002:cb00:7109::1", "2001:0:1::1", "64:ff9b:1::1"] {
            assert_eq!(client_ip(default, peer, &real_ip), peer);
        }
        for listed in ["local,203.0.113.0/24", "203.0.113.9", "::ffff:203.0.113.9", "::ffff:203.0.113.0/120"] {
            assert_eq!(client_ip(("", listed), "::ffff:203.0.113.9", &real_ip), "198.51.100.7");
        }
        // A client in the same LAN as the proxy.
        assert_eq!(client_ip(default, "127.0.0.1", &[("X-Real-IP", "192.168.1.5")]), "192.168.1.5");
        assert_eq!(client_ip(default, "127.0.0.1", &[("X-Real-IP", "bad")]), "127.0.0.1");
        assert_eq!(client_ip(default, "127.0.0.1", &[]), "127.0.0.1");
    }

    #[test]
    fn a_forwarded_list_is_read_from_the_right() {
        let client = |values: &[&str]| {
            let headers: Vec<_> = values.iter().map(|x| ("X-Forwarded-For", *x)).collect();
            client_ip(("", "local"), "127.0.0.1", &headers)
        };
        assert_eq!(client(&["198.51.100.7"]), "198.51.100.7");
        // What the client sent itself stays left of the address its proxy appended.
        assert_eq!(client(&["1.2.3.4, 198.51.100.7"]), "198.51.100.7");
        assert_eq!(client(&["1.2.3.4, 198.51.100.7, 10.0.0.2"]), "198.51.100.7");
        assert_eq!(client(&["1.2.3.4", "198.51.100.7", "10.0.0.2"]), "198.51.100.7");
        assert_eq!(client(&["junk\u{e9}, 198.51.100.7:1234"]), "198.51.100.7");
        assert_eq!(client(&["1.2.3.4, [2001:db8::7]:1234"]), "2001:db8::7");
        assert_eq!(client(&["192.168.1.5, 10.0.0.2"]), "192.168.1.5");
        assert_eq!(client(&["198.51.100.7, junk"]), "127.0.0.1");
        assert_eq!(client(&[""]), "127.0.0.1");
    }

    #[test]
    fn the_scope_of_a_link_local_proxy_is_not_kept() {
        let mut headers = HeaderMap::new();
        headers.insert("X-Real-IP", "2001:db8::7".parse().unwrap());
        let proxy = std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 5000, 0, 3);
        let addr = ClientIpConfig::parse("", "")
            .unwrap()
            .client_addr(proxy.into(), &headers);
        assert_eq!(addr, "[2001:db8::7]:0".parse().unwrap());
    }

    #[test]
    fn ip_header_selects_the_only_header_read() {
        let headers = [("X-Real-IP", "1.2.3.4"), ("X-Forwarded-For", "198.51.100.7")];
        let client = |header| client_ip((header, "local"), "127.0.0.1", &headers);
        assert_eq!(client(""), "1.2.3.4");
        assert_eq!(client("x-forwarded-for"), "198.51.100.7");
        assert_eq!(client("CF-Connecting-IP"), "127.0.0.1");
        assert_eq!(client("none"), "127.0.0.1");
    }

    #[test]
    fn x_real_port_is_read_only_from_a_trusted_proxy_with_zero_fallback() {
        let default = ("", "");
        let both = [("X-Real-IP", "198.51.100.7"), ("X-Real-Port", "6000")];
        assert_eq!(client_addr(default, "127.0.0.1", &both).port(), 6000);
        let ip_only = [("X-Real-IP", "198.51.100.7")];
        assert_eq!(client_addr(default, "127.0.0.1", &ip_only).port(), 0);
        let bad_port = [("X-Real-IP", "198.51.100.7"), ("X-Real-Port", "bad")];
        assert_eq!(client_addr(default, "127.0.0.1", &bad_port).port(), 0);
        // Untrusted peers or a disabled header keep both the peer IP and its port.
        assert_eq!(
            client_addr(default, "203.0.113.9", &both),
            "203.0.113.9:5000".parse().unwrap()
        );
        assert_eq!(
            client_addr(("none", ""), "127.0.0.1", &both),
            "127.0.0.1:5000".parse().unwrap()
        );
    }

    #[test]
    fn invalid_client_ip_settings_are_errors() {
        assert!(ClientIpConfig::parse("", "local, 203.0.113.7").is_ok());
        assert!(ClientIpConfig::parse("X-Real-IP, X-Forwarded-For", "local").is_err());
        for proxies in ["proxy.example.com", "local,10.0.0.0/33", ",", "local,,203.0.113.7"] {
            assert!(ClientIpConfig::parse("", proxies).is_err());
        }
    }
}

#[allow(dead_code)]
pub(crate) fn test_if_valid_server(host: &str, name: &str) -> ResultType<SocketAddr> {
    use std::net::ToSocketAddrs;
    let res = if host.contains(':') {
        host.to_socket_addrs()?.next().context("")
    } else {
        format!("{}:{}", host, 0)
            .to_socket_addrs()?
            .next()
            .context("")
    };
    if res.is_err() {
        log::error!("Invalid {} {}: {:?}", name, host, res);
    }
    res
}

#[allow(dead_code)]
pub(crate) fn get_servers(s: &str, tag: &str) -> Vec<String> {
    let servers: Vec<String> = s
        .split(',')
        .filter(|x| !x.is_empty() && test_if_valid_server(x, tag).is_ok())
        .map(|x| x.to_owned())
        .collect();
    log::info!("{}={:?}", tag, servers);
    servers
}

#[allow(dead_code)]
#[inline]
fn arg_name(name: &str) -> String {
    name.to_uppercase().replace('_', "-")
}

#[allow(dead_code)]
pub fn init_args(args: &str, name: &str, about: &str) {
    let matches = App::new(name)
        .version(crate::version::VERSION)
        .author("Purslane Ltd. <info@rustdesk.com>")
        .about(about)
        .args_from_usage(args)
        .get_matches();
    if let Ok(v) = Ini::load_from_file(".env") {
        if let Some(section) = v.section(None::<String>) {
            section
                .iter()
                .for_each(|(k, v)| std::env::set_var(arg_name(k), v));
        }
    }
    if let Some(config) = matches.value_of("config") {
        if let Ok(v) = Ini::load_from_file(config) {
            if let Some(section) = v.section(None::<String>) {
                section
                    .iter()
                    .for_each(|(k, v)| std::env::set_var(arg_name(k), v));
            }
        }
    }
    for (k, v) in matches.args {
        if let Some(v) = v.vals.first() {
            std::env::set_var(arg_name(k), v.to_string_lossy().to_string());
        }
    }
}

#[allow(dead_code)]
pub fn get_arg_opt(name: &str) -> Option<String> {
    let dashed = arg_name(name);
    let underscored = dashed.replace('-', "_");
    let lower_dashed = dashed.to_lowercase();
    let lower_underscored = underscored.to_lowercase();
    for alias in [&dashed, &underscored, &lower_dashed, &lower_underscored] {
        if let Ok(value) = std::env::var(alias) {
            return Some(value);
        }
    }
    let mut aliases = std::env::vars_os()
        .filter_map(|(key, value)| {
            let key = key.into_string().ok()?;
            if arg_name(&key) == dashed {
                Some((key, value.into_string().ok()?))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    aliases.sort_by(|a, b| a.0.cmp(&b.0));
    aliases.into_iter().next().map(|(_, value)| value)
}

#[allow(dead_code)]
#[inline]
pub fn get_arg(name: &str) -> String {
    get_arg_or(name, "".to_owned())
}

#[allow(dead_code)]
#[inline]
pub fn get_arg_or(name: &str, default: String) -> String {
    get_arg_opt(name).unwrap_or(default)
}

#[allow(dead_code)]
#[inline]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|x| x.as_secs())
        .unwrap_or_default()
}

pub fn gen_sk(wait: u64) -> (String, Option<sign::SecretKey>) {
    let sk_file = "id_ed25519";
    if wait > 0 && !std::path::Path::new(sk_file).exists() {
        std::thread::sleep(std::time::Duration::from_millis(wait));
    }
    if let Ok(mut file) = std::fs::File::open(sk_file) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            let contents = contents.trim();
            let sk = base64::decode(contents).unwrap_or_default();
            if sk.len() == sign::SECRETKEYBYTES {
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                let pk = base64::encode(&tmp[sign::SECRETKEYBYTES / 2..]);
                log::info!("Private key comes from {}", sk_file);
                return (pk, Some(sign::SecretKey(tmp)));
            } else {
                // don't use log here, since it is async
                println!("Fatal error: malformed private key in {sk_file}.");
                std::process::exit(1);
            }
        }
    } else {
        let gen_func = || {
            let (tmp, sk) = sign::gen_keypair();
            (base64::encode(tmp), sk)
        };
        let (mut pk, mut sk) = gen_func();
        for _ in 0..300 {
            if !pk.contains('/') && !pk.contains(':') {
                break;
            }
            (pk, sk) = gen_func();
        }
        let pub_file = format!("{sk_file}.pub");
        if let Ok(mut f) = std::fs::File::create(&pub_file) {
            f.write_all(pk.as_bytes()).ok();
            if let Ok(mut f) = std::fs::File::create(sk_file) {
                let s = base64::encode(&sk);
                if f.write_all(s.as_bytes()).is_ok() {
                    log::info!("Private/public key written to {}/{}", sk_file, pub_file);
                    log::debug!("Public key: {}", pk);
                    return (pk, Some(sk));
                }
            }
        }
    }
    ("".to_owned(), None)
}

#[cfg(unix)]
pub async fn listen_signal() -> Result<()> {
    use hbb_common::tokio;
    use hbb_common::tokio::signal::unix::{signal, SignalKind};

    tokio::spawn(async {
        let mut s = signal(SignalKind::terminate())?;
        let terminate = s.recv();
        let mut s = signal(SignalKind::interrupt())?;
        let interrupt = s.recv();
        let mut s = signal(SignalKind::quit())?;
        let quit = s.recv();

        tokio::select! {
            _ = terminate => {
                log::info!("signal terminate");
            }
            _ = interrupt => {
                log::info!("signal interrupt");
            }
            _ = quit => {
                log::info!("signal quit");
            }
        }
        Ok(())
    })
    .await?
}

#[cfg(not(unix))]
pub async fn listen_signal() -> Result<()> {
    let () = std::future::pending().await;
    unreachable!();
}


pub fn check_software_update() {
    const ONE_DAY_IN_SECONDS: u64 = 60 * 60 * 24;
    std::thread::spawn(move || loop {
        std::thread::spawn(move || allow_err!(check_software_update_()));
        std::thread::sleep(std::time::Duration::from_secs(ONE_DAY_IN_SECONDS));
    });
}

#[tokio::main(flavor = "current_thread")]
async fn check_software_update_() -> hbb_common::ResultType<()> {
    let (request, url) = hbb_common::version_check_request(hbb_common::VER_TYPE_RUSTDESK_SERVER.to_string());
    let latest_release_response = reqwest::Client::builder().build()?
        .post(url)
        .json(&request)
        .send()
        .await?;

    let bytes = latest_release_response.bytes().await?;
    let resp: hbb_common::VersionCheckResponse = serde_json::from_slice(&bytes)?;
    let response_url = resp.url;
    let latest_release_version = response_url.rsplit('/').next().unwrap_or_default();
    if get_version_number(&latest_release_version) > get_version_number(crate::version::VERSION) {
       log::info!("new version is available: {}", latest_release_version);
    }
    Ok(())
}