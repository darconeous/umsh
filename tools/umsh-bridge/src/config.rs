//! Static configuration: the whole of what the daemon knows.
//!
//! The role—server or client—is a property of the file rather than
//! the invocation, so a deployment is one unit file and one config, and
//! `umsh-bridge check` validates the exact artifact that will run.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use rustls_pki_types::ServerName;
use serde::Deserialize;

use crate::tls::Address;

/// Default tunnel port: `0x554D`, big-endian ASCII "UM". Unassigned by
/// IANA, and far enough from the usual hand-picked numbers to be
/// unlikely to collide with something else on a shared host.
pub const DEFAULT_PORT: u16 = 21837;

/// Default host-interface port: one above the tunnel, so a bench
/// deployment of both needs no configuration at all.
pub const DEFAULT_HOST_PORT: u16 = 21838;

/// The specification's default keepalive interval. An embedded client
/// sends at exactly this interval, which it cannot be configured to
/// change.
pub const DEFAULT_KEEPALIVE_SECS: u64 = 10;

/// The specification's default idle timeout, fixed in an embedded
/// client like [`DEFAULT_KEEPALIVE_SECS`].
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 30;

/// Interface name of a participant's own radio. Reserved: a client
/// entry may not take it.
pub const RADIO_INTERFACE: &str = "radio";

/// Interface name of a participant's LAN bearer membership. Reserved
/// like [`RADIO_INTERFACE`].
pub const LAN_INTERFACE: &str = "lan";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// This endpoint's Ed25519 identity, which the tunnel authenticates
    /// with. The server's doubles as the bridge's node identity.
    pub identity: Option<IdentityConfig>,
    pub server: Option<ServerConfig>,
    pub client: Option<ClientConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// File holding the 64-hex Ed25519 seed, readable only by its owner.
    pub key_file: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: Vec<SocketAddr>,
    #[serde(default)]
    pub radio: RadioConfig,
    /// Membership in a LAN bearer group, beside or instead of the radio.
    pub lan: Option<LanEntry>,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub tunnel: TunnelConfig,
    #[serde(default)]
    pub clients: Vec<ClientEntry>,
    #[serde(default)]
    pub hosts: Vec<HostEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientEntry {
    /// Interface name, used in log lines and in other clients'
    /// `allow_to`.
    pub name: String,
    /// This client's identity—the address its `keygen identity`
    /// printed.
    pub address: Address,
    /// Forwarding budget for frames arriving from this client. Absent
    /// is [`DEFAULT_CLIENT_FRAMES_PER_MINUTE`].
    pub max_frames_per_minute: Option<u32>,
    /// Interfaces this client's traffic may be fanned out to. Absent
    /// means all of them.
    pub allow_to: Option<Vec<String>>,
}

/// A client's forwarding budget when its entry names none: about one
/// frame a second, what a busy node transmits on its own.
pub const DEFAULT_CLIENT_FRAMES_PER_MINUTE: u32 = 60;

impl ClientEntry {
    pub fn max_frames_per_minute(&self) -> u32 {
        self.max_frames_per_minute
            .unwrap_or(DEFAULT_CLIENT_FRAMES_PER_MINUTE)
    }
}

/// A host interface: a plain socket presenting a simulated ULCP device
/// whose radio is the bridge itself. Whoever connects attaches to the
/// bridged medium directly, as a host—no radio, no repeater, no
/// tunnel credential.
///
/// The binding is unauthenticated and grants what a serial cable
/// grants, key provisioning included, which is why it stays on the
/// loopback unless the deployment says otherwise in so many words.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEntry {
    /// Interface name, used in log lines and in `allow_to`.
    pub name: String,
    /// Where the ULCP socket listens.
    #[serde(default = "default_host_listen")]
    pub listen: SocketAddr,
    /// Forwarding budget for frames this host injects. Required, not
    /// optional as for a client: a host spends no airtime of its own,
    /// but every frame it injects is transmitted by every participant's
    /// node.
    pub max_frames_per_minute: u32,
    /// Interfaces this host's traffic may be fanned out to. Absent
    /// means all of them.
    pub allow_to: Option<Vec<String>>,
    /// Confirm a non-loopback `listen` on purpose. Reaching this socket
    /// is an RF presence on every segment the bridge touches, plus a
    /// physically-secure ULCP attachment to the simulated device.
    #[serde(default)]
    pub allow_remote: bool,
}

/// Membership in a [LAN bearer] group: the participant sends what it
/// relays to the group and relays what the group sends. No repeater
/// stands between the group and the bridge, so the interface carries a
/// frame across at most once, in either direction, within
/// [`crate::lan::CROSSING_WINDOW`].
///
/// [LAN bearer]: https://darconeous.github.io/umsh/docs/protocol/lan-bearer.html
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanEntry {
    /// `GROUP[:PORT]`. A unicast address names the one peer of a
    /// point-to-point link. Absent is the bearer's default group.
    #[serde(default, deserialize_with = "deserialize_group")]
    pub group: Option<SocketAddrV4>,
    /// The interface to join on, by its address. Absent is the one the
    /// host routes the group through.
    pub interface: Option<Ipv4Addr>,
    /// Forwarding budget for frames arriving from the group. Absent is
    /// the bearer's default ingress limit. Server only: a client's
    /// traffic is limited by the server.
    pub max_frames_per_minute: Option<u32>,
    /// Interfaces the group's traffic may be fanned out to. Absent means
    /// all of them. Server only.
    pub allow_to: Option<Vec<String>>,
}

impl LanEntry {
    pub fn group(&self) -> SocketAddrV4 {
        self.group.unwrap_or_else(|| {
            SocketAddrV4::new(
                umsh_lan_bearer::DEFAULT_GROUP.into(),
                umsh_lan_bearer::DEFAULT_PORT,
            )
        })
    }

    pub fn max_frames_per_minute(&self) -> u32 {
        self.max_frames_per_minute
            .unwrap_or(u32::from(umsh_ulcp::lan::DEFAULT_INGRESS_LIMIT))
    }

    pub fn socket_config(&self) -> umsh_lan_bearer::socket::LanConfig {
        umsh_lan_bearer::socket::LanConfig {
            group: self.group(),
            interface: self.interface.unwrap_or(Ipv4Addr::UNSPECIFIED),
            loopback: true,
        }
    }

    pub fn describe(&self) -> String {
        format!("lan {}", self.group())
    }
}

fn deserialize_group<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<SocketAddrV4>, D::Error> {
    let text = String::deserialize(deserializer)?;
    umsh_lan_bearer::parse_group(&text)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// `host:port` of the bridge server. Every address it resolves to is
    /// tried, IPv6 and IPv4 alike.
    pub server: String,
    /// The server's identity—the address its `keygen identity`
    /// printed.
    pub server_address: Address,
    /// SNI name to present. The pinned identity is what authenticates
    /// the server, so this only matters when the server multiplexes on
    /// it.
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub radio: RadioConfig,
    /// Membership in a LAN bearer group, beside or instead of the radio.
    pub lan: Option<LanEntry>,
    #[serde(default)]
    pub tunnel: TunnelConfig,
}

/// What the bridge does to traffic beyond carrying it.
///
/// Region and signal policy are not here: they belong to each
/// participant's own repeater, which is what puts bridged traffic on the
/// air, and are configured on the device.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// Ceiling applied to `FHOPS_REM` as a frame crosses. Absent leaves
    /// every frame's budget exactly as it arrived, which is the default:
    /// a crossing already spends two hops, one at each end's repeater.
    /// Set it to hold traffic closer to home—0 stops a bridged flood
    /// at the far side's own segment.
    pub exit_clamp: Option<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    #[serde(default = "default_keepalive")]
    pub keepalive_secs: u64,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,
    /// Frames older than this are dropped rather than written; they have
    /// already outlived every forwarding-confirmation retry that could
    /// have wanted them.
    #[serde(default = "default_max_frame_age")]
    pub max_frame_age_secs: u64,
    /// Frames held per tunnel before the oldest is dropped.
    #[serde(default = "default_queue_depth")]
    pub queue_depth: usize,
    #[serde(default = "default_reconnect_min")]
    pub reconnect_min_secs: u64,
    #[serde(default = "default_reconnect_max")]
    pub reconnect_max_secs: u64,
}

/// Which device this participant fronts.
#[derive(Debug, Default)]
pub enum RadioConfig {
    /// A ULCP device on a serial port.
    Serial { port: String, baud: u32 },
    /// A ULCP device over BLE, named or discovered.
    Ble {
        /// Radio name or scan id. Absent discovers, which is only
        /// unambiguous where exactly one radio is in range—name the
        /// radio for an unattended deployment.
        selector: Option<String>,
    },
    /// The UDP-multicast fake radio the examples use. For testing a
    /// bridge without hardware, or without airtime.
    UdpMulticast {
        group: Ipv4Addr,
        port: u16,
        /// Signal quality to synthesize for received frames, since UDP
        /// measures none.
        rssi: i16,
        snr: i8,
    },
    /// No radio at all: a server that only joins clients together.
    #[default]
    None,
}

/// The radio table as written, before it is narrowed to one variant.
///
/// A tagged enum would be the obvious shape, but serde buffers an
/// internally tagged enum's content and `deny_unknown_fields` never
/// reaches the variant—a misspelled key would be silently ignored,
/// which for a daemon's configuration is the worst possible outcome.
/// Reading the table flat also lets a key belonging to the wrong `type`
/// be named in the error.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RadioTable {
    #[serde(rename = "type")]
    kind: String,
    /// A device path for `serial`, a UDP port number for
    /// `udp-multicast`.
    port: Option<toml::Value>,
    baud: Option<u32>,
    selector: Option<String>,
    group: Option<Ipv4Addr>,
    rssi: Option<i16>,
    snr: Option<i8>,
}

impl<'de> Deserialize<'de> for RadioConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;

        let table = RadioTable::deserialize(deserializer)?;
        let reject = |unexpected: &[(&str, bool)]| -> Result<(), D::Error> {
            for (name, present) in unexpected {
                if *present {
                    return Err(D::Error::custom(format!(
                        "\"{name}\" has no meaning for a {} radio",
                        table.kind
                    )));
                }
            }
            Ok(())
        };

        match table.kind.as_str() {
            "serial" => {
                reject(&[
                    ("selector", table.selector.is_some()),
                    ("group", table.group.is_some()),
                    ("rssi", table.rssi.is_some()),
                    ("snr", table.snr.is_some()),
                ])?;
                let port = table
                    .port
                    .as_ref()
                    .and_then(toml::Value::as_str)
                    .ok_or_else(|| D::Error::custom("a serial radio needs a string \"port\""))?;
                Ok(Self::Serial {
                    port: port.to_string(),
                    baud: table.baud.unwrap_or_else(default_baud),
                })
            }
            "ble" => {
                reject(&[
                    ("port", table.port.is_some()),
                    ("baud", table.baud.is_some()),
                    ("group", table.group.is_some()),
                    ("rssi", table.rssi.is_some()),
                    ("snr", table.snr.is_some()),
                ])?;
                Ok(Self::Ble {
                    selector: table.selector,
                })
            }
            "udp-multicast" => {
                reject(&[
                    ("baud", table.baud.is_some()),
                    ("selector", table.selector.is_some()),
                ])?;
                let port = match &table.port {
                    None => default_udp_port(),
                    Some(value) => value
                        .as_integer()
                        .and_then(|port| u16::try_from(port).ok())
                        .ok_or_else(|| {
                            D::Error::custom("a udp-multicast \"port\" is a number, 1..=65535")
                        })?,
                };
                let group = table.group.unwrap_or_else(default_udp_group);
                if !group.is_multicast() {
                    return Err(D::Error::custom(format!(
                        "\"{group}\" is not an IPv4 multicast address"
                    )));
                }
                Ok(Self::UdpMulticast {
                    group,
                    port,
                    rssi: table.rssi.unwrap_or_else(default_udp_rssi),
                    snr: table.snr.unwrap_or_else(default_udp_snr),
                })
            }
            "none" => {
                reject(&[
                    ("port", table.port.is_some()),
                    ("baud", table.baud.is_some()),
                    ("selector", table.selector.is_some()),
                    ("group", table.group.is_some()),
                    ("rssi", table.rssi.is_some()),
                    ("snr", table.snr.is_some()),
                ])?;
                Ok(Self::None)
            }
            other => Err(D::Error::custom(format!(
                "unknown radio type \"{other}\"; expected serial, ble, udp-multicast, or none"
            ))),
        }
    }
}

impl RadioConfig {
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// How the interface is named in logs.
    pub fn describe(&self) -> String {
        match self {
            Self::Serial { port, baud } => format!("serial {port} @ {baud}"),
            Self::Ble { selector: Some(s) } => format!("ble {s}"),
            Self::Ble { selector: None } => "ble (discover)".to_string(),
            Self::UdpMulticast { group, port, .. } => format!("udp-multicast {group}:{port}"),
            Self::None => "none".to_string(),
        }
    }
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            keepalive_secs: default_keepalive(),
            idle_timeout_secs: default_idle_timeout(),
            max_frame_age_secs: default_max_frame_age(),
            queue_depth: default_queue_depth(),
            reconnect_min_secs: default_reconnect_min(),
            reconnect_max_secs: default_reconnect_max(),
        }
    }
}

fn default_listen() -> Vec<SocketAddr> {
    vec![
        SocketAddr::from(([0, 0, 0, 0], DEFAULT_PORT)),
        SocketAddr::from(([0u16; 8], DEFAULT_PORT)),
    ]
}

fn default_host_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], DEFAULT_HOST_PORT))
}

fn default_keepalive() -> u64 {
    DEFAULT_KEEPALIVE_SECS
}
fn default_idle_timeout() -> u64 {
    DEFAULT_IDLE_TIMEOUT_SECS
}
fn default_max_frame_age() -> u64 {
    10
}
fn default_queue_depth() -> usize {
    32
}
fn default_reconnect_min() -> u64 {
    1
}
fn default_reconnect_max() -> u64 {
    60
}
fn default_baud() -> u32 {
    115_200
}
fn default_udp_group() -> Ipv4Addr {
    umsh_ulcp::lan::DEFAULT_GROUP.into()
}
fn default_udp_port() -> u16 {
    umsh_ulcp::lan::DEFAULT_PORT
}
fn default_udp_rssi() -> i16 {
    -40
}
fn default_udp_snr() -> i8 {
    10
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let config: Self =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    /// Everything the type system and serde cannot say.
    pub fn validate(&self) -> Result<()> {
        match (&self.server, &self.client) {
            (Some(_), Some(_)) => {
                bail!("give either [server] or [client], not both: one process is one role")
            }
            (None, None) => bail!("no role configured: add a [server] or [client] section"),
            (Some(server), None) => {
                if self.identity.is_none() {
                    bail!("a bridge server owns the bridge's node identity; add [identity]");
                }
                server.validate()
            }
            (None, Some(client)) => {
                if self.identity.is_none() {
                    bail!(
                        "a client authenticates the tunnel with its own identity; add [identity]"
                    );
                }
                client.validate()
            }
        }
    }
}

impl ServerConfig {
    fn validate(&self) -> Result<()> {
        if self.listen.is_empty() {
            bail!("[server] listen is empty; the server would accept nothing");
        }
        if self.clients.is_empty()
            && self.hosts.is_empty()
            && self.radio.is_none()
            && self.lan.is_none()
        {
            bail!(
                "[server] has no clients, no hosts, no radio, and no LAN; there is nothing to \
                 bridge"
            );
        }
        if let Some(lan) = &self.lan
            && lan.max_frames_per_minute == Some(0)
        {
            bail!("[server.lan] max_frames_per_minute is 0; nothing from the LAN would cross");
        }
        if let Some(client) = self
            .clients
            .iter()
            .find(|client| client.max_frames_per_minute == Some(0))
        {
            bail!(
                "client \"{}\" has max_frames_per_minute 0; nothing from it would cross",
                client.name
            );
        }
        if let Some(host) = self
            .hosts
            .iter()
            .find(|host| host.max_frames_per_minute == 0)
        {
            bail!(
                "host \"{}\" has max_frames_per_minute 0; nothing from it would cross",
                host.name
            );
        }
        if let Some(clamp) = self.limits.exit_clamp
            && clamp > 15
        {
            bail!(
                "[server.limits] exit_clamp is {clamp}; FHOPS_REM is four bits and holds at most 15"
            );
        }
        self.tunnel.validate("server.tunnel", "clients use")?;

        let mut names = HashSet::new();
        let mut addresses = HashSet::new();
        for client in &self.clients {
            if client.name == RADIO_INTERFACE || client.name == LAN_INTERFACE {
                bail!(
                    "client name \"{}\" is reserved for the server's own interface",
                    client.name
                );
            }
            if client.name.trim().is_empty() {
                bail!("every [[server.clients]] needs a name; it is how policy refers to it");
            }
            if !names.insert(client.name.as_str()) {
                bail!("two [[server.clients]] are both named \"{}\"", client.name);
            }
            if !addresses.insert(client.address) {
                bail!(
                    "client \"{}\" shares an address with another; an identity names exactly \
                     one client",
                    client.name
                );
            }
        }

        for host in &self.hosts {
            if host.name == RADIO_INTERFACE || host.name == LAN_INTERFACE {
                bail!(
                    "host name \"{}\" is reserved for the server's own interface",
                    host.name
                );
            }
            if host.name.trim().is_empty() {
                bail!("every [[server.hosts]] needs a name; it is how policy refers to it");
            }
            if !names.insert(host.name.as_str()) {
                bail!(
                    "\"{}\" names two interfaces; clients and hosts share one namespace",
                    host.name
                );
            }
            if !host.listen.ip().is_loopback() && !host.allow_remote {
                bail!(
                    "host \"{}\" listens on {}, which is not the loopback. The socket is \
                     unauthenticated and reaching it is an RF presence on every segment this \
                     bridge touches; set allow_remote = true to do this on purpose",
                    host.name,
                    host.listen
                );
            }
        }

        self.validate_listeners()?;

        let allowlists: Vec<_> = self
            .clients
            .iter()
            .map(|client| (client.name.as_str(), &client.allow_to))
            .chain(
                self.hosts
                    .iter()
                    .map(|host| (host.name.as_str(), &host.allow_to)),
            )
            .chain(self.lan.iter().map(|lan| (LAN_INTERFACE, &lan.allow_to)))
            .collect();
        for &(name, allow_to) in &allowlists {
            let Some(allow_to) = allow_to else {
                continue;
            };
            for target in allow_to {
                if target == RADIO_INTERFACE {
                    if self.radio.is_none() {
                        bail!(
                            "\"{name}\" allows forwarding to \"{RADIO_INTERFACE}\", but \
                             [server.radio] is none"
                        );
                    }
                    continue;
                }
                if target == LAN_INTERFACE {
                    if self.lan.is_none() {
                        bail!(
                            "\"{name}\" allows forwarding to \"{LAN_INTERFACE}\", but there is \
                             no [server.lan]"
                        );
                    }
                    continue;
                }
                if !names.contains(target.as_str()) {
                    bail!(
                        "\"{name}\" allows forwarding to \"{target}\", which is not a \
                         configured interface"
                    );
                }
            }
        }
        // The server's own radio forwards everywhere whatever the lists
        // say, so only without one can they close every path.
        if self.radio.is_none()
            && allowlists
                .iter()
                .all(|(_, allow_to)| allow_to.as_ref().is_some_and(Vec::is_empty))
        {
            bail!("every allow_to is empty; no frame could ever be forwarded");
        }
        Ok(())
    }

    /// Refuse two listeners that share a port, here rather than at
    /// startup. The rule is the portable one, so a config does not bind
    /// on one system and fail on another: Linux refuses a specific
    /// address beside the wildcard even where BSD allows it, and a host
    /// listener on IPv6 is taken to be dual-stack, the usual system
    /// default.
    fn validate_listeners(&self) -> Result<()> {
        // A tunnel listener on IPv6 is opened v6-only; a host listener
        // takes the system default.
        let listeners: Vec<(String, SocketAddr, bool)> = self
            .listen
            .iter()
            .map(|&address| (format!("[server] listen {address}"), address, true))
            .chain(self.hosts.iter().map(|host| {
                (
                    format!("host \"{}\" listen {}", host.name, host.listen),
                    host.listen,
                    false,
                )
            }))
            .collect();
        for (index, (first, a, a_v6_only)) in listeners.iter().enumerate() {
            for (second, b, b_v6_only) in &listeners[index + 1..] {
                if listeners_collide((*a, *a_v6_only), (*b, *b_v6_only)) {
                    bail!("{first} and {second} claim the same port");
                }
            }
        }
        Ok(())
    }

    /// Every interface name this server can forward to, radio first.
    pub fn interface_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        if !self.radio.is_none() {
            names.push(RADIO_INTERFACE.to_string());
        }
        if self.lan.is_some() {
            names.push(LAN_INTERFACE.to_string());
        }
        names.extend(self.clients.iter().map(|client| client.name.clone()));
        names.extend(self.hosts.iter().map(|host| host.name.clone()));
        names
    }
}

impl ClientConfig {
    fn validate(&self) -> Result<()> {
        if self.radio.is_none() && self.lan.is_none() {
            bail!("[client] has no radio and no LAN; a client with neither relays nothing");
        }
        if let Some(lan) = &self.lan {
            if lan.max_frames_per_minute.is_some() {
                bail!(
                    "[client.lan] max_frames_per_minute has no meaning for a client; the server \
                     limits what each client sends"
                );
            }
            if lan.allow_to.is_some() {
                bail!("[client.lan] allow_to has no meaning for a client; it relays everything");
            }
        }
        self.tunnel
            .validate("client.tunnel", "the server uses by default")?;
        if self.tunnel.reconnect_max_secs < self.tunnel.reconnect_min_secs {
            bail!("[client.tunnel] reconnect_max_secs is below reconnect_min_secs");
        }
        // Checked now rather than on every connection attempt.
        self.tls_server_name()?;
        Ok(())
    }

    /// The name connecting presents in SNI: `server_name` if set, else
    /// the host part of `server`.
    pub fn tls_server_name(&self) -> Result<ServerName<'static>> {
        let host = self.server_host()?;
        match &self.server_name {
            Some(name) => crate::tls::server_name(name)
                .map_err(|error| anyhow::anyhow!("[client] server_name: {error}")),
            None if host.contains('%') => bail!(
                "[client] server \"{}\" is a scoped address, which is not a TLS server name; \
                 set server_name",
                self.server
            ),
            None => crate::tls::server_name(host)
                .map_err(|error| anyhow::anyhow!("[client] server: {error}")),
        }
    }

    /// The host part of `server`, once the whole is known to be a
    /// `host:port` a connection can be made to.
    fn server_host(&self) -> Result<&str> {
        let server = &self.server;
        let (host, port) = match server.strip_prefix('[') {
            Some(rest) => {
                let Some((host, port)) = rest.split_once(']') else {
                    bail!("[client] server \"{server}\" opens a bracket it does not close");
                };
                // A link-local address names its interface as a numeric
                // zone, the only form the connection's parser accepts.
                let (address, zone) = match host.split_once('%') {
                    Some((address, zone)) => (address, Some(zone)),
                    None => (host, None),
                };
                if address.parse::<std::net::Ipv6Addr>().is_err() {
                    bail!("[client] server \"{server}\": \"{address}\" is not an IPv6 address");
                }
                if let Some(zone) = zone
                    && zone.parse::<u32>().is_err()
                {
                    bail!("[client] server \"{server}\": \"{zone}\" is not a numeric zone index");
                }
                (host, port.strip_prefix(':'))
            }
            None => match server.rsplit_once(':') {
                Some((host, _)) if host.contains(':') => bail!(
                    "[client] server \"{server}\" needs brackets around an IPv6 address, as in \
                     [2001:db8::1]:{DEFAULT_PORT}"
                ),
                Some((host, port)) => (host, Some(port)),
                None => (server.as_str(), None),
            },
        };
        let Some(port) = port else {
            bail!(
                "[client] server \"{server}\" needs a port; the bridge default is {DEFAULT_PORT}"
            );
        };
        if host.is_empty() {
            bail!("[client] server \"{server}\" needs a host");
        }
        if !port.parse::<u16>().is_ok_and(|port| port != 0) {
            bail!("[client] server \"{server}\": \"{port}\" is not a port, 1..=65535");
        }
        Ok(host)
    }
}

impl TunnelConfig {
    /// What both roles require of their tunnel settings. `peers` says
    /// whose timers the far end runs on, for the errors.
    fn validate(&self, section: &str, peers: &str) -> Result<()> {
        if self.keepalive_secs == 0 {
            bail!("[{section}] keepalive_secs must be at least 1");
        }
        if self.max_frame_age_secs == 0 {
            bail!("[{section}] max_frame_age_secs must be at least 1; at 0 every frame is stale");
        }
        if self.queue_depth == 0 {
            bail!("[{section}] queue_depth must be at least 1");
        }
        // The timers that must agree are on opposite ends: this end's
        // keepalive feeds the far end's idle timer, and the far end's
        // keepalive feeds this end's. The far end's are not known here,
        // so they are taken to be the defaults, which an embedded client
        // cannot change.
        if self.keepalive_secs >= DEFAULT_IDLE_TIMEOUT_SECS {
            bail!(
                "[{section}] keepalive_secs ({}) must be below {DEFAULT_IDLE_TIMEOUT_SECS}, the \
                 idle timeout {peers}, or a healthy tunnel times out between keepalives",
                self.keepalive_secs
            );
        }
        if self.idle_timeout_secs <= DEFAULT_KEEPALIVE_SECS {
            bail!(
                "[{section}] idle_timeout_secs ({}) must exceed {DEFAULT_KEEPALIVE_SECS}, the \
                 keepalive interval {peers}, or a healthy tunnel times out between keepalives",
                self.idle_timeout_secs
            );
        }
        Ok(())
    }
}

/// Whether two TCP listeners cannot both be bound. Each is an address
/// and whether it is v6-only. Port 0 is a port each is given at bind,
/// never one they share.
fn listeners_collide(a: (SocketAddr, bool), b: (SocketAddr, bool)) -> bool {
    a.0.port() != 0
        && a.0.port() == b.0.port()
        && claims(a).into_iter().any(|(family, ip)| {
            claims(b).into_iter().any(|(other_family, other_ip)| {
                family == other_family && (ip.is_none() || other_ip.is_none() || ip == other_ip)
            })
        })
}

/// What a listener claims of its port, per address family (`true` for
/// IPv6), `None` being the whole family. A dual-stack IPv6 socket also
/// claims IPv4: all of it from the wildcard, one address from a mapped
/// one.
fn claims((address, v6_only): (SocketAddr, bool)) -> Vec<(bool, Option<IpAddr>)> {
    let specific = |ip: IpAddr| (!ip.is_unspecified()).then_some(ip);
    match address.ip() {
        IpAddr::V4(ip) => vec![(false, specific(ip.into()))],
        IpAddr::V6(ip) if v6_only => vec![(true, specific(ip.into()))],
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => vec![(false, specific(mapped.into()))],
            None if ip.is_unspecified() => vec![(true, None), (false, None)],
            None => vec![(true, Some(ip.into()))],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real address, since config parsing validates the curve point.
    fn address(seed: u8) -> String {
        use umsh_crypto::NodeIdentity as _;
        umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&[seed; 32])
            .public_key()
            .to_string()
    }

    fn parse(text: &str) -> Result<Config> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    fn server_config(extra: &str) -> String {
        format!(
            "[identity]\nkey_file = \"/etc/umsh-bridge/identity.key\"\n\
             [server]\n{extra}"
        )
    }

    #[test]
    fn a_minimal_server_takes_every_default() {
        let config = parse(&server_config(
            "[server.radio]\ntype = \"serial\"\nport = \"/dev/ttyACM0\"\n",
        ))
        .unwrap();
        let server = config.server.unwrap();
        assert_eq!(server.listen.len(), 2, "both address families by default");
        assert_eq!(server.limits.exit_clamp, None, "no clamp unless asked for");
        assert_eq!(server.tunnel.keepalive_secs, 10);
        assert_eq!(server.tunnel.idle_timeout_secs, 30);
        assert!(matches!(
            server.radio,
            RadioConfig::Serial { baud: 115_200, .. }
        ));
    }

    #[test]
    fn each_radio_type_parses() {
        for radio in [
            "type = \"serial\"\nport = \"/dev/ttyACM0\"\nbaud = 921600",
            "type = \"ble\"\nselector = \"UMSH T-Echo\"",
            "type = \"ble\"",
            "type = \"udp-multicast\"\ngroup = \"239.255.42.43\"\nport = 7374",
            "type = \"udp-multicast\"",
        ] {
            let text = server_config(&format!("[server.radio]\n{radio}\n"));
            parse(&text).unwrap_or_else(|error| panic!("{radio}: {error}"));
        }
    }

    #[test]
    fn a_role_is_required_and_exclusive() {
        assert!(parse("[identity]\nkey_file = \"k\"\n").is_err());
        let both = format!(
            "{}\n[client]\nserver = \"h:21837\"\nserver_address = \"{}\"\n",
            server_config("[server.radio]\ntype = \"ble\"\n"),
            address(1)
        );
        assert!(parse(&both).is_err());
    }

    #[test]
    fn either_role_without_an_identity_is_rejected() {
        let text = "[server]\n[server.radio]\ntype = \"ble\"\n";
        let error = parse(text).unwrap_err().to_string();
        assert!(error.contains("[identity]"), "{error}");

        let text = format!(
            "[client]\nserver = \"h:21837\"\nserver_address = \"{}\"\n\
             [client.radio]\ntype = \"ble\"\n",
            address(1)
        );
        let error = parse(&text).unwrap_err().to_string();
        assert!(error.contains("[identity]"), "{error}");
    }

    #[test]
    fn an_address_that_is_not_a_key_fails_the_parse() {
        // 64 hex digits that are not a curve point, found by search.
        let junk = (0u8..=255)
            .map(|byte| {
                let mut key = [0u8; 32];
                key[0] = byte;
                umsh_core::PublicKey(key)
            })
            .find(|key| !umsh_crypto::is_valid_ed25519_public_key(key))
            .unwrap();
        let text = server_config(&format!(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.clients]]\nname = \"myclient\"\naddress = \"{junk:x}\"\n"
        ));
        let error = parse(&text).unwrap_err().to_string();
        assert!(error.contains("Ed25519"), "{error}");
    }

    #[test]
    fn unknown_keys_are_rejected_rather_than_ignored() {
        let text = server_config("[server.radio]\ntype = \"ble\"\nbored = true\n");
        assert!(parse(&text).is_err(), "unknown key inside a radio table");
        let text = server_config("[server.limits]\nexit_clamps = 2\n");
        assert!(parse(&text).is_err(), "near-miss key name");
        let text = server_config("[server.radio]\ntype = \"telepathy\"\n");
        assert!(parse(&text).is_err(), "unknown radio type");
    }

    #[test]
    fn a_key_belonging_to_another_radio_type_is_named_in_the_error() {
        let text = server_config("[server.radio]\ntype = \"ble\"\nbaud = 115200\n");
        let error = parse(&text).unwrap_err().to_string();
        assert!(error.contains("baud"), "{error}");
        assert!(error.contains("ble"), "{error}");

        // `port` is a device path for one radio and a number for
        // another, so the type is what decides whether it is well formed.
        let text = server_config("[server.radio]\ntype = \"serial\"\nport = 7373\n");
        assert!(parse(&text).is_err());
        let text = server_config("[server.radio]\ntype = \"udp-multicast\"\nport = \"/dev/x\"\n");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn a_unicast_multicast_group_is_rejected() {
        let text =
            server_config("[server.radio]\ntype = \"udp-multicast\"\ngroup = \"192.168.1.1\"\n");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn allow_to_must_name_a_real_interface() {
        let text = server_config(&format!(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.clients]]\nname = \"cabin\"\naddress = \"{}\"\n\
             allow_to = [\"radio\", \"summit\"]\n",
            address(2)
        ));
        let error = parse(&text).unwrap_err().to_string();
        assert!(error.contains("summit"), "{error}");
    }

    #[test]
    fn allow_to_radio_needs_a_radio() {
        let text = server_config(&format!(
            "[[server.clients]]\nname = \"cabin\"\naddress = \"{}\"\n\
             allow_to = [\"radio\"]\n",
            address(2)
        ));
        assert!(parse(&text).is_err());
    }

    #[test]
    fn a_client_budget_defaults_and_cannot_be_zero() {
        let entry = |extra: &str| {
            server_config(&format!(
                "[server.radio]\ntype = \"serial\"\nport = \"/dev/ttyACM0\"\n\
                 [[server.clients]]\nname = \"cabin\"\naddress = \"{}\"\n{extra}",
                address(2)
            ))
        };
        let server = parse(&entry("")).unwrap().server.unwrap();
        assert_eq!(
            server.clients[0].max_frames_per_minute(),
            DEFAULT_CLIENT_FRAMES_PER_MINUTE
        );
        let server = parse(&entry("max_frames_per_minute = 600\n"))
            .unwrap()
            .server
            .unwrap();
        assert_eq!(server.clients[0].max_frames_per_minute(), 600);
        assert!(parse(&entry("max_frames_per_minute = 0\n")).is_err());
    }

    #[test]
    fn one_identity_names_one_client() {
        let text = server_config(&format!(
            "[[server.clients]]\nname = \"cabin\"\naddress = \"{0}\"\n\
             [[server.clients]]\nname = \"summit\"\naddress = \"{0}\"\n",
            address(2)
        ));
        let error = parse(&text).unwrap_err().to_string();
        assert!(error.contains("address"), "{error}");

        let text = server_config(&format!(
            "[[server.clients]]\nname = \"cabin\"\naddress = \"{}\"\n\
             [[server.clients]]\nname = \"cabin\"\naddress = \"{}\"\n",
            address(2),
            address(3)
        ));
        assert!(parse(&text).is_err(), "duplicate names");
    }

    #[test]
    fn the_radio_interface_name_is_reserved() {
        let text = server_config(&format!(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.clients]]\nname = \"radio\"\naddress = \"{}\"\n",
            address(2)
        ));
        assert!(parse(&text).is_err());
    }

    #[test]
    fn a_server_that_bridges_nothing_is_rejected() {
        assert!(parse(&server_config("")).is_err());
    }

    /// Two hosts and no radio is a whole mesh on one machine, and the
    /// reason host interfaces exist: it needs no hardware at all.
    #[test]
    fn two_hosts_are_something_to_bridge() {
        let text = server_config(
            "[[server.hosts]]\nname = \"phone\"\nlisten = \"127.0.0.1:21838\"\n\
             max_frames_per_minute = 60\n\
             [[server.hosts]]\nname = \"laptop\"\nlisten = \"127.0.0.1:21839\"\n\
             max_frames_per_minute = 60\n",
        );
        let config = parse(&text).unwrap();
        let server = config.server.unwrap();
        assert_eq!(server.hosts.len(), 2);
        assert_eq!(server.interface_names(), ["phone", "laptop"]);
    }

    #[test]
    fn a_host_needs_a_rate_limit() {
        // Not optional as for a client: a host spends no airtime itself,
        // but every frame it injects is transmitted by every
        // participant's node.
        let text = server_config(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.hosts]]\nname = \"phone\"\n",
        );
        let error = parse(&text).unwrap_err().to_string();
        assert!(error.contains("max_frames_per_minute"), "{error}");
    }

    #[test]
    fn a_host_listens_on_the_loopback_unless_told_otherwise() {
        let remote = |extra: &str| {
            server_config(&format!(
                "[server.radio]\ntype = \"ble\"\n\
                 [[server.hosts]]\nname = \"phone\"\nlisten = \"0.0.0.0:21838\"\n\
                 max_frames_per_minute = 60\n{extra}"
            ))
        };
        let error = parse(&remote("")).unwrap_err().to_string();
        assert!(error.contains("loopback"), "{error}");
        assert!(error.contains("allow_remote"), "{error}");
        assert!(parse(&remote("allow_remote = true\n")).is_ok());

        // The default needs no opt-in, and is the loopback.
        let text = server_config(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.hosts]]\nname = \"phone\"\nmax_frames_per_minute = 60\n",
        );
        let server = parse(&text).unwrap().server.unwrap();
        assert!(server.hosts[0].listen.ip().is_loopback());
        assert_eq!(server.hosts[0].listen.port(), DEFAULT_HOST_PORT);
    }

    #[test]
    fn hosts_and_clients_share_one_namespace() {
        let text = server_config(&format!(
            "[[server.clients]]\nname = \"cabin\"\naddress = \"{}\"\n\
             [[server.hosts]]\nname = \"cabin\"\nmax_frames_per_minute = 60\n",
            address(2)
        ));
        assert!(parse(&text).is_err(), "a host may not take a client's name");

        let text = server_config(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.hosts]]\nname = \"radio\"\nmax_frames_per_minute = 60\n",
        );
        assert!(parse(&text).is_err(), "the radio name is reserved");
    }

    #[test]
    fn two_hosts_may_not_share_a_port() {
        let text = server_config(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.hosts]]\nname = \"phone\"\nmax_frames_per_minute = 60\n\
             [[server.hosts]]\nname = \"laptop\"\nmax_frames_per_minute = 60\n",
        );
        let error = parse(&text).unwrap_err().to_string();
        assert!(error.contains("21838"), "{error}");

        // Port 0 is a port each listener is given at bind, not one they
        // share.
        let text = server_config(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.hosts]]\nname = \"phone\"\nlisten = \"127.0.0.1:0\"\n\
             max_frames_per_minute = 60\n\
             [[server.hosts]]\nname = \"laptop\"\nlisten = \"127.0.0.1:0\"\n\
             max_frames_per_minute = 60\n",
        );
        assert!(parse(&text).is_ok());
    }

    #[test]
    fn a_hosts_allowlist_must_name_a_real_interface() {
        let text = server_config(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.hosts]]\nname = \"phone\"\nmax_frames_per_minute = 60\n\
             allow_to = [\"radio\", \"summit\"]\n",
        );
        let error = parse(&text).unwrap_err().to_string();
        assert!(error.contains("summit"), "{error}");

        // And a client may name a host, since they are one namespace.
        let text = server_config(&format!(
            "[[server.clients]]\nname = \"cabin\"\naddress = \"{}\"\n\
             allow_to = [\"phone\"]\n\
             [[server.hosts]]\nname = \"phone\"\nmax_frames_per_minute = 60\n",
            address(2)
        ));
        assert!(parse(&text).is_ok());
    }

    #[test]
    fn the_defaults_are_the_timers_an_embedded_client_runs() {
        assert_eq!(
            DEFAULT_KEEPALIVE_SECS * 1000,
            umsh_bridge_client::KEEPALIVE_MS
        );
        assert_eq!(
            DEFAULT_IDLE_TIMEOUT_SECS * 1000,
            umsh_bridge_client::IDLE_MS
        );
    }

    /// Each end's keepalive feeds the other end's idle timer, so the
    /// timers are checked against the far end's, not each other.
    #[test]
    fn tunnel_timers_must_fit_the_far_ends() {
        let server = |tunnel: &str| {
            parse(&server_config(&format!(
                "[server.radio]\ntype = \"ble\"\n[server.tunnel]\n{tunnel}"
            )))
        };
        let client = |tunnel: &str| {
            parse(&client_config(&format!(
                "[client.radio]\ntype = \"ble\"\n[client.tunnel]\n{tunnel}"
            )))
        };
        for parse in [&server as &dyn Fn(&str) -> Result<Config>, &client] {
            // A keepalive at or past the far end's idle timeout.
            let error = parse("keepalive_secs = 30\nidle_timeout_secs = 60\n")
                .unwrap_err()
                .to_string();
            assert!(error.contains("keepalive_secs"), "{error}");
            // An idle timeout the far end's keepalive does not beat.
            let error = parse("idle_timeout_secs = 10\n").unwrap_err().to_string();
            assert!(error.contains("idle_timeout_secs"), "{error}");
            // Neither need exceed the other at the same end.
            parse("keepalive_secs = 25\nidle_timeout_secs = 15\n").unwrap();
            parse("keepalive_secs = 1\nidle_timeout_secs = 11\n").unwrap();
        }
    }

    #[test]
    fn tunnel_settings_of_zero_are_rejected_in_both_roles() {
        for setting in [
            "keepalive_secs = 0",
            "max_frame_age_secs = 0",
            "queue_depth = 0",
        ] {
            let name = setting.split(' ').next().unwrap();
            let text = server_config(&format!(
                "[server.radio]\ntype = \"ble\"\n[server.tunnel]\n{setting}\n"
            ));
            let error = parse(&text).unwrap_err().to_string();
            assert!(error.contains(name), "{error}");
            let text = client_config(&format!(
                "[client.radio]\ntype = \"ble\"\n[client.tunnel]\n{setting}\n"
            ));
            let error = parse(&text).unwrap_err().to_string();
            assert!(error.contains(name), "{error}");
        }
    }

    #[test]
    fn a_host_budget_cannot_be_zero() {
        let text = server_config(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.hosts]]\nname = \"phone\"\nmax_frames_per_minute = 0\n",
        );
        let error = parse(&text).unwrap_err().to_string();
        assert!(error.contains("phone"), "{error}");
    }

    #[test]
    fn allowlists_may_not_close_every_path() {
        let text = |radio: &str| {
            server_config(&format!(
                "{radio}\
                 [[server.clients]]\nname = \"cabin\"\naddress = \"{}\"\nallow_to = []\n\
                 [[server.hosts]]\nname = \"phone\"\nmax_frames_per_minute = 60\n\
                 allow_to = []\n",
                address(2)
            ))
        };
        let error = parse(&text("")).unwrap_err().to_string();
        assert!(error.contains("allow_to"), "{error}");
        // The server's own radio forwards everywhere regardless.
        parse(&text("[server.radio]\ntype = \"ble\"\n")).unwrap();
    }

    #[test]
    fn listeners_that_share_a_port_are_rejected() {
        let server = |listen: &str, hosts: &[&str]| {
            let mut text = format!("listen = [{listen}]\n[server.radio]\ntype = \"ble\"\n");
            for (index, host) in hosts.iter().enumerate() {
                text += &format!(
                    "[[server.hosts]]\nname = \"h{index}\"\nlisten = \"{host}\"\n\
                     max_frames_per_minute = 60\nallow_remote = true\n"
                );
            }
            parse(&server_config(&text))
        };

        // The default pair binds, its v6 socket being v6-only.
        server("\"0.0.0.0:21837\", \"[::]:21837\"", &[]).unwrap();
        // Port 0 is never shared.
        server("\"0.0.0.0:0\", \"0.0.0.0:0\"", &["0.0.0.0:0", "[::]:0"]).unwrap();
        // A specific address beside a v6-only wildcard of the other
        // family.
        server("\"[::]:21837\"", &["127.0.0.1:21837"]).unwrap();
        server("\"[::1]:21837\", \"127.0.0.1:21837\"", &[]).unwrap();

        for (listen, hosts) in [
            ("\"127.0.0.1:21837\", \"127.0.0.1:21837\"", &[][..]),
            ("\"0.0.0.0:21837\", \"127.0.0.1:21837\"", &[]),
            ("\"[::]:21837\", \"[::1]:21837\"", &[]),
            ("\"127.0.0.1:21837\"", &["127.0.0.1:21837"]),
            ("\"0.0.0.0:21837\"", &["127.0.0.1:21837"]),
            ("\"127.0.0.1:21837\"", &["[::ffff:127.0.0.1]:21837"]),
            // A host's v6 socket is dual-stack, so its wildcard claims
            // the IPv4 port too.
            ("\"127.0.0.1:21837\"", &["[::]:21837"]),
            ("\"[::]:21837\"", &["[::]:21837"]),
            ("\"127.0.0.1:21837\"", &["0.0.0.0:21838", "127.0.0.1:21838"]),
        ] {
            let error = server(listen, hosts).unwrap_err().to_string();
            assert!(error.contains("same port"), "{listen} {hosts:?}: {error}");
        }
    }

    #[test]
    fn a_client_server_is_a_host_and_a_port() {
        let client = |server: &str, extra: &str| {
            parse(&format!(
                "[identity]\nkey_file = \"k\"\n\
                 [client]\nserver = \"{server}\"\nserver_address = \"{}\"\n{extra}\
                 [client.radio]\ntype = \"ble\"\n",
                address(1)
            ))
        };
        // The SNI name is the host part, in every address form.
        for (server, name) in [
            ("bridge.example.net:21837", "bridge.example.net"),
            ("192.0.2.10:21837", "192.0.2.10"),
            ("[2001:db8::1]:21837", "2001:db8::1"),
        ] {
            let config = client(server, "").unwrap_or_else(|error| panic!("{server}: {error}"));
            let name_presented = config.client.unwrap().tls_server_name().unwrap();
            assert_eq!(name_presented.to_str(), name);
        }
        for server in [
            "2001:db8::1",
            "2001:db8::1:21837",
            "[2001:db8::1]",
            "[2001:db8::1]21837",
            "[2001:db8::1:21837",
            "[bridge.example.net]:21837",
            ":21837",
            "bridge.example.net:",
            "bridge.example.net:0",
            "bridge.example.net:65536",
            "bridge.example.net:port",
            "not a host:21837",
            "[fe80::1%eth0]:21837",
            "[fe80::1%]:21837",
        ] {
            assert!(client(server, "").is_err(), "{server}");
        }

        // A name of its own replaces the host's, and must be as usable.
        client(
            "[2001:db8::1]:21837",
            "server_name = \"bridge.example.net\"\n",
        )
        .unwrap();
        let error = client("bridge.example.net:21837", "server_name = \"\"\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("server_name"), "{error}");

        // A scoped link-local address connects, but names nothing in SNI.
        let scoped = "[fe80::1%2]:21837";
        assert!(scoped.parse::<SocketAddr>().is_ok());
        let error = client(scoped, "").unwrap_err().to_string();
        assert!(error.contains("server_name"), "{error}");
        client(scoped, "server_name = \"bridge.lan\"\n").unwrap();
    }

    #[test]
    fn channel_access_is_not_a_deployment_knob() {
        // The backoff procedure is the MAC's, and nodes sharing a
        // segment must share it; a per-deployment override would be a
        // way to be wrong locally.
        let text = server_config(
            "[server.radio]\ntype = \"ble\"\n[server.transmit]\ncca_retry_ms = 15000\n",
        );
        assert!(parse(&text).is_err());
    }

    #[test]
    fn exit_clamp_is_bounded_by_the_field_it_writes() {
        let text =
            server_config("[server.radio]\ntype = \"ble\"\n[server.limits]\nexit_clamp = 16\n");
        assert!(parse(&text).is_err());
        let text =
            server_config("[server.radio]\ntype = \"ble\"\n[server.limits]\nexit_clamp = 15\n");
        assert!(parse(&text).is_ok());
        // Zero is a setting, not an omission: it stops bridged floods at
        // the far side rather than leaving them unclamped.
        let text =
            server_config("[server.radio]\ntype = \"ble\"\n[server.limits]\nexit_clamp = 0\n");
        let config = parse(&text).unwrap();
        assert_eq!(config.server.unwrap().limits.exit_clamp, Some(0));
    }

    #[test]
    fn a_client_needs_a_radio_and_a_port() {
        let client = |server: &str, radio: &str| {
            format!(
                "[identity]\nkey_file = \"/etc/umsh-bridge/identity.key\"\n\
                 [client]\nserver = \"{server}\"\nserver_address = \"{}\"\n{radio}",
                address(1)
            )
        };
        assert!(
            parse(&client(
                "bridge.example.net:21837",
                "[client.radio]\ntype = \"ble\"\n"
            ))
            .is_ok()
        );
        assert!(
            parse(&client(
                "bridge.example.net",
                "[client.radio]\ntype = \"ble\"\n"
            ))
            .is_err()
        );
        assert!(parse(&client("bridge.example.net:21837", "")).is_err());
    }

    #[test]
    fn region_and_signal_policy_belong_to_the_device() {
        // A repeater's region matching and signal thresholds are device
        // properties, set with `umshctl repeater`. Accepting them here
        // would promise filtering the bridge cannot do.
        for table in [
            "[server.limits]\nregions = [\"SJC\"]\n",
            "[server.limits]\nmin_rssi = -110\n",
            "[server.limits]\nmin_snr = -7.5\n",
        ] {
            let text = server_config(&format!("[server.radio]\ntype = \"ble\"\n{table}"));
            assert!(parse(&text).is_err(), "{table}");
        }
    }

    fn client_config(extra: &str) -> String {
        format!(
            "[identity]\nkey_file = \"k\"\n\
             [client]\nserver = \"h:21837\"\nserver_address = \"{}\"\n{extra}",
            address(1)
        )
    }

    #[test]
    fn a_lan_takes_the_bearers_defaults_and_a_bare_group_its_port() {
        let server = parse(&server_config("[server.lan]\n"))
            .unwrap()
            .server
            .unwrap();
        let lan = server.lan.unwrap();
        assert_eq!(
            lan.group(),
            SocketAddrV4::new(
                umsh_lan_bearer::DEFAULT_GROUP.into(),
                umsh_lan_bearer::DEFAULT_PORT
            )
        );
        assert_eq!(
            lan.max_frames_per_minute(),
            u32::from(umsh_ulcp::lan::DEFAULT_INGRESS_LIMIT)
        );

        let server = parse(&server_config("[server.lan]\ngroup = \"192.168.1.20\"\n"))
            .unwrap()
            .server
            .unwrap();
        assert_eq!(
            server.lan.unwrap().group().port(),
            umsh_lan_bearer::DEFAULT_PORT
        );
        assert!(parse(&server_config("[server.lan]\ngroup = \"0.0.0.0\"\n")).is_err());
        assert!(parse(&server_config("[server.lan]\nmax_frames_per_minute = 0\n")).is_err());
    }

    #[test]
    fn a_lan_is_an_interface_the_server_can_name() {
        let text = server_config(&format!(
            "[server.lan]\nallow_to = [\"far\"]\n\
             [[server.clients]]\nname = \"far\"\naddress = \"{}\"\nallow_to = [\"lan\"]\n",
            address(2)
        ));
        let server = parse(&text).unwrap().server.unwrap();
        assert_eq!(server.interface_names(), ["lan", "far"]);

        let reserved = server_config(&format!(
            "[server.lan]\n[[server.clients]]\nname = \"lan\"\naddress = \"{}\"\n",
            address(2)
        ));
        assert!(parse(&reserved).is_err());
        let dangling = server_config(&format!(
            "[server.radio]\ntype = \"ble\"\n\
             [[server.clients]]\nname = \"far\"\naddress = \"{}\"\nallow_to = [\"lan\"]\n",
            address(2)
        ));
        assert!(parse(&dangling).is_err());
    }

    #[test]
    fn a_client_may_front_a_lan_instead_of_a_radio_but_not_police_it() {
        parse(&client_config("[client.lan]\n")).unwrap();
        parse(&client_config(
            "[client.radio]\ntype = \"ble\"\n[client.lan]\ngroup = \"239.1.2.3:7000\"\n",
        ))
        .unwrap();
        assert!(parse(&client_config("")).is_err());
        assert!(parse(&client_config("[client.lan]\nmax_frames_per_minute = 60\n")).is_err());
        assert!(parse(&client_config("[client.lan]\nallow_to = []\n")).is_err());
    }
}
