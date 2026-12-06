//! `CliSession`—the driver object that owns a clone of `LocalNode<M>`,
//! a `CliIo`, and a `CliLogger`, plus the in-session state tables.
//!
//! The session holds a *clone* of `LocalNode<M>`. Other firmware components
//! hold their own clones of the same underlying node state and continue to
//! function independently.
//!
//! ## Driver pattern
//!
//! ```text
//! tokio::select! {
//!     r = host.run()  => { r?; }   // the node's data pump
//!     r = cli.run()   => { r?; }   // loops read_line + service_events
//! }
//! ```
//!
//! The pump is never cancelled while the session lasts: it is dropped only
//! when the CLI ends, and the node stops with it. The CLI talks to the node
//! through its `LocalNode` clone, and a send through it wakes the pump.
//!
//! Inside `cli.run()`:
//! ```text
//! loop {
//!     select(read_line(&mut buf), wake.wait()):
//!         Left(line)  → parse + execute (may call MAC-I/O directly)
//!         Right(wake) → service_events() only
//!     service_events() always runs after each select
//! }
//! ```

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::rc::Rc;

use indexmap::IndexMap;
use umsh_core::PublicKey;
use umsh_mac::SendOptions;
use umsh_node::{LocalNode, MacBackend, NodeError, OwnedMacCommand, Subscription};
use umsh_text::UnicastTextChatWrapper;

use crate::commands::{Command, ParseError, parse};
use crate::events::CliEvent;
use crate::io::{CliInput, CliOutput};
use crate::logger::{CliLogger, LogLevel};
use crate::settings::SessionSettings;
use crate::stats::Stats;
use umsh_sync::AsyncCondition;

/// Errors surfaced from `CliSession::run`.
///
/// `Node` flattens any `NodeError<…>` to a `String` via `format!("{:?}", e)`
/// because the underlying error is generic over the `MacBackend`'s send and
/// capacity error types and exposing it would force the CLI's error type to
/// inherit those generics. Callers can read the message but cannot react
/// programmatically to specific node-layer failure modes.
///
/// TODO: revisit this if a CLI consumer needs to branch on node errors.
/// Options include adding a second generic parameter that carries the
/// underlying `NodeError<E, C>`, or replacing the loss with a richer
/// enum that mirrors the variants we actually care about at this layer.
#[derive(Debug)]
pub enum CliError<IoErr: core::fmt::Debug> {
    Io(IoErr),
    Node(String),
}

impl<IoErr: core::fmt::Debug> From<IoErr> for CliError<IoErr> {
    fn from(e: IoErr) -> Self {
        CliError::Io(e)
    }
}

type SharedQueue<T> = Rc<RefCell<T>>;

/// Entry in the CLI peer table.
#[derive(Debug, Clone)]
pub struct PeerEntry {
    pub key: PublicKey,
    pub alias: Option<String>,
}

/// Entry in the CLI group table. Stores the raw key bytes so the `Group`
/// descriptor can be reconstructed for leave/bind operations.
#[derive(Debug, Clone)]
pub struct GroupEntry {
    pub name: String,
    pub key_bytes: [u8; 32],
}

/// Outcome returned by `execute`. Not exposed outside this module.
#[derive(Debug, PartialEq, Eq)]
enum ExecOutcome {
    Continue,
    Quit,
}

/// The CLI driver. Owns the output half of the CLI transport; the input half
/// is passed to [`CliSession::run`] so the driver can hold a long-lived read
/// future across wake events without blocking writes to `out`.
pub struct CliSession<M, OUT, LOG>
where
    M: MacBackend,
    M::SendError: core::fmt::Debug,
    M::CapacityError: core::fmt::Debug,
    OUT: CliOutput,
    LOG: CliLogger,
{
    pub(crate) node: LocalNode<M>,
    pub(crate) local_key: PublicKey,
    pub(crate) out: OUT,
    pub(crate) logger: LOG,
    pub(crate) peers: IndexMap<PublicKey, PeerEntry>,
    pub(crate) aliases: IndexMap<String, PublicKey>,
    pub(crate) groups: IndexMap<String, GroupEntry>,
    pub(crate) events: SharedQueue<VecDeque<CliEvent>>,
    pub(crate) stats: SharedQueue<Stats>,
    pub(crate) wake: Rc<AsyncCondition>,
    pub(crate) current_peer: Option<PublicKey>,
    pub(crate) settings: SessionSettings,
    /// Kept alive to prevent subscription teardown.
    _subs: Vec<Subscription>,
}

impl<M, OUT, LOG> CliSession<M, OUT, LOG>
where
    M: MacBackend,
    M::SendError: core::fmt::Debug,
    M::CapacityError: core::fmt::Debug,
    OUT: CliOutput,
    LOG: CliLogger,
{
    /// Construct a new session around a cloned `LocalNode<M>`. `local_key`
    /// is passed in because the caller already has it; no node-crate accessor
    /// for the local key is added. The session owns the `out` half of the
    /// CLI transport; the input half is supplied to [`Self::run`].
    pub fn new(node: LocalNode<M>, local_key: PublicKey, out: OUT, logger: LOG) -> Self {
        let events: SharedQueue<VecDeque<CliEvent>> = Rc::new(RefCell::new(VecDeque::new()));
        let stats: SharedQueue<Stats> = Rc::new(RefCell::new(Stats::default()));
        let wake = Rc::new(AsyncCondition::new());

        let subs = register_subscriptions(&node, events.clone(), stats.clone(), wake.clone());

        Self {
            node,
            local_key,
            out,
            logger,
            peers: IndexMap::new(),
            aliases: IndexMap::new(),
            groups: IndexMap::new(),
            events,
            stats,
            wake,
            current_peer: None,
            settings: SessionSettings::default(),
            _subs: subs,
        }
    }

    /// Resolve a `<peer-ref>` token to a `PublicKey`. Alias table first,
    /// then encoded forms (hex / base58 / base64).
    pub fn resolve_peer(&self, token: &str) -> Option<PublicKey> {
        if let Some(k) = self.aliases.get(token) {
            return Some(*k);
        }
        crate::peer_ref::try_parse_pubkey(token)
    }

    /// Pre-register a peer at startup (e.g. from `--peer` CLI args).
    /// Returns `false` if the MAC rejects the key (full peer table at the
    /// MAC layer).
    ///
    /// Also registers the peer in the MAC-layer peer table via `node.peer`
    /// so inbound frames from this peer can be validated before the user
    /// initiates any outbound traffic.
    pub async fn register_peer(&mut self, key: PublicKey, alias: Option<&str>) -> bool {
        if self.peers.contains_key(&key) {
            return true;
        }
        // Register at the MAC layer too—otherwise inbound unicast/auth
        // packets from this peer would be dropped for missing keys.
        if self.node.peer(key).await.is_err() {
            return false;
        }
        let alias = alias.map(String::from);
        if let Some(a) = &alias {
            self.aliases.insert(a.clone(), key);
        }
        self.peers.insert(key, PeerEntry { key, alias });
        true
    }

    /// Build `SendOptions` from current CLI preferences.
    fn send_opts(&self) -> SendOptions {
        SendOptions::default()
            .with_flood_hops(self.settings.flood_hops)
            .with_ack_requested(self.settings.ack_requested)
    }

    /// Drive the CLI until `/quit` or EOF.
    ///
    /// Each outer iteration arms one long-lived `read_line` future and races
    /// it against `wake` in an inner loop. The read future is only dropped
    /// when it completes—wake-driven iterations preserve it across
    /// `select!` rearms, so implementations of [`CliInput`] do not need to
    /// be cancel-safe.
    ///
    /// `input` is borrowed for the duration of each read; it's a separate
    /// parameter from `self` so the driver can continue writing to `self.out`
    /// while a read is outstanding.
    pub async fn run<IN>(&mut self, input: &mut IN) -> Result<(), CliError<OUT::Error>>
    where
        IN: CliInput<Error = OUT::Error>,
    {
        use futures::future::{Either, select};

        // Service any events that arrived before first user input
        // (e.g. from a previously started host).
        self.service_events().await?;

        let wake = self.wake.clone();
        loop {
            // Arm a single read future and keep it alive across wake events.
            let read_fut = input.read_line();
            futures::pin_mut!(read_fut);
            let owned: Option<String> = loop {
                let wait_fut = wake.wait();
                futures::pin_mut!(wait_fut);
                match select(read_fut.as_mut(), wait_fut).await {
                    Either::Left((result, _)) => match result {
                        Ok(line) => break line,
                        Err(e) => return Err(CliError::Io(e)),
                    },
                    Either::Right(((), _)) => {
                        // Wake fired; drain events without dropping read_fut.
                        self.service_events().await?;
                    }
                }
            };

            match owned {
                None => return Ok(()), // EOF
                Some(line) => match parse(&line) {
                    Err(ParseError::Empty) => {}
                    Err(e) => {
                        let msg = format_parse_error(&e);
                        self.write_err(&msg).await?;
                    }
                    Ok(cmd) => match self.execute(cmd).await? {
                        ExecOutcome::Continue => {}
                        ExecOutcome::Quit => return Ok(()),
                    },
                },
            }

            // Drain events queued by execute() (e.g. send receipts).
            self.service_events().await?;
        }
    }

    // ─── Event-queue drain ──────────────────────────────────────────────────

    async fn service_events(&mut self) -> Result<(), CliError<OUT::Error>> {
        loop {
            // Take one event per iteration (avoids holding RefCell across await).
            let event = self.events.borrow_mut().pop_front();
            let Some(event) = event else { break };
            self.handle_event(event).await?;
        }
        Ok(())
    }

    async fn handle_event(&mut self, event: CliEvent) -> Result<(), CliError<OUT::Error>> {
        match event {
            CliEvent::Received {
                from,
                hops: _,
                rssi,
                snr,
                payload,
            } => {
                // Try to decode as text.
                if let [pt, rest @ ..] = payload.as_slice()
                    && *pt == umsh_core::PayloadType::TextMessage as u8
                    && let Ok(msg) = umsh_text::parse_text_message(rest)
                {
                    let alias = self.peer_alias_display(&from);
                    let mut line = String::new();
                    let _ = write!(
                        &mut line,
                        "<{}> {}",
                        alias,
                        msg.body_str().unwrap_or("<invalid utf-8>")
                    );
                    self.out.write_line(&line).await?;
                    if self.settings.show_hex {
                        let mut hex = String::new();
                        let _ = write!(&mut hex, "  hex:");
                        for b in payload.iter() {
                            let _ = write!(&mut hex, " {:02x}", b);
                        }
                        self.out.write_line(&hex).await?;
                    }
                    return Ok(());
                }
                // Unknown payload—show origin + hint.
                let alias = self.peer_alias_display(&from);
                let mut line = String::new();
                let _ = write!(
                    &mut line,
                    "[pkt from {} rssi={:?} snr={:?}]",
                    alias, rssi, snr
                );
                self.out.write_line(&line).await?;
            }

            CliEvent::AckReceived { peer } => {
                let alias = self.peer_alias_display(&peer);
                let mut line = String::new();
                let _ = write!(&mut line, "[ack from {}]", alias);
                self.out.write_line(&line).await?;
            }

            CliEvent::AckTimeout { peer } => {
                let alias = self.peer_alias_display(&peer);
                let mut line = String::new();
                let _ = write!(&mut line, "[ack timeout → {}]", alias);
                self.out.write_line(&line).await?;
            }

            CliEvent::NodeDiscovered { from, name } => {
                let alias = self.peer_alias_display(&from);
                let mut line = String::new();
                let _ = write!(
                    &mut line,
                    "[node discovered: {}{}]",
                    alias,
                    name.as_deref().unwrap_or(""),
                );
                self.out.write_line(&line).await?;
            }

            CliEvent::Beacon { hint, from } => {
                let mut line = String::new();
                match from {
                    Some(key) => {
                        let alias = self.peer_alias_display(&key);
                        let _ = write!(&mut line, "[beacon from {}]", alias);
                    }
                    None => {
                        // Hint-only beacon (sender didn't include the full pubkey).
                        let _ = write!(&mut line, "[beacon hint:{}]", hint);
                    }
                }
                self.out.write_line(&line).await?;
            }

            CliEvent::PfsEstablished { peer } => {
                let alias = self.peer_alias_display(&peer);
                let mut line = String::new();
                let _ = write!(&mut line, "[pfs established with {}]", alias);
                self.out.write_line(&line).await?;
            }

            CliEvent::PfsEnded { peer, reason } => {
                let alias = self.peer_alias_display(&peer);
                let mut line = String::new();
                let reason = match reason {
                    umsh_node::PfsEndReason::Expired => "expired",
                    umsh_node::PfsEndReason::EndedByPeer => "ended by peer",
                    umsh_node::PfsEndReason::Undelivered => "undelivered",
                    umsh_node::PfsEndReason::Retired => "retired session closed",
                };
                let _ = write!(&mut line, "[pfs ended with {}: {}]", alias, reason);
                self.out.write_line(&line).await?;
            }

            CliEvent::PfsFailed { peer, reason } => {
                let alias = self.peer_alias_display(&peer);
                let mut line = String::new();
                let _ = write!(
                    &mut line,
                    "[pfs failed with {}: {}]",
                    alias,
                    pfs_failure_str(reason)
                );
                self.out.write_line(&line).await?;
            }

            CliEvent::Pong { peer, rtt_ms } => {
                let alias = self.peer_alias_display(&peer);
                let mut line = String::new();
                let _ = write!(&mut line, "pong {} rtt={} ms", alias, rtt_ms);
                self.out.write_line(&line).await?;
            }

            CliEvent::PingTimeout { peer } => {
                let alias = self.peer_alias_display(&peer);
                let mut line = String::new();
                let _ = write!(&mut line, "[ping timeout: {}]", alias);
                self.out.write_line(&line).await?;
            }

            CliEvent::UnknownMacCmdIn { peer, cmd_id } => {
                let alias = self.peer_alias_display(&peer);
                let mut line = String::new();
                let _ = write!(&mut line, "[mac cmd 0x{:02x} from {}]", cmd_id, alias);
                self.out.write_line(&line).await?;
            }

            CliEvent::OutputLine { line } => {
                self.out.write_line(&line).await?;
            }

            CliEvent::RawTx { bytes } => {
                if self.settings.show_raw {
                    let mut line = String::new();
                    let _ = write!(&mut line, "tx");
                    for b in bytes.iter() {
                        let _ = write!(&mut line, " {:02x}", b);
                    }
                    self.out.write_line(&line).await?;
                }
            }

            CliEvent::RawRx { bytes } => {
                if self.settings.show_raw {
                    let mut line = String::new();
                    let _ = write!(&mut line, "rx");
                    for b in bytes.iter() {
                        let _ = write!(&mut line, " {:02x}", b);
                    }
                    self.out.write_line(&line).await?;
                }
            }

            // Outbound variants are dead in this implementation—`execute()`
            // calls MAC I/O directly and never pushes these. See the TODO in
            // `events.rs` for context on the intended future model.
            CliEvent::SendText { .. }
            | CliEvent::StartPfs { .. }
            | CliEvent::EndPfs { .. }
            | CliEvent::GroupSend { .. }
            | CliEvent::SendBeacon
            | CliEvent::SendRaw { .. } => {}
        }
        Ok(())
    }

    // ─── Command dispatcher ──────────────────────────────────────────────────

    async fn execute(&mut self, cmd: Command<'_>) -> Result<ExecOutcome, CliError<OUT::Error>> {
        match cmd {
            Command::Quit => Ok(ExecOutcome::Quit),
            Command::Help(topic) => self.cmd_help(topic).await.map(|_| ExecOutcome::Continue),
            Command::WhoAmI => self.cmd_whoami().await.map(|_| ExecOutcome::Continue),
            Command::PeerAdd { pubkey, alias } => self
                .cmd_peer_add(pubkey, alias)
                .await
                .map(|_| ExecOutcome::Continue),
            Command::PeerAlias { peer, alias } => self
                .cmd_peer_alias(peer, alias)
                .await
                .map(|_| ExecOutcome::Continue),
            Command::PeerRm { peer } => self.cmd_peer_rm(peer).await.map(|_| ExecOutcome::Continue),
            Command::Peers => self.cmd_peers().await.map(|_| ExecOutcome::Continue),
            Command::Query { peer } => self.cmd_query(peer).await.map(|_| ExecOutcome::Continue),
            Command::Set { var, val } => {
                self.cmd_set(var, val).await.map(|_| ExecOutcome::Continue)
            }
            Command::SetShow => self.cmd_set_show().await.map(|_| ExecOutcome::Continue),
            Command::Log { level } => self.cmd_log(level).await.map(|_| ExecOutcome::Continue),
            Command::Stats => self.cmd_stats().await.map(|_| ExecOutcome::Continue),
            Command::Counters => self.cmd_counters().await.map(|_| ExecOutcome::Continue),
            Command::Groups => self.cmd_groups().await.map(|_| ExecOutcome::Continue),
            Command::PfsStatus { peer } => self
                .cmd_pfs_status(peer)
                .await
                .map(|_| ExecOutcome::Continue),
            Command::Msg { peer, text } => self
                .cmd_msg(peer, text)
                .await
                .map(|_| ExecOutcome::Continue),
            Command::Text { body } => self.cmd_text(body).await.map(|_| ExecOutcome::Continue),
            Command::Me { action } => self.cmd_me(action).await.map(|_| ExecOutcome::Continue),
            Command::Ping { peer, bytes } => self
                .cmd_ping(peer, bytes)
                .await
                .map(|_| ExecOutcome::Continue),
            Command::PfsStart { peer, minutes } => self
                .cmd_pfs_start(peer, minutes)
                .await
                .map(|_| ExecOutcome::Continue),
            Command::PfsEnd { peer } => self.cmd_pfs_end(peer).await.map(|_| ExecOutcome::Continue),
            Command::Beacon => self.cmd_beacon().await.map(|_| ExecOutcome::Continue),
            Command::GroupJoin { name, key } => self
                .cmd_group_join(name, key)
                .await
                .map(|_| ExecOutcome::Continue),
            Command::GroupLeave { name } => self
                .cmd_group_leave(name)
                .await
                .map(|_| ExecOutcome::Continue),
            Command::GroupSend { name, text } => self
                .cmd_group_send(name, text)
                .await
                .map(|_| ExecOutcome::Continue),
            Command::Raw { peer, hex } => {
                self.cmd_raw(peer, hex).await.map(|_| ExecOutcome::Continue)
            }
        }
    }

    // ─── Local-state commands ────────────────────────────────────────────────

    async fn cmd_help(&mut self, topic: Option<&str>) -> Result<(), CliError<OUT::Error>> {
        if let Some(t) = topic {
            return self.cmd_help_topic(t).await;
        }
        let lines: &[&str] = &[
            "session:",
            "  /help [command]             show help, or detailed help for <command>",
            "  /quit                       exit the CLI",
            "  /whoami                     print the local public key",
            "  /log <level>                set verbosity: error|warn|info|debug|trace",
            "",
            "peers:",
            "  /peer add <pubkey> [alias]  register a peer (base58/base64/hex, 32 bytes)",
            "  /peer alias <peer> <alias>  rename a registered peer",
            "  /peer rm <peer-ref>         remove a peer",
            "  /peers                      list registered peers with full public key",
            "  /query <peer-ref>           set the current peer for bare text",
            "",
            "messaging:",
            "  /msg <peer-ref> <text>      send text to peer",
            "  <text>                      bare text goes to the current peer",
            "  /me <action>                emote (e.g. /me waves)",
            "  /raw <peer-ref> <hex>       send raw hex payload bytes",
            "",
            "diagnostics:",
            "  /ping <peer-ref> [bytes]    ping a peer (default 8 bytes of filler)",
            "  /beacon                     broadcast a beacon",
            "  /stats                      show TX/RX counters, RSSI, queue depth",
            "  /counters                   show frame-counter state (local TX + per-peer RX)",
            "",
            "pfs (perfect forward secrecy):",
            "  /pfs start <peer-ref> [min] request a PFS session (default 8 h)",
            "  /pfs end <peer-ref>         end a PFS session",
            "  /pfs status [peer-ref]      show PFS session state",
            "",
            "groups:",
            "  /group join <name> <key>    join a group (key is base58)",
            "  /group leave <name>         leave a group",
            "  /group send <name> <txt>    send multicast text",
            "  /groups                     list joined groups",
            "",
            "settings:",
            "  /set                        show current settings",
            "  /set <var> <val>            flood_hops|ack_requested|show_hex|show_raw",
        ];
        for l in lines {
            self.out.write_line(l).await?;
        }
        Ok(())
    }

    async fn cmd_help_topic(&mut self, topic: &str) -> Result<(), CliError<OUT::Error>> {
        let t = topic.trim().trim_start_matches('/');
        let detail: &[&str] = match t {
            "quit" => &["/quit—exit the CLI (EOF does the same)."],
            "help" => &[
                "/help [command]—list all commands, or show detailed help for one.",
                "  example: /help ping",
            ],
            "whoami" => &["/whoami—print the local public key as hex."],
            "log" => &[
                "/log <level>—set log verbosity.",
                "  levels: error, warn, info, debug, trace",
            ],
            "peer" => &[
                "/peer add <pubkey> [alias]—register a peer.",
                "  <pubkey> accepts base58, base64, or hex (32-byte Ed25519 key).",
                "  Also registers the peer at the MAC layer so inbound frames validate.",
                "/peer alias <peer-ref> <alias>—rename a registered peer.",
                "/peer rm <peer-ref>—remove a peer. <peer-ref> is an alias or full key.",
            ],
            "peers" => &["/peers—list registered peers: alias and full public key (hex)."],
            "query" => &[
                "/query <peer-ref>—set the current peer for bare-text sends.",
                "  After /query bob, a bare line is sent to bob as a text message.",
            ],
            "msg" => &["/msg <peer-ref> <text>—send a text message to a peer."],
            "me" => &[
                "/me <action>—send an emote to the current peer.",
                "  example: /me waves  →  sent as \"* waves\"",
            ],
            "raw" => &[
                "/raw <peer-ref> <hex>—send raw payload bytes as a unicast packet.",
                "  <hex> is an even-length hex string (no 0x prefix, no spaces).",
            ],
            "ping" => &[
                "/ping <peer-ref> [bytes]—send a No-Op that asks for an acknowledgment.",
                "  [bytes] is the filler after the command (0..=60, default 8).",
                "  Prints \"pong <peer> rtt=<ms>\" when the acknowledgment arrives.",
            ],
            "beacon" => &["/beacon—broadcast a beacon frame announcing this node."],
            "stats" => &[
                "/stats—print counters maintained by the CLI.",
                "  TX/RX packets, ACK outcomes, last RSSI/SNR, and event-queue depth.",
            ],
            "counters" => &[
                "/counters—show the local TX frame counter and each known peer's RX counter (live and persisted boundaries).",
            ],
            "pfs" => &[
                "/pfs start <peer-ref> [minutes]—request a PFS session.",
                "  [minutes] is the requested lifetime (default 240).",
                "/pfs end <peer-ref>—tear down an active PFS session.",
                "/pfs status [peer-ref]—show PFS state for one peer or all.",
            ],
            "group" | "groups" => &[
                "/group join <name> <key-b58>—bind a group by name + shared key.",
                "/group leave <name>—leave a group.",
                "/group send <name> <text>—send a multicast text message.",
                "/groups—list currently joined groups.",
            ],
            "set" => &[
                "/set—show current CLI-local settings.",
                "/set <var> <val>—change one setting (resets on exit).",
                "  flood_hops     u8 in 0..=15 (default 5)—max FHOPS_REM; a known route narrows it",
                "  ack_requested  bool (default true)—request MAC acks on unicast",
                "  show_hex       bool (default false)—also print inbound bytes as hex",
                "  show_raw       bool (default false)—log every TX/RX packet as hex",
            ],
            other => {
                let mut msg = String::new();
                let _ = write!(
                    &mut msg,
                    "no help for '{}'—try /help for the full list",
                    other
                );
                return self.write_err(&msg).await;
            }
        };
        for l in detail {
            self.out.write_line(l).await?;
        }
        Ok(())
    }

    async fn cmd_whoami(&mut self) -> Result<(), CliError<OUT::Error>> {
        let mut line = String::new();
        let _ = write!(&mut line, "local: {}", self.local_key);
        self.out.write_line(&line).await?;
        Ok(())
    }

    async fn cmd_peer_add(
        &mut self,
        pubkey: &str,
        alias: Option<&str>,
    ) -> Result<(), CliError<OUT::Error>> {
        let key = match crate::peer_ref::try_parse_pubkey(pubkey) {
            Some(k) => k,
            None => return self.write_err("invalid pubkey").await,
        };
        if self.peers.contains_key(&key) {
            return self.write_err("peer already registered").await;
        }
        // Register at MAC layer so inbound frames from this peer validate.
        if let Err(e) = self.node.peer(key).await {
            let msg = node_err_str(&e);
            return self.write_err(&msg).await;
        }
        let alias = alias.map(String::from);
        if let Some(a) = &alias {
            self.aliases.insert(a.clone(), key);
        }
        self.peers.insert(key, PeerEntry { key, alias });
        self.out.write_line("ok").await?;
        Ok(())
    }

    async fn cmd_peer_rm(&mut self, peer: &str) -> Result<(), CliError<OUT::Error>> {
        let Some(key) = self.resolve_peer(peer) else {
            return self.write_err("unknown peer").await;
        };
        let entry = match self.peers.shift_remove(&key) {
            Some(e) => e,
            None => return self.write_err("peer not in table").await,
        };
        if let Some(a) = entry.alias {
            self.aliases.shift_remove(&a);
        }
        if self.current_peer == Some(key) {
            self.current_peer = None;
        }
        self.out.write_line("ok").await?;
        Ok(())
    }

    async fn cmd_peer_alias(
        &mut self,
        peer: &str,
        new_alias: &str,
    ) -> Result<(), CliError<OUT::Error>> {
        let Some(key) = self.resolve_peer(peer) else {
            return self.write_err("unknown peer").await;
        };
        // Remove old alias from lookup table.
        if let Some(old_alias) = self.peers.get(&key).and_then(|e| e.alias.as_ref()) {
            self.aliases.shift_remove(old_alias);
        }
        self.aliases.insert(String::from(new_alias), key);
        if let Some(entry) = self.peers.get_mut(&key) {
            entry.alias = Some(String::from(new_alias));
        }
        self.out.write_line("ok").await?;
        Ok(())
    }

    async fn cmd_peers(&mut self) -> Result<(), CliError<OUT::Error>> {
        if self.peers.is_empty() {
            self.out.write_line("(no peers)").await?;
            return Ok(());
        }
        let lines: Vec<String> = self
            .peers
            .values()
            .map(|entry| format!("{:16} {}", entry.alias.as_deref().unwrap_or("-"), entry.key))
            .collect();
        for l in lines {
            self.out.write_line(&l).await?;
        }
        Ok(())
    }

    async fn cmd_query(&mut self, peer: &str) -> Result<(), CliError<OUT::Error>> {
        let Some(key) = self.resolve_peer(peer) else {
            return self.write_err("unknown peer").await;
        };
        self.current_peer = Some(key);
        self.out.write_line("ok").await?;
        Ok(())
    }

    async fn cmd_set_show(&mut self) -> Result<(), CliError<OUT::Error>> {
        let mut line = String::new();
        let _ = write!(
            &mut line,
            "flood_hops={} ack_requested={} show_hex={} show_raw={}",
            self.settings.flood_hops,
            self.settings.ack_requested,
            self.settings.show_hex,
            self.settings.show_raw,
        );
        self.out.write_line(&line).await?;
        Ok(())
    }

    async fn cmd_set(&mut self, var: &str, val: &str) -> Result<(), CliError<OUT::Error>> {
        match var {
            "flood_hops" => match val.parse::<u8>() {
                Ok(v) if v <= 15 => {
                    self.settings.flood_hops = v;
                    self.out.write_line("ok").await?;
                }
                _ => self.write_err("flood_hops must be 0..=15").await?,
            },
            "ack_requested" => match parse_bool(val) {
                Some(b) => {
                    self.settings.ack_requested = b;
                    self.out.write_line("ok").await?;
                }
                None => self.write_err("ack_requested: expected true|false").await?,
            },
            "show_hex" => match parse_bool(val) {
                Some(b) => {
                    self.settings.show_hex = b;
                    self.out.write_line("ok").await?;
                }
                None => self.write_err("show_hex: expected true|false").await?,
            },
            "show_raw" => match parse_bool(val) {
                Some(b) => {
                    self.settings.show_raw = b;
                    self.out.write_line("ok").await?;
                }
                None => self.write_err("show_raw: expected true|false").await?,
            },
            _ => {
                self.write_err("unknown setting (flood_hops / ack_requested / show_hex / show_raw)")
                    .await?
            }
        }
        Ok(())
    }

    async fn cmd_log(&mut self, level: &str) -> Result<(), CliError<OUT::Error>> {
        let lvl = match level {
            "error" => LogLevel::Error,
            "warn" => LogLevel::Warn,
            "info" => LogLevel::Info,
            "debug" => LogLevel::Debug,
            "trace" => LogLevel::Trace,
            _ => return self.write_err("level: error|warn|info|debug|trace").await,
        };
        self.logger.set_level(lvl);
        self.out.write_line("ok").await?;
        Ok(())
    }

    async fn cmd_stats(&mut self) -> Result<(), CliError<OUT::Error>> {
        let s = self.stats.borrow().clone();
        let depth = self.events.borrow().len();
        let mut line = String::new();
        let _ = write!(
            &mut line,
            "rx={} tx={} ack_ok={} ack_timeout={} beacons={} discovered={} \
             event_depth={}",
            s.packets_rx,
            s.packets_tx,
            s.acks_ok,
            s.acks_timeout,
            s.beacons_rx,
            s.nodes_discovered,
            depth,
        );
        self.out.write_line(&line).await?;
        if let Some(rssi) = s.last_rssi {
            let mut line = String::new();
            let _ = write!(&mut line, "last_rssi={} last_snr={:?}", rssi, s.last_snr);
            self.out.write_line(&line).await?;
        }
        Ok(())
    }

    async fn cmd_counters(&mut self) -> Result<(), CliError<OUT::Error>> {
        let tx = self.node.frame_counter().await.unwrap_or(0);
        let persisted = self.node.persisted_frame_counter().await.unwrap_or(0);
        let mut line = String::new();
        let _ = write!(&mut line, "local: tx={} (persisted {})", tx, persisted);
        self.out.write_line(&line).await?;

        // Collect first (callback can't await), then format with alias lookup.
        let mut entries: Vec<(PublicKey, u32, u32)> = Vec::new();
        self.node
            .for_each_peer_counter(&mut |pk, last_accepted, persisted_rx| {
                entries.push((pk, last_accepted, persisted_rx));
            })
            .await;

        for (pk, last_accepted, persisted_rx) in entries {
            let alias = self.peer_alias_display(&pk);
            let mut s = String::new();
            let _ = write!(
                &mut s,
                "{:16} rx={} (persisted {})",
                alias, last_accepted, persisted_rx
            );
            self.out.write_line(&s).await?;
        }

        Ok(())
    }

    async fn cmd_groups(&mut self) -> Result<(), CliError<OUT::Error>> {
        if self.groups.is_empty() {
            self.out.write_line("(no groups)").await?;
            return Ok(());
        }
        let lines: Vec<String> = self.groups.keys().cloned().collect();
        for l in lines {
            self.out.write_line(&l).await?;
        }
        Ok(())
    }

    // ─── Async MAC-I/O commands ──────────────────────────────────────────────

    async fn cmd_msg(&mut self, peer: &str, text: &str) -> Result<(), CliError<OUT::Error>> {
        let Some(key) = self.resolve_peer(peer) else {
            return self.write_err("unknown peer").await;
        };
        let pc = match self.node.peer(key).await {
            Ok(p) => p,
            Err(e) => return self.write_err(&node_err_str(&e)).await,
        };
        let chat = UnicastTextChatWrapper::from_peer(&pc);
        let opts = self.send_opts();
        match chat.send_text(text, &opts).await {
            Ok(_) => {
                self.stats.borrow_mut().packets_tx += 1;
                self.out.write_line("ok").await?;
            }
            Err(e) => {
                self.write_err(&format!("{:?}", e)).await?;
            }
        }
        Ok(())
    }

    async fn cmd_text(&mut self, body: &str) -> Result<(), CliError<OUT::Error>> {
        let key = match self.current_peer {
            Some(k) => k,
            None => {
                return self
                    .write_err("no current peer—use /query <peer-ref> first")
                    .await;
            }
        };
        let pc = match self.node.peer(key).await {
            Ok(p) => p,
            Err(e) => return self.write_err(&node_err_str(&e)).await,
        };
        let chat = UnicastTextChatWrapper::from_peer(&pc);
        let opts = self.send_opts();
        match chat.send_text(body, &opts).await {
            Ok(_) => {
                self.stats.borrow_mut().packets_tx += 1;
            }
            Err(e) => {
                self.write_err(&format!("{:?}", e)).await?;
            }
        }
        Ok(())
    }

    async fn cmd_me(&mut self, action: &str) -> Result<(), CliError<OUT::Error>> {
        // Send as a bare text line directed at current peer.
        self.cmd_text(&format!("* {}", action)).await
    }

    async fn cmd_ping(
        &mut self,
        peer: &str,
        bytes: Option<u16>,
    ) -> Result<(), CliError<OUT::Error>> {
        let Some(key) = self.resolve_peer(peer) else {
            return self.write_err("unknown peer").await;
        };
        let pc = match self.node.peer(key).await {
            Ok(p) => p,
            Err(e) => return self.write_err(&node_err_str(&e)).await,
        };
        let padding = bytes.unwrap_or(8).min(60) as usize;
        // A trace records the path and what each hop of it cost. A ping that
        // reports only a round-trip time says a link is bad without saying
        // where.
        let opts = self
            .send_opts()
            .with_mic_size(umsh_node::PING_MIC_SIZE)
            .with_trace();
        match pc.ping(padding, &opts).await {
            Ok(_) => {
                self.stats.borrow_mut().packets_tx += 1;
                let alias_str = self.peer_alias_display(&key);
                let mut line = String::new();
                let _ = write!(&mut line, "ping {} ({} bytes)", alias_str, padding);
                self.out.write_line(&line).await?;
            }
            Err(e) => {
                self.write_err(&node_err_str(&e)).await?;
            }
        }
        Ok(())
    }

    async fn cmd_pfs_start(
        &mut self,
        peer: &str,
        minutes: Option<u16>,
    ) -> Result<(), CliError<OUT::Error>> {
        let Some(key) = self.resolve_peer(peer) else {
            return self.write_err("unknown peer").await;
        };
        let minutes = minutes.unwrap_or(umsh_node::DEFAULT_PFS_SESSION_MINUTES);
        let opts = self.send_opts();
        match self.node.request_pfs(&key, minutes, &opts).await {
            Ok(_) => self.out.write_line("pfs request sent").await?,
            Err(e) => self.write_err(&node_err_str(&e)).await?,
        }
        Ok(())
    }

    async fn cmd_pfs_end(&mut self, peer: &str) -> Result<(), CliError<OUT::Error>> {
        let Some(key) = self.resolve_peer(peer) else {
            return self.write_err("unknown peer").await;
        };
        let opts = self.send_opts();
        match self.node.end_pfs(&key, &opts).await {
            Ok(_) => self.out.write_line("pfs ended").await?,
            Err(e) => self.write_err(&node_err_str(&e)).await?,
        }
        Ok(())
    }

    async fn cmd_pfs_status(&mut self, peer: Option<&str>) -> Result<(), CliError<OUT::Error>> {
        let targets: Vec<PublicKey> = match peer {
            Some(r) => match self.resolve_peer(r) {
                Some(k) => vec![k],
                None => return self.write_err("unknown peer").await,
            },
            None => self.peers.keys().copied().collect(),
        };
        for key in targets {
            // Compute owned values before write_line to avoid borrow conflicts.
            let result = self.node.pfs_status(&key).await;
            let alias = self.peer_alias_display(&key);
            match result {
                Ok(s) => {
                    let mut line = String::new();
                    let _ = write!(&mut line, "{}: {:?}", alias, s);
                    self.out.write_line(&line).await?;
                }
                Err(e) => {
                    let msg = node_err_str(&e);
                    self.write_err(&msg).await?;
                }
            }
        }
        Ok(())
    }

    async fn cmd_beacon(&mut self) -> Result<(), CliError<OUT::Error>> {
        // A beacon is an empty-payload broadcast. The MAC silently ignores
        // the `encrypted` / `ack_requested` flags for broadcasts, so reusing
        // `send_opts()` is fine.
        use umsh_node::Transport as _;
        let opts = self.send_opts();
        match self.node.send_all(&[], &opts).await {
            Ok(_) => {
                self.stats.borrow_mut().packets_tx += 1;
                self.out.write_line("beacon sent").await?;
            }
            Err(e) => self.write_err(&node_err_str(&e)).await?,
        }
        Ok(())
    }

    async fn cmd_group_join(
        &mut self,
        name: &str,
        key_b58: &str,
    ) -> Result<(), CliError<OUT::Error>> {
        if self.groups.contains_key(name) {
            return self.write_err("already joined").await;
        }
        // Decode the b58 group key.
        let key_bytes = match umsh_core::base58::decode(key_b58.as_bytes()) {
            Ok(bytes) => bytes,
            Err(_) => {
                return self
                    .write_err("key must be a 44-character base58 group key")
                    .await;
            }
        };
        let group_key = umsh_core::GroupKey(key_bytes);
        let group = umsh_node::Group::private(group_key, name);
        match self.node.join(&group).await {
            Ok(_) => {
                let entry = GroupEntry {
                    name: String::from(name),
                    key_bytes,
                };
                self.groups.insert(String::from(name), entry);
                self.out.write_line("joined").await?;
            }
            Err(e) => self.write_err(&node_err_str(&e)).await?,
        }
        Ok(())
    }

    async fn cmd_group_leave(&mut self, name: &str) -> Result<(), CliError<OUT::Error>> {
        let key_bytes = match self.groups.shift_remove(name) {
            Some(e) => e.key_bytes,
            None => return self.write_err("not joined to that group").await,
        };
        let group_key = umsh_core::GroupKey(key_bytes);
        let group = umsh_node::Group::private(group_key, name);
        let _ = self.node.leave(&group).await;
        self.out.write_line("left").await?;
        Ok(())
    }

    async fn cmd_group_send(&mut self, name: &str, text: &str) -> Result<(), CliError<OUT::Error>> {
        let key_bytes = match self.groups.get(name) {
            Some(e) => e.key_bytes,
            None => return self.write_err("not joined to that group").await,
        };
        let group_key = umsh_core::GroupKey(key_bytes);
        let group = umsh_node::Group::private(group_key, name);
        let bound = match self.node.bound_group(&group) {
            Some(b) => b,
            None => return self.write_err("group no longer active").await,
        };
        let wrapper = umsh_text::MulticastTextChatWrapper::new(bound);
        let opts = self.send_opts();
        match wrapper.send_text(text, &opts).await {
            Ok(_) => {
                self.stats.borrow_mut().packets_tx += 1;
                self.out.write_line("ok").await?;
            }
            Err(e) => self.write_err(&format!("{:?}", e)).await?,
        }
        Ok(())
    }

    async fn cmd_raw(&mut self, peer: &str, hex: &str) -> Result<(), CliError<OUT::Error>> {
        let Some(key) = self.resolve_peer(peer) else {
            return self.write_err("unknown peer").await;
        };
        let mut bytes: Vec<u8> = Vec::new();
        let hex = hex.trim_start_matches("0x");
        if !hex.len().is_multiple_of(2) {
            return self.write_err("hex must have even length").await;
        }
        for chunk in hex.as_bytes().chunks(2) {
            let hi = hex_nib(chunk[0]);
            let lo = hex_nib(chunk[1]);
            match (hi, lo) {
                (Some(h), Some(l)) => bytes.push((h << 4) | l),
                _ => return self.write_err("invalid hex digit").await,
            }
        }
        let pc = match self.node.peer(key).await {
            Ok(p) => p,
            Err(e) => return self.write_err(&node_err_str(&e)).await,
        };
        let opts = self.send_opts();
        match pc.send(&bytes, &opts).await {
            Ok(_) => {
                self.stats.borrow_mut().packets_tx += 1;
                if self.settings.show_hex {
                    let mut line = String::new();
                    let _ = write!(&mut line, "sent {} bytes:", bytes.len());
                    for b in bytes.iter() {
                        let _ = write!(&mut line, " {:02x}", b);
                    }
                    self.out.write_line(&line).await?;
                } else {
                    self.out.write_line("ok").await?;
                }
            }
            Err(e) => self.write_err(&node_err_str(&e)).await?,
        }
        Ok(())
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    async fn write_err(&mut self, msg: &str) -> Result<(), CliError<OUT::Error>> {
        let mut line = String::new();
        let _ = write!(&mut line, "error: {}", msg);
        self.out.write_line(&line).await?;
        Ok(())
    }

    fn peer_alias_display(&self, key: &PublicKey) -> String {
        if let Some(entry) = self.peers.get(key)
            && let Some(a) = &entry.alias
        {
            return String::from(a.as_str());
        }
        // Fall back to the spec's star-truncated base58 hint rendering.
        let mut s = String::new();
        let _ = write!(&mut s, "{}", key.hint());
        s
    }
}

// ─── Subscription wiring (free function to avoid borrow conflicts) ────────────

fn push_event(
    events: &SharedQueue<VecDeque<CliEvent>>,
    wake: &Rc<AsyncCondition>,
    event: CliEvent,
) {
    events.borrow_mut().push_back(event);
    wake.trigger();
}

fn register_subscriptions<M>(
    node: &LocalNode<M>,
    events: SharedQueue<VecDeque<CliEvent>>,
    stats: SharedQueue<Stats>,
    wake: Rc<AsyncCondition>,
) -> Vec<Subscription>
where
    M: MacBackend,
{
    let mut subs: Vec<Subscription> = Vec::new();

    // on_receive—raw inbound packets
    {
        let ev = events.clone();
        let st = stats.clone();
        let wk = wake.clone();
        subs.push(node.on_receive(move |pkt| {
            let from = match pkt.from_key() {
                Some(k) => k,
                None => return false,
            };
            let rssi = pkt.rssi().unwrap_or(0);
            let snr = pkt.snr().map(|s| s.as_centibels()).unwrap_or(0);
            let hops = pkt.flood_hops().map(|fh| fh.accumulated()).unwrap_or(0);
            {
                let mut s = st.borrow_mut();
                s.packets_rx += 1;
                s.last_rssi = pkt.rssi();
                s.last_snr = pkt.snr().map(|snr| snr.as_centibels());
            }
            let bytes = pkt.wire_bytes().to_vec();
            push_event(&ev, &wk, CliEvent::RawRx { bytes });
            push_event(
                &ev,
                &wk,
                CliEvent::Received {
                    from,
                    hops,
                    rssi,
                    snr,
                    payload: pkt.payload_bytes().to_vec(),
                },
            );
            false // don't consume—let other handlers see it too
        }));
    }

    // on_transmitted—raw outbound MAC frames
    {
        let ev = events.clone();
        let wk = wake.clone();
        subs.push(node.on_transmitted(move |wire: &[u8]| {
            let bytes = wire.to_vec();
            push_event(&ev, &wk, CliEvent::RawTx { bytes });
        }));
    }

    // on_ack_received
    {
        let ev = events.clone();
        let st = stats.clone();
        let wk = wake.clone();
        subs.push(node.on_ack_received(move |peer, _token| {
            st.borrow_mut().acks_ok += 1;
            push_event(&ev, &wk, CliEvent::AckReceived { peer });
        }));
    }

    // on_ack_timeout
    {
        let ev = events.clone();
        let st = stats.clone();
        let wk = wake.clone();
        subs.push(node.on_ack_timeout(move |peer, _token| {
            st.borrow_mut().acks_timeout += 1;
            push_event(&ev, &wk, CliEvent::AckTimeout { peer });
        }));
    }

    // on_node_discovered
    {
        let ev = events.clone();
        let st = stats.clone();
        let wk = wake.clone();
        subs.push(node.on_node_discovered(move |peer, name| {
            st.borrow_mut().nodes_discovered += 1;
            push_event(
                &ev,
                &wk,
                CliEvent::NodeDiscovered {
                    from: peer,
                    name: name.map(String::from),
                },
            );
        }));
    }

    // on_beacon
    {
        let ev = events.clone();
        let st = stats.clone();
        let wk = wake.clone();
        subs.push(node.on_beacon(move |hint, key| {
            st.borrow_mut().beacons_rx += 1;
            push_event(&ev, &wk, CliEvent::Beacon { hint, from: key });
        }));
    }

    // on_pfs_established
    {
        let ev = events.clone();
        let wk = wake.clone();
        subs.push(node.on_pfs_established(move |peer| {
            push_event(&ev, &wk, CliEvent::PfsEstablished { peer });
        }));
    }

    // on_pfs_ended
    {
        let ev = events.clone();
        let wk = wake.clone();
        subs.push(node.on_pfs_ended(move |peer, reason| {
            push_event(&ev, &wk, CliEvent::PfsEnded { peer, reason });
        }));
    }

    // on_pfs_failed
    {
        let ev = events.clone();
        let wk = wake.clone();
        subs.push(node.on_pfs_failed(move |peer, reason| {
            push_event(&ev, &wk, CliEvent::PfsFailed { peer, reason });
        }));
    }

    // on_mac_command—a No-Op and both Echo commands are silently ignored
    // here. The MAC coordinator acknowledges a No-Op and answers an
    // EchoRequest on its own, and nothing in this session sends an
    // EchoRequest for an EchoResponse to answer.
    {
        let ev = events.clone();
        let wk = wake.clone();
        subs.push(node.on_mac_command(move |peer, cmd| {
            let event = match cmd {
                // The MAC answers a Route Report Request and reads a Route
                // Report itself.
                OwnedMacCommand::Noop
                | OwnedMacCommand::EchoRequest { .. }
                | OwnedMacCommand::EchoResponse { .. }
                | OwnedMacCommand::RouteReportRequest
                | OwnedMacCommand::RouteReport { .. } => {
                    return;
                }
                other => {
                    let cmd_id = mac_cmd_id(other);
                    CliEvent::UnknownMacCmdIn { peer, cmd_id }
                }
            };
            push_event(&ev, &wk, event);
        }));
    }

    // on_pong—fired by node-layer ping tracking when a ping is acknowledged.
    {
        let ev = events.clone();
        let wk = wake.clone();
        subs.push(node.on_pong(move |peer, rtt_ms| {
            push_event(&ev, &wk, CliEvent::Pong { peer, rtt_ms });
        }));
    }

    // on_ping_timeout—fired when the MAC gives up on a ping.
    {
        let ev = events.clone();
        let wk = wake.clone();
        subs.push(node.on_ping_timeout(move |peer| {
            push_event(&ev, &wk, CliEvent::PingTimeout { peer });
        }));
    }

    subs
}

fn pfs_failure_str(reason: umsh_node::PfsFailure) -> &'static str {
    use umsh_node::PfsFailure;
    match reason {
        PfsFailure::Capacity => "no ephemeral identity slot",
        PfsFailure::SessionMissing => "no matching session",
        PfsFailure::Crypto => "crypto error",
        PfsFailure::Send => "send failed",
        PfsFailure::Timeout => "no response (timed out)",
        PfsFailure::Other => "error",
    }
}

fn mac_cmd_id(cmd: &OwnedMacCommand) -> u8 {
    use umsh_node::CommandId;
    match cmd {
        OwnedMacCommand::IdentityRequest { .. } => CommandId::IdentityRequest as u8,
        OwnedMacCommand::SignalReportRequest => CommandId::SignalReportRequest as u8,
        OwnedMacCommand::SignalReportResponse { .. } => CommandId::SignalReportResponse as u8,
        OwnedMacCommand::EchoRequest { .. } => CommandId::EchoRequest as u8,
        OwnedMacCommand::EchoResponse { .. } => CommandId::EchoResponse as u8,
        OwnedMacCommand::PfsSessionRequest { .. } => CommandId::PfsSessionRequest as u8,
        OwnedMacCommand::PfsSessionResponse { .. } => CommandId::PfsSessionResponse as u8,
        OwnedMacCommand::EndPfsSession => CommandId::EndPfsSession as u8,
        OwnedMacCommand::Noop => CommandId::Noop as u8,
        OwnedMacCommand::PeerRepeatersRequest { .. } => CommandId::PeerRepeatersRequest as u8,
        OwnedMacCommand::PeerRepeatersResponse { .. } => CommandId::PeerRepeatersResponse as u8,
        OwnedMacCommand::VerifyFrame { .. } => CommandId::VerifyFrame as u8,
        OwnedMacCommand::FrameVerified { .. } => CommandId::FrameVerified as u8,
        OwnedMacCommand::RouteReportRequest => CommandId::RouteReportRequest as u8,
        OwnedMacCommand::RouteReport { .. } => CommandId::RouteReport as u8,
    }
}

fn node_err_str<M>(e: &NodeError<M>) -> String
where
    M: MacBackend,
    M::SendError: core::fmt::Debug,
    M::CapacityError: core::fmt::Debug,
{
    format!("{:?}", e)
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn format_parse_error(e: &ParseError) -> String {
    match e {
        ParseError::Empty => String::from("empty"),
        ParseError::UnknownCommand(name) => {
            let mut s = String::from("unknown command: ");
            s.push_str(name);
            s
        }
        ParseError::MissingArg(n) => {
            let mut s = String::from("missing argument: ");
            s.push_str(n);
            s
        }
        ParseError::BadNumber => String::from("bad number"),
    }
}

fn hex_nib(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
