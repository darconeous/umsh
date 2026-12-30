//! `umshctl`: the host tool for ULCP radio devices—inspection,
//! device identity, persistence, pairing, radio configuration, and
//! packet capture.
//!
//! Every attach is administrative, with the non-resetting full-protocol
//! handshake, so pointing this tool at an autonomously operating board
//! never disturbs its configuration: only the command explicitly given
//! changes anything.
//!
//! With no command it opens a shell—one attach, many commands—which
//! is worth a great deal over BLE, where each fresh attach costs a
//! discovery pass plus a handshake.

#![cfg_attr(
    not(any(feature = "serial-radio", feature = "ble-radio")),
    allow(unused_variables, dead_code)
)]

mod command;
mod connection;
mod extcap;
mod lan;
mod mesh;
mod output;
mod repl;
mod routes;

use std::io::IsTerminal;

use anyhow::{Result, bail};
use clap::Parser;

use umsh::ulcp::UlcpDevice;

use command::Command;
use connection::{Discovery, Found, Prefs, Recovered, Recovery, Session, SessionLink, Target};
use output::ColorChoice;

#[derive(Debug, Parser)]
#[command(
    name = "umshctl",
    version,
    about = "Inspect, configure, and capture from ULCP radio devices",
    long_about = "\
Manages a ULCP radio device without disturbing it: attaches with the
non-resetting full-protocol handshake, so an autonomously operating
board keeps its configuration unless the command changes it.

With no command, opens an interactive shell against one attachment.
With no connection, discovers a radio over BLE: one match is used, and
several offer a numbered choice, which --pick asks for outright. A
serial port is used only when named,
because identifying one means opening it, and opening a port can reset
or DFU-trigger hardware that is not a ULCP radio at all. --tcp reaches a
radio whose port has been bridged to a socket, which carries the same
framing a wire does; there is nothing to discover, so it is always named.

A link that drops under a long-running command, a shell, or a mesh
session is reopened behind the scenes and the session carries on; the
reattach is narrated on stderr only when it takes more than a moment.
--no-reconnect fails instead. A one-shot command whose link drops fails
either way.

KEY values are 44-character base58 or 64-character hex. Secrets are
never echoed in output or traces—though shell history keeps whatever
was typed, the same as any shell.

CODE values are a short code of one to three letters or digits—an IATA
airport code (SJC) or a country or state (US, WA)—a raw 2-byte code
(0x7853), or any other text, which is hashed as a region name
(\"Rogue Valley\"). Only an all-letter short code reads back as itself.
Region codes are routing-domain tags, not RF band plans, so every
repeater in an area must agree on the same spelling."
)]
pub struct ToolArgs {
    /// Serial port to attach to.
    #[arg(
        short = 'p',
        long,
        value_name = "PORT",
        env = "UMSHCTL_PORT",
        global = true
    )]
    port: Option<String>,

    /// Attach over BLE, optionally naming the radio by name or scan id.
    ///
    /// The selector needs the `=` form (`--ble=T-Echo`); bare `--ble`
    /// discovers.
    #[arg(
        short = 'b',
        long,
        value_name = "SELECTOR",
        num_args(0..=1),
        require_equals = true,
        global = true
    )]
    ble: Option<Option<String>>,

    /// Attach to a radio served over TCP, as `HOST:PORT`.
    ///
    /// The socket carries the same framing a serial port does, so
    /// anything bridging one to a listening socket serves a radio this
    /// way:
    ///
    ///   socat TCP-LISTEN:9000,reuseaddr /dev/cu.usbmodem101,raw,echo=0,b115200
    #[arg(long, value_name = "HOST:PORT", env = "UMSHCTL_TCP", global = true)]
    tcp: Option<String>,

    /// Use a virtual radio on the LAN bearer, optionally naming its
    /// IP multicast group as `GROUP[:PORT]`.
    ///
    /// The radio runs in this process with an identity of its own, and
    /// reaches the mesh through whichever radios on the LAN have their
    /// bearer enabled. The group needs the `=` form
    /// (`--lan=239.255.134.121:15056`) and lasts for this run unless
    /// saved; bare `--lan` uses the radio's own.
    #[arg(
        long,
        value_name = "GROUP[:PORT]",
        num_args(0..=1),
        require_equals = true,
        global = true
    )]
    lan: Option<Option<String>>,

    /// Choose the radio from a numbered listing, ignoring the saved
    /// default.
    ///
    /// The listing appears on its own whenever the answer is ambiguous;
    /// this asks for it even when it is not.
    #[arg(long, global = true)]
    pick: bool,

    /// Serial bit rate.
    #[arg(long, default_value_t = 115_200, value_name = "N", global = true)]
    baud: u32,

    /// Pace a radio on a UART with XON and XOFF, permitting this many
    /// octets at a time; 0 for plain XON/XOFF, with no limit. Only for a
    /// radio whose serial port is a UART, and needed to wake one that
    /// sleeps.
    #[arg(long, value_name = "OCTETS", global = true)]
    uart_window: Option<u16>,

    /// Print every ULCP frame on stderr.
    #[arg(long, global = true)]
    trace: bool,

    /// Fail when the radio link drops instead of bringing it back.
    ///
    /// A link that drops under a long-running command, a shell, or a
    /// mesh session is otherwise reopened behind the scenes and the
    /// session carries on. Scripts that would rather see the failure
    /// turn that off here.
    #[arg(long, global = true)]
    no_reconnect: bool,

    /// Leave mutations live-only. They otherwise persist automatically
    /// via CMD_SAVE.
    #[arg(long, global = true)]
    no_save: bool,

    /// Reach a device across the mesh, using the attached radio to get
    /// there.
    ///
    /// The command-line form of the shell's `remote`: attach a radio as
    /// usual, then borrow it to open a session to KEY. With a command,
    /// that command runs over the mesh and the radio is handed back;
    /// with no command, the shell opens already talking to KEY. The
    /// device must list this tool's administrator key (`admin-key`
    /// prints it).
    #[arg(long, value_name = "KEY", global = true)]
    node: Option<command::values::KeyArg>,

    /// When to colorize output.
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto, value_name = "WHEN", global = true)]
    color: ColorChoice,

    #[command(subcommand)]
    command: Option<Command>,
}

impl ToolArgs {
    fn discovery(&self) -> Discovery {
        if self.pick {
            Discovery::Ask
        } else {
            Discovery::Auto
        }
    }
}

/// Everything a command may need beyond the device itself: the
/// attachment, the settings, and the difference between a shell and a
/// one-shot invocation.
pub struct App {
    pub session: Option<Session>,
    pub prefs: Prefs,
    /// True in the shell, where a question can be asked and a failure
    /// returns to a prompt.
    pub interactive: bool,
    pub trace: bool,
    pub no_save: bool,
    pub baud: u32,
    /// How a bare `connect` resolves a scan—`--pick` at launch keeps
    /// asking for the rest of the shell session.
    pub discovery: Discovery,
    /// The last `ble-scan` listing, so `connect <N>` can refer to it.
    pub last_scan: Vec<Found>,
    /// What a mesh session borrowed, while one is open. Present exactly
    /// when `session` reaches its device over the air.
    pub mesh: Option<mesh::MeshHome>,
    /// How a lost link is brought back, or `None` to fail instead.
    pub recovery: Option<Recovery>,
}

impl App {
    pub fn session(&mut self) -> Result<&mut Session> {
        match &mut self.session {
            Some(session) => Ok(session),
            None => bail!("not attached—try `ble-scan` or `connect`"),
        }
    }

    pub fn device(&mut self) -> Result<&mut UlcpDevice<SessionLink>> {
        Ok(&mut self.session()?.device)
    }

    /// Make sure the attached session's link is live before a command
    /// uses it.
    ///
    /// Being attached is a logical state: a link that dropped between
    /// two commands does not make the session any less the user's, so
    /// it is brought back here, underneath, before the command runs. A
    /// mesh session's link is the radio inside its driver, which keeps
    /// itself; nothing to do from here. Not attached at all is not a
    /// failure here either—the command says so in its own words.
    pub async fn ensure_attached(&mut self) -> Result<()> {
        let recovery = self.recovery.clone();
        let Some(session) = &mut self.session else {
            return Ok(());
        };
        if session.is_mesh() || !session.device.link_lost() {
            return Ok(());
        }
        let Some(policy) = recovery else {
            bail!(
                "the link to {} was lost; `connect` reattaches (or drop --no-reconnect)",
                session.label
            );
        };
        match session.recover(&policy).await? {
            Recovered::Attached => Ok(()),
            Recovered::Interrupted => bail!("reconnect interrupted"),
        }
    }

    /// Drop the attachment, returning what it was called. Dropping the
    /// link is what reverts session-scoped device state.
    ///
    /// Ending a mesh session drops its device handle first, which is what
    /// closes the link and lets the driver wind down and hand the
    /// borrowed radio back—so the caller is left attached to the local
    /// radio again rather than to nothing.
    pub async fn detach(&mut self) -> Option<String> {
        let session = self.session.take();
        let label = session.as_ref().map(|session| session.label.clone());
        if let Some(session) = session {
            session.close().await;
        }
        if let Some(home) = self.mesh.take() {
            mesh::restore_local(self, home).await;
        }
        label
    }

    pub fn rename(&mut self, label: String) {
        if let Some(session) = &mut self.session {
            session.label = label;
        }
    }

    /// An attached, non-interactive app for the Wireshark extcap
    /// interface.
    ///
    /// `interactive` is false in both its senses here: there is no
    /// prompt to return to, and nobody to answer a question.
    pub fn for_extcap(
        session: Session,
        prefs: Prefs,
        baud: u32,
        recovery: Option<Recovery>,
    ) -> Self {
        Self {
            session: Some(session),
            prefs,
            interactive: false,
            trace: false,
            no_save: true,
            baud,
            discovery: Discovery::Auto,
            last_scan: Vec::new(),
            mesh: None,
            recovery,
        }
    }

    pub async fn attach(&mut self, target: Target) -> Result<()> {
        let session = connection::connect(target, self.trace).await?;
        announce_attached(&session);
        self.session = Some(session);
        Ok(())
    }

    pub fn prompt(&self) -> String {
        match &self.session {
            Some(session) => format!("{} ({})> ", session.label, session.target.transport()),
            None => "(unattached)> ".to_string(),
        }
    }
}

fn announce_attached(session: &Session) {
    eprintln!(
        "attached: {} ({}) device={}{} boot_status={:?}",
        session.label,
        session.target.transport(),
        session.device.dev_version(),
        // `PROP_DEV_MODEL` is optional; say nothing rather than "unknown"
        // when the device does not name its hardware—and a device that
        // answers with an empty string has named it no better than one
        // that refuses the read.
        session
            .device
            .dev_model()
            .filter(|model| !model.is_empty())
            .map(|model| format!(" on {model}"))
            .unwrap_or_default(),
        session.device.boot_status(),
    );
}

/// Work out which radio to talk to, from the flags, the environment,
/// the saved default, and finally the air.
async fn resolve(args: &ToolArgs, prefs: &Prefs) -> Result<Option<Target>> {
    if args.pick
        && (args.port.is_some()
            || args.tcp.is_some()
            || args.lan.is_some()
            || matches!(args.ble, Some(Some(_))))
    {
        bail!(
            "--pick chooses a radio from a listing; --port, --tcp, --lan, and --ble=SELECTOR \
             already name one"
        );
    }
    if let Some(group) = &args.lan {
        if args.port.is_some() || args.ble.is_some() || args.tcp.is_some() {
            bail!("--lan, --tcp, --port, and --ble name different radios; give one");
        }
        let group = group.as_deref().map(parse_group).transpose()?;
        return Ok(Some(Target::Lan { group }));
    }
    if let Some(endpoint) = &args.tcp {
        if args.port.is_some() || args.ble.is_some() {
            bail!("--tcp, --port, and --ble name different radios; give one");
        }
        let (host, port) = connection::parse_endpoint(endpoint)?;
        return Ok(Some(Target::Tcp { host, port }));
    }
    if let Some(port) = &args.port {
        if args.ble.is_some() {
            bail!("--port and --ble name different radios; give one");
        }
        return Ok(Some(Target::Serial {
            port: port.clone(),
            baud: args.baud,
        }));
    }
    if let Some(Some(selector)) = &args.ble {
        return Ok(Some(Target::Ble {
            selector: selector.clone(),
            name: None,
        }));
    }
    // Bare `--ble`, or nothing at all: the tool finds the radio itself.
    let target =
        connection::discover(prefs, std::io::stdin().is_terminal(), args.discovery()).await?;
    if let Some(target) = &target {
        // A mutating one-shot must never act on a silently chosen radio.
        eprintln!("discovered: {}", target.provisional_label());
    }
    Ok(target)
}

/// An IP multicast group, or a unicast peer in its place, as `GROUP:PORT` or
/// as a bare `GROUP` on the default port.
pub fn parse_group(spec: &str) -> Result<std::net::SocketAddrV4> {
    umsh_lan_bearer::parse_group(spec).map_err(anyhow::Error::msg)
}

async fn run(args: ToolArgs) -> Result<()> {
    output::set_color(args.color.enabled());
    if let Some(window) = args.uart_window {
        connection::set_uart_window(window);
    }
    let interactive = args.command.is_none();
    let mut app = App {
        session: None,
        prefs: Prefs::load(),
        interactive,
        trace: args.trace,
        no_save: args.no_save,
        baud: args.baud,
        discovery: args.discovery(),
        last_scan: Vec::new(),
        mesh: None,
        recovery: (!args.no_reconnect).then(Recovery::default),
    };

    // Everything clap's grammar cannot express is checked before a
    // radio is opened.
    if let Some(command) = &args.command {
        command.validate()?;
        // A command a mesh session cannot carry should say so now, not
        // after a discovery pass and an attach handshake.
        if args.node.is_some()
            && let Some(refusal) = command.mesh_refusal()
        {
            bail!("{refusal}");
        }
    }
    let needs_device = args
        .command
        .as_ref()
        .is_none_or(|command| command.needs_device());
    if needs_device {
        match resolve(&args, &app.prefs).await? {
            Some(target) => {
                let session = connection::connect(target, app.trace).await?;
                // The shell says what it is talking to before its first
                // prompt; a one-shot's output is the command's own.
                if interactive {
                    announce_attached(&session);
                }
                app.session = Some(session);
            }
            // The shell can still scan and connect; a one-shot cannot.
            None if interactive => {}
            None => bail!("no ULCP radios found; name one with --port, --tcp, or --ble=SELECTOR"),
        }
    }

    // `--node` borrows the radio just attached and opens a session to
    // the named device across the mesh. With a command that is the
    // one-shot form of the shell's `remote`: run it and hand the radio
    // back, so a script gets the same session the shell would have. With
    // no command it is simply where the shell starts—the prompt opens
    // already talking to the far node.
    //
    // A one-shot spends nothing on the air before the command itself: a
    // script asking for the battery should pay for the battery and
    // nothing else. The shell greets the node by name, because a prompt
    // that says which device it is answers a question every subsequent
    // command would otherwise raise.
    if let Some(node) = args.node {
        let greeting = if interactive {
            mesh::Greeting::Named
        } else {
            mesh::Greeting::Silent
        };
        mesh::open_remote(&mut app, umsh::core::PublicKey(node.0), greeting).await?;
        let result = match args.command {
            Some(command) => command.run(&mut app).await,
            None => repl::run(&mut app).await,
        };
        app.detach().await;
        return result;
    }

    match args.command {
        Some(command) => command.run(&mut app).await,
        None => repl::run(&mut app).await,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    // Wireshark drives this binary through its own argument vocabulary,
    // which is checked before the tool's parser so the two never have to
    // agree on a shared grammar.
    //
    // Everything here is `!Send`—the node layer, the pcap tap, the
    // whole session—so the one task a mesh session spawns to hold the
    // borrowed radio needs a `LocalSet` to be spawned onto.
    let local = tokio::task::LocalSet::new();
    let result = local
        .run_until(async {
            if extcap::is_extcap_invocation() {
                extcap::run().await
            } else {
                run(ToolArgs::parse()).await
            }
        })
        .await;
    if let Err(error) = result {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use command::values::{DutyLimitArg, PinArg};

    fn parse(argv: &[&str]) -> Result<ToolArgs, clap::Error> {
        let mut args = vec!["umshctl"];
        args.extend_from_slice(argv);
        ToolArgs::try_parse_from(args)
    }

    #[test]
    fn a_group_without_a_port_takes_the_default_port() {
        let group = parse_group("239.1.2.3").unwrap();
        assert_eq!(group.port(), umsh_lan_bearer::DEFAULT_PORT);
        assert_eq!(parse_group("239.1.2.3:7000").unwrap().port(), 7000);
        assert!(parse_group("192.168.1.1").is_ok());
        assert!(parse_group("0.0.0.0").is_err());
        assert!(parse_group("239.1.2.3:0").is_err());
    }

    #[test]
    fn a_bare_invocation_has_no_command_and_no_connection() {
        let args = parse(&[]).unwrap();
        assert!(args.command.is_none());
        assert!(args.port.is_none());
        assert!(args.ble.is_none());
        assert_eq!(args.baud, 115_200);
    }

    #[test]
    fn dfu_cli_and_shell_offer_exactly_the_defined_modes() {
        use command::lifecycle::{DfuModeArg, confirm_dfu};
        for mode in ["default", "serial", "uf2", "ble"] {
            assert!(matches!(
                parse(&["dfu", mode, "--yes"]).unwrap().command,
                Some(Command::Dfu { yes: true, .. })
            ));
            let target = "abababababababababababababababababababababababababababababababab";
            assert!(parse(&["manage", target, "dfu", mode, "--yes"]).is_ok());
            assert!(repl::ReplCommandLine::try_parse_from(["dfu", mode]).is_ok());
        }
        assert!(matches!(
            parse(&["dfu"]).unwrap().command,
            Some(Command::Dfu {
                mode: DfuModeArg::Default,
                yes: false
            })
        ));
        for mode in ["4", "ota", "usb"] {
            assert!(parse(&["dfu", mode]).is_err());
        }
        let error = confirm_dfu(false, false, "remote node", DfuModeArg::Ble)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("remote node")
                && error.contains("inaccessible indefinitely")
                && error.contains("--yes")
        );
        assert!(confirm_dfu(false, true, "remote node", DfuModeArg::Ble).unwrap());
    }

    #[test]
    fn the_ble_selector_needs_the_equals_form() {
        // Bare `--ble` means "BLE, discover", and must not swallow the
        // command word that follows it.
        let bare = parse(&["--ble", "info"]).unwrap();
        assert_eq!(bare.ble, Some(None));
        assert!(matches!(bare.command, Some(Command::Info(_))));

        let named = parse(&["--ble=UMSH T-Echo", "info"]).unwrap();
        assert_eq!(named.ble, Some(Some("UMSH T-Echo".into())));
        assert!(matches!(named.command, Some(Command::Info(_))));

        // Even a selector that collides with a command word is
        // unambiguous.
        let collision = parse(&["--ble=info", "info"]).unwrap();
        assert_eq!(collision.ble, Some(Some("info".into())));
    }

    #[test]
    fn pick_asks_and_pairs_only_with_discovery() {
        assert_eq!(parse(&[]).unwrap().discovery(), Discovery::Auto);
        let picked = parse(&["--pick", "info"]).unwrap();
        assert_eq!(picked.discovery(), Discovery::Ask);
        // Bare `--ble` still discovers, so it composes; a named radio
        // does not, but that is a resolve-time check, not a grammar one.
        assert_eq!(
            parse(&["--pick", "--ble"]).unwrap().discovery(),
            Discovery::Ask
        );
    }

    #[test]
    fn bridge_port_does_not_replace_the_serial_connection_port() {
        use command::bridge::BridgeOp;
        let args = parse(&[
            "--port",
            "/dev/test",
            "--no-save",
            "bridge",
            "configure",
            "bridge.example",
            "--server-port",
            "443",
            "--server-key",
            "9GtPJFPbuevpXgvgpnLjzwJBen5K86Y3pFRfsokwTPEt",
        ])
        .unwrap();
        assert_eq!(args.port.as_deref(), Some("/dev/test"));
        assert!(args.no_save);
        assert!(matches!(
            args.command,
            Some(Command::Bridge {
                op: Some(BridgeOp::Configure {
                    bridge_port: 443,
                    ..
                })
            })
        ));
        assert!(
            parse(&[
                "bridge",
                "configure",
                "bridge.example",
                "--server-port",
                "0",
                "--server-key",
                "9GtPJFPbuevpXgvgpnLjzwJBen5K86Y3pFRfsokwTPEt"
            ])
            .is_err()
        );
    }

    #[test]
    fn connection_flags_work_before_or_after_the_command() {
        let before = parse(&["-p", "/dev/cu.usbmodem101", "info"]).unwrap();
        let after = parse(&["info", "-p", "/dev/cu.usbmodem101"]).unwrap();
        assert_eq!(before.port, after.port);
        assert_eq!(before.port.as_deref(), Some("/dev/cu.usbmodem101"));
    }

    #[test]
    fn misplaced_options_are_rejected() {
        assert!(parse(&["info", "--force"]).is_err());
        assert!(parse(&["save", "--pcap", "x.pcap"]).is_err());
        assert!(parse(&["info", "--expect-host-key=aa"]).is_err(), "bad key");
    }

    #[test]
    fn pin_takes_six_digits_or_clear() {
        let Some(Command::Pin { value }) = parse(&["pin", "042319"]).unwrap().command else {
            panic!("expected pin");
        };
        assert_eq!(value, PinArg(Some(42_319)));
        assert!(parse(&["pin", "12345"]).is_err());
        assert!(parse(&["pin"]).is_err());
    }

    #[test]
    fn duty_parses_show_and_limit_forms() {
        assert!(matches!(
            parse(&["duty"]).unwrap().command,
            Some(Command::Duty { op: None })
        ));
        let Some(Command::Duty {
            op: Some(command::duty::DutyOp::Limit { value }),
        }) = parse(&["duty", "limit", "655"]).unwrap().command
        else {
            panic!("expected duty limit");
        };
        assert_eq!(value, DutyLimitArg(655));
        assert!(matches!(
            parse(&["duty", "limit", "off"]).unwrap().command,
            Some(Command::Duty {
                op: Some(command::duty::DutyOp::Limit {
                    value: DutyLimitArg(u16::MAX)
                })
            })
        ));
        assert!(parse(&["duty", "limit"]).is_err());
        assert!(parse(&["duty", "limit", "70000"]).is_err());
        assert!(parse(&["duty", "now"]).is_err());
    }

    #[test]
    fn phy_rejects_out_of_range_modulation() {
        assert!(parse(&["phy", "sf", "7"]).is_ok());
        assert!(parse(&["phy", "sf", "13"]).is_err());
        assert!(parse(&["phy", "cr", "9"]).is_err());
        // A negative TX power is a value, not a flag.
        assert!(parse(&["phy", "power", "-9"]).is_ok());
    }

    #[test]
    fn a_receive_gain_is_a_number_or_the_default() {
        use command::phy::PhyOp;
        use command::values::RxGainArg;
        for (text, expected) in [("23", Some(23)), ("-2", Some(-2)), ("default", None)] {
            assert!(
                matches!(
                    parse(&["phy", "rx-gain", text]).unwrap().command,
                    Some(Command::Phy {
                        op: Some(PhyOp::RxGain { db: RxGainArg(db) })
                    }) if db == expected
                ),
                "{text}"
            );
        }
        assert!(parse(&["phy", "rx-gain", "128"]).is_err());
        assert!(parse(&["phy", "rx-gain"]).is_err());
    }

    #[test]
    fn repeater_gates_accept_negative_values_and_none() {
        use command::repeater::RepeaterOp;
        assert!(matches!(
            parse(&["repeater"]).unwrap().command,
            Some(Command::Repeater { op: None })
        ));
        let Some(Command::Repeater {
            op: Some(RepeaterOp::MinRssi { dbm }),
        }) = parse(&["repeater", "min-rssi", "-110"]).unwrap().command
        else {
            panic!("expected min-rssi");
        };
        assert_eq!(dbm.0, Some(-110));
        assert!(parse(&["repeater", "min-rssi", "none"]).is_ok());
        assert!(parse(&["repeater", "min-rssi", "loud"]).is_err());
        // The region table is edited entry at a time or replaced whole;
        // a bare `regions` lists it.
        assert!(parse(&["repeater", "regions"]).is_ok());
        assert!(parse(&["repeater", "regions", "add", "Rogue Valley"]).is_ok());
        assert!(parse(&["repeater", "regions", "set", "SJC,"]).is_err());
        assert!(parse(&["repeater", "regions", "SJC"]).is_err());
        assert!(parse(&["repeater", "yes"]).is_err());
        assert!(matches!(
            parse(&["repeater", "adaptive"]).unwrap().command,
            Some(Command::Repeater {
                op: Some(RepeaterOp::Adaptive)
            })
        ));
    }

    #[test]
    fn factory_reset_confirmation_is_a_flag_not_a_parse_error() {
        // Unlike the tool this replaces, refusing an unconfirmed wipe is
        // a decision made against the session—the shell asks instead.
        let Some(Command::FactoryReset { yes }) = parse(&["factory-reset"]).unwrap().command else {
            panic!("expected factory-reset");
        };
        assert!(!yes);
        let Some(Command::FactoryReset { yes }) =
            parse(&["factory-reset", "--yes"]).unwrap().command
        else {
            panic!("expected factory-reset");
        };
        assert!(yes);
    }

    #[test]
    fn a_message_is_whatever_words_follow_the_key() {
        const KEY: &str = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4";
        let Some(Command::Send(args)) = parse(&["send", KEY, "on", "my", "way"]).unwrap().command
        else {
            panic!("expected send");
        };
        assert_eq!(args.target.0, [0xC4; 32]);
        assert_eq!(args.text.join(" "), "on my way");
        assert_eq!(args.timeout, 30);
        assert!(!args.no_ack);

        // A message needs a body.
        assert!(parse(&["send", KEY]).is_err());

        // The flags stay flags, wherever they are written.
        let Some(Command::Send(args)) =
            parse(&["send", KEY, "hurry", "--timeout", "5", "--no-ack"])
                .unwrap()
                .command
        else {
            panic!("expected send");
        };
        assert_eq!(args.text.join(" "), "hurry");
        assert_eq!(args.timeout, 5);
        assert!(args.no_ack);

        // A body that begins with a dash goes after `--`, as anywhere.
        let Some(Command::Send(args)) = parse(&["send", KEY, "--", "-9 dBm?"]).unwrap().command
        else {
            panic!("expected send");
        };
        assert_eq!(args.text.join(" "), "-9 dBm?");

        let Some(Command::Listen(args)) = parse(&["listen"]).unwrap().command else {
            panic!("expected listen");
        };
        assert!(args.timeout.is_none());
        assert!(args.from.is_empty());

        // Listening for somebody this tool has never reached takes their
        // key, and takes it more than once.
        const OTHER: &str = "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7";
        let Some(Command::Listen(args)) =
            parse(&["listen", "--from", KEY, "--from", OTHER, "--timeout", "5"])
                .unwrap()
                .command
        else {
            panic!("expected listen");
        };
        assert_eq!(args.timeout, Some(5));
        assert_eq!(
            args.from.iter().map(|key| key.0).collect::<Vec<_>>(),
            [[0xC4; 32], [0xA7; 32]]
        );
    }

    #[test]
    fn routes_reads_this_tools_own_notes() {
        use command::routes_cmd::RoutesOp;
        let key = "c4".repeat(32);
        assert!(matches!(
            parse(&["routes"]).unwrap().command,
            Some(Command::Routes { op: None })
        ));
        let Some(Command::Routes {
            op: Some(RoutesOp::Show { key: shown }),
        }) = parse(&["routes", "show", &key]).unwrap().command
        else {
            panic!("expected routes show");
        };
        assert_eq!(shown.0, [0xC4; 32]);
        assert!(matches!(
            parse(&["routes", "clear"]).unwrap().command,
            Some(Command::Routes {
                op: Some(RoutesOp::Clear { key: None })
            })
        ));
        assert!(parse(&["routes", "clear", &key]).is_ok());
        assert!(parse(&["routes", "show"]).is_err(), "show names a node");
        // No radio is involved in reading a file this tool wrote.
        assert!(!parse(&["routes"]).unwrap().command.unwrap().needs_device());
    }

    #[test]
    fn commands_that_look_up_nothing_need_no_device() {
        assert!(
            !parse(&["ble-scan"])
                .unwrap()
                .command
                .unwrap()
                .needs_device()
        );
        // The old name is gone rather than aliased.
        assert!(parse(&["scan"]).is_err());
        assert!(
            !parse(&["default", "set", "id-a"])
                .unwrap()
                .command
                .unwrap()
                .needs_device()
        );
        assert!(
            parse(&["default", "set"])
                .unwrap()
                .command
                .unwrap()
                .needs_device()
        );
        assert!(parse(&["info"]).unwrap().command.unwrap().needs_device());
    }

    #[test]
    fn a_mesh_session_refuses_only_what_it_cannot_carry() {
        let refused = |argv: &[&str]| {
            parse(argv)
                .unwrap()
                .command
                .unwrap()
                .mesh_refusal()
                .is_some()
        };
        let key = "c4".repeat(32);

        // Needs the attached radio's own receiver, or the radio itself.
        assert!(refused(&["capture"]));
        assert!(refused(&["manage", &key, "info"]));
        assert!(refused(&["peer-repeaters", &key]));
        assert!(refused(&["ping", &key]));
        // Messaging and discovery make this tool a node, and the mesh
        // session has already borrowed the only radio there is.
        assert!(refused(&["send", &key, "hello"]));
        assert!(refused(&["listen"]));
        assert!(refused(&["discover"]));

        // Everything else is an ordinary property conversation, and the
        // binding carries it—including the reset-class commands and
        // the write-only pairing PIN.
        for argv in [
            vec!["info"],
            vec!["get", "battery"],
            vec!["set", "dev-name", "Repeater 3"],
            vec!["name"],
            vec!["save"],
            vec!["reset"],
            vec!["restore"],
            vec!["factory-reset", "--yes"],
            vec!["gnss"],
            vec!["advert"],
            vec!["repeater"],
            vec!["time"],
            vec!["phy"],
            vec!["duty"],
            vec!["dev-admin"],
            vec!["dev-peer"],
            vec!["alert"],
            vec!["illuminance"],
            vec!["temperatures"],
            vec!["pin", "123456"],
            vec!["admin-key"],
            vec!["i2c", "buses"],
            vec!["i2c", "read", "0", "0x55", "2", "--reg", "08"],
        ] {
            assert!(!refused(&argv), "{argv:?} should work over the mesh");
        }
    }

    #[test]
    fn the_node_flag_names_a_device_with_or_without_a_command() {
        let key = "c4".repeat(32);
        let args = parse(&["--node", &key, "info"]).unwrap();
        assert_eq!(args.node.unwrap().0, [0xC4; 32]);

        // Global, so it reads the same before or after the command.
        let args = parse(&["info", "--node", &key]).unwrap();
        assert_eq!(args.node.unwrap().0, [0xC4; 32]);

        // With no command it is where the shell starts, so the grammar
        // must accept it standing alone.
        let args = parse(&["--node", &key]).unwrap();
        assert_eq!(args.node.unwrap().0, [0xC4; 32]);
        assert!(args.command.is_none());

        assert!(parse(&["--node", "nonsense", "info"]).is_err());
    }

    #[test]
    fn ping_defaults_to_one_traced_ping() {
        const KEY: &str = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4";
        let Some(Command::Ping(args)) = parse(&["ping", KEY]).unwrap().command else {
            panic!("expected ping");
        };
        assert_eq!(args.target.0, [0xC4; 32]);
        assert_eq!(args.count, 1);
        assert_eq!(args.size, 8);
        assert!(!args.untraced);
        assert!(args.group.is_none());
        // The MAC ends a ping, so the tool names no wait of its own.
        assert_eq!(args.timeout, None);
        // Borrowing the radio is what a ping does, so it needs one.
        assert!(
            parse(&["ping", KEY])
                .unwrap()
                .command
                .unwrap()
                .needs_device()
        );
    }

    #[test]
    fn ping_flags_shape_the_frame() {
        const KEY: &str = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4";
        let Some(Command::Ping(args)) = parse(&[
            "ping",
            KEY,
            "-c",
            "5",
            "-i",
            "10",
            "-W",
            "45",
            "-s",
            "120",
            "--flood-hops",
            "3",
            "--route",
            "a1b2,9b68",
            "--group",
            "trail",
            "--mic",
            "16",
            "--region",
            "SJC",
            "--full-source",
            "--salt",
            "--untraced",
        ])
        .unwrap()
        .command
        else {
            panic!("expected ping");
        };
        assert_eq!((args.count, args.interval, args.timeout), (5, 10, Some(45)));
        assert_eq!(args.size, 120);
        assert_eq!(args.flood_hops, Some(3));
        assert_eq!(args.route.as_ref().unwrap().0.len(), 2);
        assert_eq!(args.group.as_ref().unwrap().0.name(), "trail");
        assert!(args.full_source && args.salt && args.untraced);
    }

    #[test]
    fn ping_rejects_contradictions_and_out_of_range_values() {
        const KEY: &str = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4";
        // A steered route and a forced flood ask for opposite things.
        assert!(parse(&["ping", KEY, "--flood", "--route", "a1b2"]).is_err());
        // Every ping is an acknowledged No-Op, so no flag asks for one.
        assert!(parse(&["ping", KEY, "--ack-only"]).is_err());
        // A No-Op needs no filler at all, and an echo takes the same sizes.
        assert!(parse(&["ping", KEY, "-s", "0"]).is_ok());
        assert!(parse(&["ping", KEY, "--echo", "-s", "40"]).is_ok());
        assert!(parse(&["ping", KEY, "-c", "0"]).is_err());
        assert!(parse(&["ping", KEY, "--flood-hops", "16"]).is_err());
        // `--hops` is the old spelling of the same flag, still accepted.
        assert!(parse(&["ping", KEY, "--hops", "16"]).is_err());
        assert!(parse(&["ping", KEY, "--hops", "4"]).is_ok());
        assert!(parse(&["ping", KEY, "--mic", "10"]).is_err());
    }

    #[test]
    fn the_name_command_replaces_set_name() {
        assert!(matches!(
            parse(&["name"]).unwrap().command,
            Some(Command::Name { name: None })
        ));
        let Some(Command::Name { name }) = parse(&["name", "Repeater 3"]).unwrap().command else {
            panic!("expected name");
        };
        assert_eq!(name.as_deref(), Some("Repeater 3"));
        assert!(parse(&["set-name", "x"]).is_err());
    }
}
