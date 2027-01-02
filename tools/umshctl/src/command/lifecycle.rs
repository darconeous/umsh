//! State lifecycle and one-off device settings: `save`, `restore`,
//! `clear`, `reset`, `factory-reset`, `pin`, `ble`, `identity`, `name`,
//! and `alert`.

use anyhow::{Context, Result, bail};

use umsh::core::PublicKey;
use umsh::ulcp::{FrameLink, ReportedAlert, UlcpDevice};
use umsh::ulcp_wire::alert::AlertState;
use umsh::ulcp_wire::ids::prop;

use super::persist;
use super::values::PinArg;
use crate::App;
use crate::connection::confirm;
use crate::output::field;

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
pub enum DfuModeArg {
    #[default]
    Default,
    Serial,
    Uf2,
    Ble,
}

impl From<DfuModeArg> for umsh::ulcp_wire::DfuMode {
    fn from(mode: DfuModeArg) -> Self {
        match mode {
            DfuModeArg::Default => Self::Default,
            DfuModeArg::Serial => Self::Serial,
            DfuModeArg::Uf2 => Self::Uf2,
            DfuModeArg::Ble => Self::Ble,
        }
    }
}

pub fn confirm_dfu(interactive: bool, yes: bool, target: &str, mode: DfuModeArg) -> Result<bool> {
    let label = match mode {
        DfuModeArg::Default => "Default",
        DfuModeArg::Serial => "Serial/USB-CDC",
        DfuModeArg::Uf2 => "UF2 (File-copy)",
        DfuModeArg::Ble => "BLE",
    };
    let warning = format!(
        "{target}: enter {label} DFU. This device will stop normal operation and may remain inaccessible indefinitely. Continue only if someone is ready to complete the firmware update using the selected method. This action only enters DFU; it does not install firmware.{}",
        if matches!(mode, DfuModeArg::Ble) {
            " The updater must be within Bluetooth range."
        } else {
            ""
        }
    );
    if !interactive && !yes {
        bail!("{warning} Re-run with --yes to confirm.");
    }
    println!("{warning}");
    if yes {
        return Ok(true);
    }
    let confirmed = confirm("enter DFU mode?")?;
    if !confirmed {
        println!("canceled");
    }
    Ok(confirmed)
}

pub async fn dfu(app: &mut App, mode: DfuModeArg, yes: bool) -> Result<()> {
    let target = app
        .session
        .as_ref()
        .map(|session| session.label.as_str())
        .unwrap_or("connected device");
    if !confirm_dfu(app.interactive, yes, target, mode)? {
        return Ok(());
    }
    let result = app.device()?.enter_dfu(mode.into()).await;
    if matches!(
        result,
        Err(umsh::ulcp::UlcpError::Status(
            umsh::ulcp_wire::Status::UNIMPLEMENTED | umsh::ulcp_wire::Status::INVALID_COMMAND
        ))
    ) {
        bail!("this firmware does not support the requested DFU mode");
    }
    result.context("DFU entry could not be confirmed")?;
    println!("DFU entry confirmed; the device is leaving UMSH");
    app.detach().await;
    Ok(())
}

#[derive(Debug, clap::Subcommand)]
pub enum IdentityOp {
    /// Print the device identity public key.
    Show,
    /// Generate a device identity if none exists.
    Generate,
}

#[derive(Debug, clap::Subcommand)]
pub enum BleOp {
    /// Report the device's Bluetooth identity address.
    Address,
    /// Report how many hosts are paired with this device.
    Bonds,
    /// Open or close the pairing window.
    Pair {
        /// The window state to set.
        #[arg(value_enum, default_value_t = PairState::On)]
        state: PairState,
    },
    /// Forget every paired host, the pairing PIN, and the pairing
    /// lockout, then open a pairing window.
    Clear {
        /// Confirm the wipe. Required outside the REPL, which asks.
        #[arg(long)]
        yes: bool,
    },
}

/// Whether the pairing window should be open. The window is a state,
/// not an act—`PROP_BLE_PAIRING`—so it can be set in either
/// direction and read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PairState {
    On,
    Off,
}

#[derive(Debug, clap::Subcommand)]
pub enum AlertOp {
    /// Print the locate-alert state.
    Show,
    /// Make the radio conspicuous so it can be found.
    #[command(alias = "on", alias = "find")]
    Locate,
    /// Stop the locate alert.
    #[command(name = "none", alias = "off", alias = "stop")]
    None,
}

pub async fn save<L: FrameLink>(device: &mut UlcpDevice<L>) -> Result<()> {
    device.save().await?;
    println!("saved: live state persists across reboots");
    Ok(())
}

pub async fn restore<L: FrameLink>(device: &mut UlcpDevice<L>) -> Result<()> {
    let completion = device.restore().await?;
    println!("restored live state from the saved snapshot ({completion:?} form)");
    Ok(())
}

pub async fn clear<L: FrameLink>(device: &mut UlcpDevice<L>) -> Result<()> {
    device.clear().await?;
    println!(
        "cleared: persisted state erased; live state keeps running until reboot \
         (BLE bonds and pairing PIN are retained)"
    );
    Ok(())
}

pub async fn reset<L: FrameLink>(device: &mut UlcpDevice<L>) -> Result<()> {
    let status = device.reset().await?;
    println!("reset complete ({status:?})");
    Ok(())
}

/// Restart the device, keeping everything it has persisted.
///
/// No confirmation: unlike a factory reset this destroys nothing, and the
/// device comes back as itself. The handle is worthless afterward either
/// way, so detach for the same reason `factory_reset` does.
pub async fn reboot(app: &mut App) -> Result<()> {
    app.device()?.reboot().await?;
    println!("reboot sent; the radio is restarting and the link will drop");
    app.detach().await;
    Ok(())
}

const FACTORY_RESET_WARNING: &str = "factory-reset erases ALL mutable state—persisted provisioning, the device identity, \
     BLE bonds, and the pairing PIN—then reboots";

pub async fn factory_reset(app: &mut App, yes: bool) -> Result<()> {
    if !yes {
        if !app.interactive {
            bail!("{FACTORY_RESET_WARNING}; re-run with --yes to confirm");
        }
        println!("{FACTORY_RESET_WARNING}.");
        if !confirm("erase everything and reboot?")? {
            println!("cancelled");
            return Ok(());
        }
    }
    let device = app.device()?;
    device.factory_reset().await?;
    println!(
        "factory reset sent; the radio is erasing ALL state (provisioning, device identity, \
         BLE bonds, pairing PIN) and rebooting. The link will drop; re-pair to use it again."
    );
    // The device is rebooting, so the handle is worthless. Say so once
    // rather than letting the next command fail obscurely. Over the mesh
    // this also ends the session, which hands the borrowed radio back.
    app.detach().await;
    Ok(())
}

pub async fn pin<L: FrameLink>(device: &mut UlcpDevice<L>, value: PinArg) -> Result<()> {
    device.set_ble_pairing_pin(value.0).await?;
    match value.0 {
        Some(_) => println!("BLE pairing PIN set (persisted; applies to new pairings)"),
        None => println!("BLE pairing PIN cleared"),
    }
    Ok(())
}

const CLEAR_BONDS_WARNING: &str = "ble clear forgets every paired host, the pairing PIN, and the pairing lockout; \
     the device then opens a pairing window";

/// Read or manage the device's Bluetooth bonds.
///
/// Over Bluetooth, clearing severs this very link—the bond that
/// carried the write is one of the bonds deleted—so the handle is
/// detached afterward for the same reason `reboot` detaches. Over a
/// cable or the mesh nothing is disturbed, but detaching costs only a
/// reattach and keeps one rule instead of two.
pub async fn ble(app: &mut App, op: BleOp) -> Result<()> {
    match op {
        BleOp::Address => {
            let value = app.device()?.get_prop(prop::BLE_ADDRESS).await?;
            field(
                "address",
                super::props::format_value(prop::BLE_ADDRESS, &value),
            );
            Ok(())
        }
        BleOp::Bonds => {
            let value = app.device()?.get_prop(prop::BLE_BOND_COUNT).await?;
            let [count] = value[..] else {
                bail!("malformed PROP_BLE_BOND_COUNT");
            };
            field("paired hosts", count);
            Ok(())
        }
        BleOp::Pair { state } => {
            let open = state == PairState::On;
            app.device()?.set_ble_pairing(open).await?;
            if open {
                println!("pairing window open; pair from the other host now");
            } else {
                println!("pairing window closed");
            }
            Ok(())
        }
        BleOp::Clear { yes } => {
            if !yes {
                if !app.interactive {
                    bail!("{CLEAR_BONDS_WARNING}; re-run with --yes to confirm");
                }
                println!("{CLEAR_BONDS_WARNING}.");
                if !confirm("forget every paired host?")? {
                    println!("cancelled");
                    return Ok(());
                }
            }
            let count = app.device()?.clear_ble_bonds().await?;
            field("paired hosts", count);
            println!("bonds cleared; the device is in a pairing window");
            app.detach().await;
            Ok(())
        }
    }
}

pub async fn identity<L: FrameLink>(
    device: &mut UlcpDevice<L>,
    op: Option<IdentityOp>,
) -> Result<()> {
    match op.unwrap_or(IdentityOp::Show) {
        IdentityOp::Show => {
            let value = device.get_prop(prop::DEV_KEY).await?;
            match <[u8; 32]>::try_from(value.as_slice()) {
                Ok(key) => field("device identity", PublicKey(key)),
                Err(_) if value.is_empty() => {
                    println!("no device identity configured (run `identity generate`)");
                }
                Err(_) => bail!("malformed PROP_DEV_KEY"),
            }
            Ok(())
        }
        IdentityOp::Generate => {
            let value = device.get_prop(prop::DEV_KEY).await?;
            if let Ok(key) = <[u8; 32]>::try_from(value.as_slice()) {
                println!("device identity already exists: {}", PublicKey(key));
                println!("(identities are never regenerated in place; factory-reset discards one)");
                return Ok(());
            }
            let key = device.ensure_device_identity().await?;
            println!("generated device identity: {}", PublicKey(key));
            println!("(persisted immediately; device identities are independent of save/restore)");
            Ok(())
        }
    }
}

pub async fn name(app: &mut App, name: Option<String>) -> Result<()> {
    let no_save = app.no_save;
    let Some(name) = name else {
        let device = app.device()?;
        let current = device.device_name().await?;
        field("device name", format!("{current:?}"));
        return Ok(());
    };
    let device = app.device()?;
    device.set_device_name(&name).await?;
    println!("device name set to {name:?}");
    persist(device, no_save).await?;
    // The prompt follows the device, so it has to follow a rename.
    app.rename(name);
    Ok(())
}

/// Report or drive the locate alert (`PROP_ALERT`).
///
/// Deliberately outside the auto-save path: the alert is live behavior
/// that no snapshot carries, so there is nothing to persist.
pub async fn alert<L: FrameLink>(device: &mut UlcpDevice<L>, op: Option<AlertOp>) -> Result<()> {
    let desired = match op.unwrap_or(AlertOp::Show) {
        AlertOp::Show => {
            match device.alert().await? {
                Some(state) => field("alert", display(state)),
                None => field("alert", "unsupported (no CAP_ALERT)"),
            }
            return Ok(());
        }
        AlertOp::Locate => AlertState::Locate,
        AlertOp::None => AlertState::None,
    };
    match device.set_alert(desired).await? {
        ReportedAlert::Known(AlertState::Locate) => println!(
            "locate alert started. It stops when you send `alert none`, when someone \
             cancels it at the radio, or when the radio's own deadline expires—\
             re-send `alert locate` to keep it going."
        ),
        ReportedAlert::Known(AlertState::None) => println!("locate alert stopped"),
        ReportedAlert::Unknown(code) => println!("alert unknown ({code})"),
    }
    Ok(())
}

/// Human-readable rendering of a `PROP_ALERT` state.
fn display(state: ReportedAlert) -> String {
    match state {
        ReportedAlert::Known(AlertState::None) => "none".into(),
        ReportedAlert::Known(AlertState::Locate) => {
            "locate (the radio is making itself conspicuous)".into()
        }
        ReportedAlert::Unknown(code) => format!("unknown ({code})"),
    }
}
