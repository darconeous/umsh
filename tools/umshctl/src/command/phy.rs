//! `phy`: report or set the radio's enable state and LoRa parameters.
//!
//! The PHY must be enabled before the radio can receive, forward, or
//! transmit—so an autonomous node or repeater needs `phy on`.

use anyhow::{Result, bail};

use umsh::ulcp::{FrameLink, UlcpDevice, UlcpError};
use umsh::ulcp_wire::Status;
use umsh::ulcp_wire::ids::prop;

use super::values::RxGainArg;
use super::{decode_u32, persist};
use crate::App;
use crate::output::field;

#[derive(Debug, clap::Subcommand)]
pub enum PhyOp {
    /// Print the enable state and LoRa parameters.
    Show,
    /// Enable the radio.
    On,
    /// Disable the radio.
    Off,
    /// Set the frequency in kHz.
    Freq {
        #[arg(value_name = "KHZ")]
        khz: u32,
    },
    /// Set the LoRa spreading factor.
    Sf {
        #[arg(value_parser = clap::value_parser!(u8).range(5..=12))]
        sf: u8,
    },
    /// Set the LoRa bandwidth in Hz.
    Bw {
        #[arg(value_name = "HZ")]
        hz: u32,
    },
    /// Set the LoRa coding-rate denominator (4/N).
    Cr {
        #[arg(value_parser = clap::value_parser!(u8).range(5..=8))]
        cr: u8,
    },
    /// Set the transmit power in dBm.
    Power {
        #[arg(value_name = "DBM", allow_hyphen_values = true)]
        dbm: i8,
    },
    /// Set the receive gain in dB, or return it to the device's default.
    ///
    /// The device selects its highest setting that does not exceed the
    /// value, or its lowest if they all do.
    RxGain {
        #[arg(value_name = "DB|default", allow_hyphen_values = true)]
        db: RxGainArg,
    },
    /// Let the radio sleep between short listening windows.
    DutyCycledRx {
        #[arg(value_enum)]
        state: Switch,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Switch {
    On,
    Off,
}

pub async fn run(app: &mut App, op: Option<PhyOp>) -> Result<()> {
    let no_save = app.no_save;
    let device = app.device()?;
    match op.unwrap_or(PhyOp::Show) {
        PhyOp::Show => return report(device).await,
        PhyOp::On => set_enabled(device, true).await?,
        PhyOp::Off => set_enabled(device, false).await?,
        PhyOp::Freq { khz } => {
            let echoed = device.set_prop(prop::PHY_FREQ, &khz.to_le_bytes()).await?;
            println!("phy freq {} kHz", decode_u32(&echoed).unwrap_or(khz));
        }
        PhyOp::Sf { sf } => {
            let echoed = device.set_prop(prop::PHY_LORA_SF, &[sf]).await?;
            println!("phy SF{}", echoed.first().copied().unwrap_or(sf));
        }
        PhyOp::Bw { hz } => {
            let echoed = device
                .set_prop(prop::PHY_LORA_BW, &hz.to_le_bytes())
                .await?;
            println!("phy BW {} Hz", decode_u32(&echoed).unwrap_or(hz));
        }
        PhyOp::Cr { cr } => {
            let echoed = device.set_prop(prop::PHY_LORA_CR, &[cr]).await?;
            println!("phy CR 4/{}", echoed.first().copied().unwrap_or(cr));
        }
        PhyOp::Power { dbm } => {
            let echoed = device.set_prop(prop::PHY_TX_POWER, &[dbm as u8]).await?;
            let dbm = echoed.first().copied().map_or(dbm, |byte| byte as i8);
            println!("phy TX {dbm} dBm");
        }
        PhyOp::RxGain { db } => match set_rx_gain(device, db.0).await? {
            Some(db) => println!("phy RX gain {db} dB"),
            None => println!("phy RX gain default"),
        },
        PhyOp::DutyCycledRx { state } => {
            let on = matches!(state, Switch::On);
            let echoed = device
                .set_prop(prop::PHY_DUTY_CYCLED_RX, &[on as u8])
                .await?;
            let on = echoed.first().copied().unwrap_or(on as u8) != 0;
            println!("phy duty-cycled RX {}", if on { "on" } else { "off" });
        }
    }
    persist(device, no_save).await
}

async fn set_enabled<L: FrameLink>(device: &mut UlcpDevice<L>, on: bool) -> Result<()> {
    let echoed = device.set_prop(prop::PHY_ENABLED, &[on as u8]).await?;
    let on = echoed.first().copied().unwrap_or(on as u8) != 0;
    println!("phy {}", if on { "enabled" } else { "disabled" });
    Ok(())
}

/// Ask for a receive gain, or with `None` for the device's default, and
/// return the setting it selected.
async fn set_rx_gain<L: FrameLink>(
    device: &mut UlcpDevice<L>,
    db: Option<i8>,
) -> Result<Option<i8>> {
    // An empty write is what returns the gain to the default.
    let value = db.map(|db| db as u8);
    let echoed = device.set_prop(prop::PHY_RX_GAIN, value.as_slice()).await?;
    Ok(echoed.first().map(|&byte| byte as i8).or(db))
}

/// What `phy` reports and `capture` narrates, asked for together.
const RF_KEYS: [u32; 6] = [
    prop::PHY_FREQ,
    prop::PHY_LORA_BW,
    prop::PHY_LORA_SF,
    prop::PHY_LORA_CR,
    prop::PHY_LORA_SW,
    prop::PHY_TX_POWER,
];

/// Print the current PHY enable state and LoRa parameters on one line.
pub async fn report<L: FrameLink>(device: &mut UlcpDevice<L>) -> Result<()> {
    let mut keys = vec![prop::PHY_ENABLED];
    keys.extend(RF_KEYS);
    let answers = device.read_each(&keys).await?;
    let Some((enabled, rf)) = answers.split_first() else {
        bail!("the device answered none of the PHY properties");
    };
    let enabled = match enabled {
        Ok(value) => value.first().copied().unwrap_or(0) != 0,
        Err(status) => return Err(UlcpError::Status(*status).into()),
    };
    let mut parts = vec![if enabled { "enabled" } else { "disabled" }.to_string()];
    parts.extend(rf_parts_of(rf));
    field("phy", parts.join(", "));
    Ok(())
}

/// The frequency, LoRa modulation, and transmit power, in one exchange.
pub async fn rf_parts<L: FrameLink>(device: &mut UlcpDevice<L>) -> Result<Vec<String>> {
    Ok(rf_parts_of(&device.read_each(&RF_KEYS).await?))
}

/// [`RF_KEYS`]'s answers as report fragments, each omitted when the
/// device would not report it.
fn rf_parts_of(answers: &[Result<Vec<u8>, Status>]) -> Vec<String> {
    let value = |key: u32| {
        RF_KEYS
            .iter()
            .position(|&asked| asked == key)
            .and_then(|index| answers.get(index))
            .and_then(|answer| answer.as_deref().ok())
    };
    let mut parts = Vec::new();
    if let Some(freq) = value(prop::PHY_FREQ).and_then(decode_u32) {
        parts.push(format!("{freq} kHz"));
    }
    if let Some(bw) = value(prop::PHY_LORA_BW).and_then(decode_u32) {
        parts.push(format!("BW {bw} Hz"));
    }
    if let Some(&sf) = value(prop::PHY_LORA_SF).and_then(<[u8]>::first) {
        parts.push(format!("SF{sf}"));
    }
    if let Some(&cr) = value(prop::PHY_LORA_CR).and_then(<[u8]>::first) {
        parts.push(format!("CR 4/{cr}"));
    }
    if let Some(sw) = value(prop::PHY_LORA_SW)
        .and_then(|value| <[u8; 2]>::try_from(value).ok())
        .map(u16::from_le_bytes)
    {
        parts.push(format!("sync 0x{sw:04x}"));
    }
    if let Some(&power) = value(prop::PHY_TX_POWER).and_then(<[u8]>::first) {
        parts.push(format!("TX {} dBm", power as i8));
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use umsh::ulcp::SerialFrameLink;
    use umsh_ulcp_simdev::{DutyLedger, SimulatedDevice, full_config};

    /// A simulated radio with the settings 0, 3, 23, and 26 dB, 23 the
    /// default.
    async fn simulated_radio(mut pipe: DuplexStream) {
        let duty = Box::leak(Box::new(DutyLedger::new()));
        let mut device = SimulatedDevice::new(full_config(duty, None));
        device.attach();
        let mut chunk = [0u8; 256];
        while let Ok(len @ 1..) = pipe.read(&mut chunk).await {
            device.ingest(&chunk[..len], 1_000).unwrap();
            while let Some(wire) = device.take_outbound() {
                pipe.write_all(&wire).await.unwrap();
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_receive_gain_reads_back_as_the_setting_selected() {
        let (host, pipe) = tokio::io::duplex(1024);
        let exchange = async {
            let link = SerialFrameLink::new(host);
            let mut device =
                UlcpDevice::attach_administrative(link, crate::connection::attach_config())
                    .await
                    .unwrap();
            for (asked, selected) in [
                (Some(25), 23),
                (Some(-9), 0),
                (Some(3), 3),
                (Some(127), 26),
                (None, 23),
            ] {
                assert_eq!(
                    set_rx_gain(&mut device, asked).await.unwrap(),
                    Some(selected),
                    "{asked:?}"
                );
            }
        };
        tokio::select! {
            () = simulated_radio(pipe) => panic!("the radio hung up"),
            () = exchange => {}
        }
    }
}
