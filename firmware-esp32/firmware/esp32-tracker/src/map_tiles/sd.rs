//! A read-only MicroSD card in SPI mode, on the bus it shares with the
//! panel and the radio.
//!
//! The card holds the bus only for one command, or for one 512-byte block:
//! chip select low, the command, its response, the data, chip select high,
//! then one byte clocked with every chip select high so the card lets go of
//! MISO before another device is selected. Between blocks the bus is
//! released and the task yields, so a tile read never holds off a panel
//! stripe or a radio frame for more than one block.
//!
//! Nothing here writes to the card.

use core::sync::atomic::{AtomicU32, Ordering};

use embassy_embedded_hal::SetConfig;
use embassy_time::{Duration, Instant, Timer};
use embedded_hal_async::spi::SpiBus;
use esp_hal::Async;
use esp_hal::gpio::Output;
use esp_hal::spi::Mode;
use esp_hal::spi::master::Config as SpiConfig;
use esp_hal::spi::master::SpiDma;
use esp_hal::time::Rate;

/// The bus every device on it shares.
type Bus = SpiDma<'static, Async>;

/// Bytes in a block.
pub const BLOCK: usize = 512;

/// The clock while the card is identified, as the SD spec requires.
const IDENTIFY_KHZ: u32 = 400;
/// How long the card may take to leave its idle state after ACMD41.
const READY_WITHIN: Duration = Duration::from_millis(1000);
/// How long a read may wait for its data token.
const TOKEN_WITHIN: Duration = Duration::from_millis(100);
/// Transfers shorter than this go out by the CPU, not DMA: all of them,
/// a block and its CRC included. A DMA transfer awaits its interrupt, and
/// whatever runs meanwhile would keep the bus from the panel and the radio
/// for as long as it takes.
const DMA_MIN: usize = 1024;
/// The most bytes clocked out of a card to settle it: a whole block, its
/// token and its CRC, and a margin.
const DRAIN_MAX: usize = 600;
/// How long a read spins for its data token before it yields between
/// polls. Cards answer well inside this almost always.
const SPIN: Duration = Duration::from_micros(500);

/// Why the card did not answer as it should.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SdError {
    /// No response, or none in time: no card, or one that went away.
    Timeout,
    /// A command's response flagged an error.
    Response(u8),
    /// A read returned an error token instead of data.
    Token(u8),
    /// The data's CRC did not match.
    Crc,
    /// The card is not one this driver reads (an MMC, or a version 1 card
    /// that refused the voltage check in an unexpected way).
    Unsupported,
    /// The SPI bus failed.
    Bus,
    /// A write was asked of a read-only card.
    ReadOnly,
}

impl core::fmt::Display for SdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for SdError {}

impl embedded_io_async::Error for SdError {
    fn kind(&self) -> embedded_io_async::ErrorKind {
        match self {
            SdError::Timeout => embedded_io_async::ErrorKind::TimedOut,
            SdError::ReadOnly => embedded_io_async::ErrorKind::PermissionDenied,
            SdError::Unsupported => embedded_io_async::ErrorKind::Unsupported,
            _ => embedded_io_async::ErrorKind::Other,
        }
    }
}

static MAX_HOLD_US: AtomicU32 = AtomicU32::new(0);
static BLOCKS: AtomicU32 = AtomicU32::new(0);
static CRC_ERRORS: AtomicU32 = AtomicU32::new(0);
/// Reads in a row that got no answer, or a wrong one: a card pulled out
/// fails every read after.
static FAILING: AtomicU32 = AtomicU32::new(0);

/// Reads in a row that failed, other than by CRC.
pub fn failing() -> u32 {
    FAILING.load(Ordering::Relaxed)
}

/// Bus statistics for the debug log, since the device started.
pub fn stats() -> Stats {
    Stats {
        max_hold_us: MAX_HOLD_US.load(Ordering::Relaxed),
        blocks: BLOCKS.load(Ordering::Relaxed),
        crc_errors: CRC_ERRORS.load(Ordering::Relaxed),
    }
}

/// Bus statistics for the debug log.
#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    /// The longest the bus was held for one command or block, in µs.
    pub max_hold_us: u32,
    /// Blocks read.
    pub blocks: u32,
    /// Blocks whose CRC failed.
    pub crc_errors: u32,
}

/// The card, once [`Sd::init`] has found it.
pub struct Sd {
    bus: &'static crate::board::SpiBus,
    cs: Output<'static>,
    /// SDHC and SDXC address blocks; SDSC addresses bytes.
    blocks_addressed: bool,
    khz: u32,
    /// The lowest the clock may step down to after CRC errors.
    floor_khz: u32,
    /// A read ended early: the card may still be sending its block.
    unsettled: bool,
}

impl Sd {
    pub fn new(bus: &'static crate::board::SpiBus, cs: Output<'static>) -> Self {
        Sd {
            bus,
            cs,
            blocks_addressed: false,
            khz: IDENTIFY_KHZ,
            floor_khz: 5_000,
            unsettled: false,
        }
    }

    fn config(khz: u32) -> SpiConfig {
        SpiConfig::default()
            .with_frequency(Rate::from_khz(khz))
            .with_mode(Mode::_0)
            .with_min_async_transfer_size(DMA_MIN)
    }

    /// Identify the card and bring it to `khz`: wake it with clocks at
    /// 400 kHz, then CMD0, CMD8, ACMD41, CMD58 and CMD59 (CRC on).
    pub async fn init(&mut self, khz: u32) -> Result<(), SdError> {
        self.khz = IDENTIFY_KHZ;
        self.blocks_addressed = false;
        {
            // At least 74 clocks with every chip select high wake the card
            // into its native mode before it is first selected.
            let mut bus = self.bus.lock().await;
            bus.set_config(&Self::config(IDENTIFY_KHZ))
                .map_err(|_| SdError::Bus)?;
            self.cs.set_high();
            let mut ones = [0xFF; 10];
            SpiBus::transfer_in_place(&mut *bus, &mut ones)
                .await
                .map_err(|_| SdError::Bus)?;
        }
        // A card left partway through a block, by a read cut short or a
        // restart that kept it powered, sends the rest first.
        self.drain().await?;
        // CMD0 until idle.
        let mut idle = false;
        for _ in 0..8 {
            match self.command(0, 0, &mut []).await {
                Ok(0x01) => {
                    idle = true;
                    break;
                }
                Ok(_) | Err(SdError::Timeout) => Timer::after_millis(5).await,
                Err(e) => return Err(e),
            }
        }
        if !idle {
            return Err(SdError::Timeout);
        }
        // CMD8: 2.7–3.6 V, check pattern 0xAA. A version 1 card calls it
        // illegal; those are SDSC.
        let mut r7 = [0u8; 4];
        let v2 = match self.command(8, 0x1AA, &mut r7).await? {
            0x01 => {
                if r7[3] != 0xAA {
                    return Err(SdError::Unsupported);
                }
                true
            }
            r if r & 0x04 != 0 => false,
            r => return Err(SdError::Response(r)),
        };
        // ACMD41 until the card leaves idle, offering high capacity to a
        // version 2 card.
        let started = Instant::now();
        loop {
            let r = self.command(55, 0, &mut []).await?;
            if r & !0x01 != 0 {
                return Err(SdError::Response(r));
            }
            let r = self
                .command(41, if v2 { 0x4000_0000 } else { 0 }, &mut [])
                .await?;
            if r == 0 {
                break;
            }
            if r != 0x01 {
                return Err(SdError::Response(r));
            }
            if started.elapsed() > READY_WITHIN {
                return Err(SdError::Timeout);
            }
            Timer::after_millis(10).await;
        }
        if v2 {
            let mut ocr = [0u8; 4];
            let r = self.command(58, 0, &mut ocr).await?;
            if r != 0 {
                return Err(SdError::Response(r));
            }
            self.blocks_addressed = ocr[0] & 0x40 != 0;
        }
        if !self.blocks_addressed {
            // SDSC: fix the block length at 512.
            let r = self.command(16, BLOCK as u32, &mut []).await?;
            if r != 0 {
                return Err(SdError::Response(r));
            }
        }
        // CRC on: a bit flipped on a long shared bus is a missing tile,
        // not a wrong pixel or a corrupt directory.
        let r = self.command(59, 1, &mut []).await?;
        if r != 0 {
            return Err(SdError::Response(r));
        }
        self.khz = khz;
        self.floor_khz = self.floor_khz.min(khz);
        FAILING.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// The clock reads run at, in kHz.
    pub fn khz(&self) -> u32 {
        self.khz
    }

    /// Read block `lba` into `out`. A CRC error halves the clock, down to
    /// a floor, and is returned: the caller treats it as a missing tile.
    pub async fn read(&mut self, lba: u32, out: &mut [u8; BLOCK]) -> Result<(), SdError> {
        let arg = if self.blocks_addressed {
            lba
        } else {
            lba.checked_mul(BLOCK as u32).ok_or(SdError::Unsupported)?
        };
        // A CRC error is read once more, at the slower clock it steps to.
        let mut result = self.read_once(arg, out).await;
        if result == Err(SdError::Crc) {
            CRC_ERRORS.fetch_add(1, Ordering::Relaxed);
            self.khz = (self.khz / 2).max(self.floor_khz);
            result = self.read_once(arg, out).await;
        }
        match result {
            Ok(()) => {
                BLOCKS.fetch_add(1, Ordering::Relaxed);
                FAILING.store(0, Ordering::Relaxed);
                Ok(())
            }
            Err(SdError::Crc) => {
                CRC_ERRORS.fetch_add(1, Ordering::Relaxed);
                self.khz = (self.khz / 2).max(self.floor_khz);
                Err(SdError::Crc)
            }
            Err(e) => {
                FAILING.fetch_add(1, Ordering::Relaxed);
                self.unsettled = true;
                Err(e)
            }
        }
    }

    async fn read_once(&mut self, arg: u32, out: &mut [u8; BLOCK]) -> Result<(), SdError> {
        if self.unsettled {
            self.drain().await?;
        }
        let result = {
            let mut bus = self.bus.lock().await;
            let held = Instant::now();
            let result = self.read_locked(&mut bus, arg, out).await;
            self.cs.set_high();
            let mut one = [0xFF];
            let release = SpiBus::transfer_in_place(&mut *bus, &mut one).await;
            let held = held.elapsed().as_micros() as u32;
            MAX_HOLD_US.fetch_max(held, Ordering::Relaxed);
            release.map_err(|_| SdError::Bus).and(result)
        };
        embassy_futures::yield_now().await;
        result
    }

    /// Clock the card with it selected until it has sent all it had: eight
    /// idle bytes in a row, within a block's worth. A settled card answers
    /// idle at once.
    async fn drain(&mut self) -> Result<(), SdError> {
        let mut bus = self.bus.lock().await;
        let held = Instant::now();
        let result = async {
            bus.set_config(&Self::config(self.khz))
                .map_err(|_| SdError::Bus)?;
            self.cs.set_low();
            let mut idle = 0;
            for _ in 0..DRAIN_MAX {
                let mut b = [0xFF];
                SpiBus::transfer_in_place(&mut *bus, &mut b)
                    .await
                    .map_err(|_| SdError::Bus)?;
                idle = if b[0] == 0xFF { idle + 1 } else { 0 };
                if idle == 8 {
                    return Ok(());
                }
            }
            Err(SdError::Timeout)
        }
        .await;
        self.cs.set_high();
        let mut one = [0xFF];
        let release = SpiBus::transfer_in_place(&mut *bus, &mut one).await;
        MAX_HOLD_US.fetch_max(held.elapsed().as_micros() as u32, Ordering::Relaxed);
        drop(bus);
        release.map_err(|_| SdError::Bus)?;
        if result.is_ok() {
            self.unsettled = false;
        }
        result
    }

    async fn read_locked(
        &mut self,
        bus: &mut Bus,
        arg: u32,
        out: &mut [u8; BLOCK],
    ) -> Result<(), SdError> {
        bus.set_config(&Self::config(self.khz))
            .map_err(|_| SdError::Bus)?;
        self.cs.set_low();
        let r = send(bus, 17, arg).await?;
        if r != 0 {
            return Err(SdError::Response(r));
        }
        let started = Instant::now();
        loop {
            let mut b = [0xFF];
            SpiBus::transfer_in_place(&mut *bus, &mut b)
                .await
                .map_err(|_| SdError::Bus)?;
            match b[0] {
                0xFE => break,
                0xFF => {
                    let waited = started.elapsed();
                    if waited > TOKEN_WITHIN {
                        return Err(SdError::Timeout);
                    }
                    if waited > SPIN {
                        embassy_futures::yield_now().await;
                    }
                }
                t => return Err(SdError::Token(t)),
            }
        }
        out.fill(0xFF);
        SpiBus::transfer_in_place(&mut *bus, out)
            .await
            .map_err(|_| SdError::Bus)?;
        let mut crc = [0xFF; 2];
        SpiBus::transfer_in_place(&mut *bus, &mut crc)
            .await
            .map_err(|_| SdError::Bus)?;
        if u16::from_be_bytes(crc) != crc16(out) {
            return Err(SdError::Crc);
        }
        Ok(())
    }

    /// One command with the bus held: its R1, and `extra` bytes after it
    /// (R3 and R7 carry four).
    async fn command(&mut self, cmd: u8, arg: u32, extra: &mut [u8]) -> Result<u8, SdError> {
        let mut bus = self.bus.lock().await;
        let held = Instant::now();
        bus.set_config(&Self::config(self.khz))
            .map_err(|_| SdError::Bus)?;
        self.cs.set_low();
        let result = async {
            let r = send(&mut bus, cmd, arg).await?;
            if !extra.is_empty() {
                extra.fill(0xFF);
                SpiBus::transfer_in_place(&mut *bus, extra)
                    .await
                    .map_err(|_| SdError::Bus)?;
            }
            Ok(r)
        }
        .await;
        self.cs.set_high();
        let mut one = [0xFF];
        let release = SpiBus::transfer_in_place(&mut *bus, &mut one).await;
        drop(bus);
        let held = held.elapsed().as_micros() as u32;
        MAX_HOLD_US.fetch_max(held, Ordering::Relaxed);
        release.map_err(|_| SdError::Bus)?;
        result
    }
}

/// Send a command with chip select already low; its R1.
async fn send(bus: &mut Bus, cmd: u8, arg: u32) -> Result<u8, SdError> {
    let a = arg.to_be_bytes();
    let mut frame = [0xFF, 0x40 | cmd, a[0], a[1], a[2], a[3], 0];
    frame[6] = crc7(&frame[1..6]) << 1 | 1;
    SpiBus::transfer_in_place(&mut *bus, &mut frame)
        .await
        .map_err(|_| SdError::Bus)?;
    // R1 comes within eight bytes; its top bit is clear.
    for _ in 0..8 {
        let mut b = [0xFF];
        SpiBus::transfer_in_place(&mut *bus, &mut b)
            .await
            .map_err(|_| SdError::Bus)?;
        if b[0] & 0x80 == 0 {
            return Ok(b[0]);
        }
    }
    Err(SdError::Timeout)
}

/// The SD command CRC: x⁷ + x³ + 1.
fn crc7(bytes: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &byte in bytes {
        for bit in (0..8).rev() {
            let feedback = ((byte >> bit) & 1) ^ (crc >> 6);
            crc = (crc << 1) & 0x7F;
            if feedback != 0 {
                crc ^= 0x09;
            }
        }
    }
    crc
}

/// The SD data CRC: CRC-16-CCITT, initial value 0.
fn crc16(bytes: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in bytes {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_crcs_match_the_spec() {
        // CMD0 and CMD8's well-known CRC bytes.
        assert_eq!(crc7(&[0x40, 0, 0, 0, 0]) << 1 | 1, 0x95);
        assert_eq!(crc7(&[0x48, 0, 0, 0x01, 0xAA]) << 1 | 1, 0x87);
    }

    #[test]
    fn data_crc_of_a_block_of_ones() {
        assert_eq!(crc16(&[0xFF; 512]), 0x7FA1);
    }
}
