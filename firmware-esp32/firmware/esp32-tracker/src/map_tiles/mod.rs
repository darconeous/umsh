//! Map tiles from the MicroSD card: MeshCore's `/tiles/{z}/{x}/{y}.png`
//! on a FAT volume, read through [`sd`] and `embedded-fatfs`, never
//! written.

pub mod sd;

use core::fmt::Write as _;

use embedded_fatfs::{DefaultTimeProvider, Dir, File, FileSystem, FsOptions, LossyOemCpConverter};
use embedded_io_async::{ErrorType, Read, Seek, SeekFrom, Write};
use umsh_map_tiles::{Missing, TileColumn, TileStore};

use embassy_sync::blocking_mutex::raw::{CriticalSectionRawMutex, NoopRawMutex};
use embassy_sync::mutex::Mutex;
use embassy_sync::signal::Signal;
use umsh_map_tiles::driver::{self, Event};
use umsh_map_tiles::{Cache, Loader, SharedTiles};

use sd::{BLOCK, Sd, SdError};

/// The card, kept apart from the filesystem so a failed mount leaves it to
/// be tried again.
pub type SharedSd = Mutex<NoopRawMutex, Sd>;

/// The card as bytes, from the start of its FAT volume: one block
/// buffered, writes refused.
pub struct Disk {
    sd: &'static SharedSd,
    /// The volume's first block on the card.
    start: u32,
    pos: u64,
    block: [u8; BLOCK],
    /// Which volume block `block` holds.
    held: Option<u32>,
}

impl Disk {
    async fn fill(&mut self, lba: u32) -> Result<(), SdError> {
        if self.held != Some(lba) {
            self.held = None;
            let at = self.start.checked_add(lba).ok_or(SdError::Unsupported)?;
            self.sd.lock().await.read(at, &mut self.block).await?;
            self.held = Some(lba);
        }
        Ok(())
    }
}

impl ErrorType for Disk {
    type Error = SdError;
}

impl Read for Disk {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, SdError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let lba = u32::try_from(self.pos / BLOCK as u64).map_err(|_| SdError::Unsupported)?;
        let at = (self.pos % BLOCK as u64) as usize;
        self.fill(lba).await?;
        let n = buf.len().min(BLOCK - at);
        buf[..n].copy_from_slice(&self.block[at..at + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for Disk {
    async fn write(&mut self, _buf: &[u8]) -> Result<usize, SdError> {
        Err(SdError::ReadOnly)
    }

    async fn flush(&mut self) -> Result<(), SdError> {
        Ok(())
    }
}

impl Seek for Disk {
    async fn seek(&mut self, to: SeekFrom) -> Result<u64, SdError> {
        self.pos = match to {
            SeekFrom::Start(p) => p,
            SeekFrom::Current(d) => self.pos.checked_add_signed(d).ok_or(SdError::Unsupported)?,
            // Nothing in a read-only walk seeks from the end.
            SeekFrom::End(_) => return Err(SdError::Unsupported),
        };
        Ok(self.pos)
    }
}

/// Why the card holds no tiles this driver can read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mount {
    /// No card answered.
    NoCard(SdError),
    /// A card with no FAT volume: exFAT, GPT, or unformatted.
    Unsupported,
}

pub type Fs = FileSystem<Disk, DefaultTimeProvider, LossyOemCpConverter>;

/// FAT partition types in an MBR.
const FAT_TYPES: [u8; 6] = [0x01, 0x04, 0x06, 0x0B, 0x0C, 0x0E];

/// Whether a block is a FAT boot sector: a jump, 512-byte sectors, and the
/// signature.
fn fat_boot(b: &[u8; BLOCK]) -> bool {
    matches!(b[0], 0xEB | 0xE9)
        && u16::from_le_bytes([b[11], b[12]]) == BLOCK as u16
        && b[510..] == [0x55, 0xAA]
        && &b[3..11] != b"EXFAT   "
}

/// Find the FAT volume on a card brought up by [`Sd::init`]: the card
/// itself when it has no partition table, else the first FAT partition.
async fn mount(sd: &'static SharedSd) -> Result<Fs, Mount> {
    let mut b = [0u8; BLOCK];
    sd.lock()
        .await
        .read(0, &mut b)
        .await
        .map_err(Mount::NoCard)?;
    if b[510..] != [0x55, 0xAA] {
        return Err(Mount::Unsupported);
    }
    let start = if fat_boot(&b) {
        0
    } else {
        let mut start = None;
        for entry in b[446..510].chunks_exact(16) {
            if FAT_TYPES.contains(&entry[4]) {
                start = Some(u32::from_le_bytes([
                    entry[8], entry[9], entry[10], entry[11],
                ]));
                break;
            }
        }
        let start = start.ok_or(Mount::Unsupported)?;
        let mut boot = [0u8; BLOCK];
        sd.lock()
            .await
            .read(start, &mut boot)
            .await
            .map_err(Mount::NoCard)?;
        if !fat_boot(&boot) {
            return Err(Mount::Unsupported);
        }
        start
    };
    let disk = Disk {
        sd,
        start,
        pos: 0,
        block: [0; BLOCK],
        held: None,
    };
    FileSystem::new(disk, FsOptions::new())
        .await
        .map_err(|_| Mount::Unsupported)
}

/// The card's tiles, mounted the first time a map asks for its levels and
/// again after a failure, the next time a map opens.
pub struct Card {
    sd: &'static SharedSd,
    fs: Option<Fs>,
}

fn missing<E>(e: embedded_fatfs::Error<E>) -> Missing {
    match e {
        embedded_fatfs::Error::NotFound => Missing::NotFound,
        embedded_fatfs::Error::Io(_) => Missing::Io,
        _ => Missing::Corrupt,
    }
}

pub struct CardColumn<'a> {
    dir: Dir<'a, Disk, DefaultTimeProvider, LossyOemCpConverter>,
}

impl Card {
    /// Mount the card if it is not: identify it, then find its volume.
    async fn mounted(&mut self) -> Option<&Fs> {
        if self.fs.is_none() {
            let started = embassy_time::Instant::now();
            if let Err(e) = self.sd.lock().await.init(SD_KHZ).await {
                crate::debug_log(format_args!("map tiles: no card ({e:?})"));
                return None;
            }
            match mount(self.sd).await {
                Ok(fs) => {
                    crate::debug_log(format_args!(
                        "map tiles: mounted {:?} in {} ms at {} kHz",
                        fs.fat_type(),
                        started.elapsed().as_millis(),
                        self.sd.lock().await.khz()
                    ));
                    self.fs = Some(fs);
                }
                Err(e) => {
                    crate::debug_log(format_args!("map tiles: {e:?}"));
                    return None;
                }
            }
        }
        self.fs.as_ref()
    }
}

impl TileStore for Card {
    type Column<'b>
        = CardColumn<'b>
    where
        Self: 'b;

    async fn zooms(&mut self) -> u32 {
        // Asked only while no levels are known: the card may have been
        // changed since, so it is identified again.
        self.fs = None;
        let Some(fs) = self.mounted().await else {
            return 0;
        };
        let Ok(tiles) = fs.root_dir().open_dir("tiles").await else {
            crate::debug_log(format_args!("map tiles: no /tiles"));
            return 0;
        };
        let mut zooms = 0u32;
        let mut entries = tiles.iter();
        while let Some(entry) = entries.next().await {
            // A listing cut short is no listing: the next showing tries again.
            let Ok(entry) = entry else {
                crate::debug_log(format_args!("map tiles: /tiles unreadable"));
                return 0;
            };
            if !entry.is_dir() {
                continue;
            }
            let name = entry.short_file_name_as_bytes();
            if let Some(z) = core::str::from_utf8(name)
                .ok()
                .and_then(umsh_map_tiles::store::zoom_of)
            {
                zooms |= 1 << z;
            }
        }
        crate::debug_log(format_args!("map tiles: levels {zooms:#010x}"));
        zooms
    }

    fn take_gone(&mut self) -> bool {
        // A few reads in a row with no answer: the card is gone, or no
        // longer the one mounted. It is mounted again when a map next opens.
        if self.fs.is_some() && sd::failing() >= GONE_AFTER {
            crate::debug_log(format_args!("map tiles: card gone"));
            self.fs = None;
            return true;
        }
        false
    }

    async fn column(&mut self, z: u8, x: u32) -> Result<CardColumn<'_>, Missing> {
        let Some(fs) = self.fs.as_ref() else {
            return Err(Missing::Io);
        };
        let mut path = heapless::String::<24>::new();
        let _ = write!(path, "tiles/{z}/{x}");
        let dir = fs.root_dir().open_dir(&path).await.map_err(missing)?;
        Ok(CardColumn { dir })
    }
}

/// An open tile, reading misses as I/O errors the decoder reports as
/// missing.
pub struct CardFile<'a>(File<'a, Disk, DefaultTimeProvider, LossyOemCpConverter>);

impl ErrorType for CardFile<'_> {
    type Error = embedded_fatfs::Error<SdError>;
}

impl Read for CardFile<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        self.0.read(buf).await
    }
}

impl<'a> TileColumn for CardColumn<'a> {
    type File<'b>
        = CardFile<'a>
    where
        Self: 'b;

    async fn open(&mut self, y: u32) -> Result<CardFile<'a>, Missing> {
        let mut name = heapless::String::<16>::new();
        let _ = write!(name, "{y}.png");
        self.dir
            .open_file(&name)
            .await
            .map(CardFile)
            .map_err(missing)
    }
}

/// Failed reads in a row after which the card is taken for gone.
const GONE_AFTER: u32 = 3;
/// The working clock for tile reads, in kHz.
const SD_KHZ: u32 = 20_000;
/// Decoded tiles kept: the six a map shows on either board, and a margin
/// for the ring around them. 128 KiB each, in PSRAM.
const SLOTS: usize = 12;
/// Rows decoded between yields to the radio and the panel.
const ROWS_PER_STEP: usize = 16;

/// A tile arrived, or the card's levels were read: the map paints again.
pub(crate) static ARRIVED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// The tiles the interface paints and the task loads, in PSRAM.
pub fn shared() -> &'static SharedTiles {
    crate::heap::in_psram(|| {
        alloc::boxed::Box::leak(alloc::boxed::Box::new(SharedTiles::new(Cache::new(SLOTS))))
    })
}

/// Keeps the tiles a map shows loaded from the card, for as long as the
/// device runs. Nothing touches the card until a map is shown.
#[embassy_executor::task]
pub async fn task(
    bus: &'static crate::board::SpiBus,
    cs: esp_hal::gpio::Output<'static>,
    tiles: &'static SharedTiles,
) {
    // The decoder's window and its scratch are far too large for internal
    // RAM, and so is the loader's state: the task keeps only a box.
    let run = crate::heap::in_psram(|| alloc::boxed::Box::pin(run(bus, cs, tiles)));
    crate::heap::InPsram(run).await
}

async fn run(
    bus: &'static crate::board::SpiBus,
    cs: esp_hal::gpio::Output<'static>,
    tiles: &'static SharedTiles,
) {
    let sd: &'static SharedSd =
        alloc::boxed::Box::leak(alloc::boxed::Box::new(Mutex::new(Sd::new(bus, cs))));
    let mut card = Card { sd, fs: None };
    let mut loader = Loader::new(umsh_ux_communicator::map::PAPER, ROWS_PER_STEP);
    let mut loaded = 0u32;
    #[cfg(feature = "debug-log")]
    let mut last = embassy_time::Instant::now();
    let _ = driver::run(tiles, &mut card, &mut loader, |event| {
        ARRIVED.signal(());
        if let Event::Tile(key) = event {
            #[cfg(feature = "debug-log")]
            {
                let view = tiles.shown();
                crate::debug_log(format_args!(
                    "tile {}/{}/{} +{} ms, view z{:?}",
                    key.z,
                    key.x,
                    key.y,
                    last.elapsed().as_millis(),
                    view.map(|v| v.z)
                ));
            }
            let _ = key;
            #[cfg(feature = "debug-log")]
            {
                last = embassy_time::Instant::now();
            }
            loaded += 1;
            if loaded % 12 == 0 {
                let disk = sd::stats();
                crate::debug_log(format_args!(
                    "map tiles: {loaded} read, bus held up to {} us, {} blocks, {} crc",
                    disk.max_hold_us, disk.blocks, disk.crc_errors
                ));
            }
        }
    })
    .await;
}
