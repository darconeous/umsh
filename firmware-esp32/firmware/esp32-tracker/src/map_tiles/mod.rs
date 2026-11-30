//! Map tiles from the MicroSD card: MeshCore's `/tiles/{z}/{x}/{y}.png`
//! on a FAT volume, read through [`sd`] and `embedded-fatfs`, never
//! written.

pub mod sd;

use core::fmt::Write as _;

use embedded_fatfs::{DefaultTimeProvider, Dir, File, FileSystem, FsOptions, LossyOemCpConverter};
use embedded_io_async::{ErrorType, Read, Seek, SeekFrom, Write};
use umsh_map_tiles::{Missing, TileColumn, TileStore};

use sd::{BLOCK, Sd, SdError};

/// The card as bytes, from the start of its FAT volume: one block
/// buffered, writes refused.
pub struct Disk {
    sd: Sd,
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
            self.sd.read(self.start + lba, &mut self.block).await?;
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
pub async fn mount(mut sd: Sd) -> Result<Fs, Mount> {
    let mut b = [0u8; BLOCK];
    sd.read(0, &mut b).await.map_err(Mount::NoCard)?;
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
        sd.read(start, &mut boot).await.map_err(Mount::NoCard)?;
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

/// The tiles on a mounted card.
pub struct CardStore<'a> {
    pub fs: &'a Fs,
}

impl<'a> CardStore<'a> {
    async fn tiles(
        &self,
    ) -> Result<Dir<'a, Disk, DefaultTimeProvider, LossyOemCpConverter>, Missing> {
        self.fs.root_dir().open_dir("tiles").await.map_err(missing)
    }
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

impl<'a> TileStore for CardStore<'a> {
    type Column<'b>
        = CardColumn<'a>
    where
        Self: 'b;

    async fn zooms(&mut self) -> u32 {
        let Ok(tiles) = self.tiles().await else {
            return 0;
        };
        let mut zooms = 0u32;
        let mut entries = tiles.iter();
        while let Some(Ok(entry)) = entries.next().await {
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
        zooms
    }

    async fn column(&mut self, z: u8, x: u32) -> Result<CardColumn<'a>, Missing> {
        let mut path = heapless::String::<24>::new();
        let _ = write!(path, "tiles/{z}/{x}");
        let dir = self.fs.root_dir().open_dir(&path).await.map_err(missing)?;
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

/// The working clock for tile reads, in kHz.
const SD_KHZ: u32 = 20_000;

/// Bring the card up and report what it holds.
///
/// For now this only mounts the card and walks one tile, so the bus and
/// the filesystem can be tried on a board before the map asks for tiles.
#[embassy_executor::task]
pub async fn task(bus: &'static crate::board::SpiBus, cs: esp_hal::gpio::Output<'static>) {
    // The decoder's window and the decoded tiles are far too large for
    // internal RAM.
    crate::heap::InPsram(run(bus, cs)).await
}

async fn run(bus: &'static crate::board::SpiBus, cs: esp_hal::gpio::Output<'static>) {
    use embassy_time::{Instant, Timer};
    // The panel and the radio come up first.
    Timer::after_secs(5).await;
    let started = Instant::now();
    let mut sd = Sd::new(bus, cs);
    if let Err(e) = sd.init(SD_KHZ).await {
        crate::debug_log(format_args!("map tiles: no card ({e:?})"));
        return;
    }
    crate::debug_log(format_args!(
        "map tiles: card up in {} ms at {} kHz",
        started.elapsed().as_millis(),
        sd.khz()
    ));
    let fs = match mount(sd).await {
        Ok(fs) => fs,
        Err(e) => {
            crate::debug_log(format_args!("map tiles: {e:?}"));
            return;
        }
    };
    crate::debug_log(format_args!(
        "map tiles: mounted {:?} in {} ms",
        fs.fat_type(),
        started.elapsed().as_millis()
    ));
    let mut store = CardStore { fs: &fs };
    let t = Instant::now();
    let zooms = store.zooms().await;
    crate::debug_log(format_args!(
        "map tiles: zooms {zooms:#010x} listed in {} ms",
        t.elapsed().as_millis()
    ));
    if zooms == 0 {
        return;
    }
    // The first tile of the shallowest and of the deepest level, read and
    // decoded whole.
    probe(&fs, &mut store, zooms.trailing_zeros() as u8).await;
    probe(&fs, &mut store, 31 - zooms.leading_zeros() as u8).await;
    let disk = sd::stats();
    crate::debug_log(format_args!(
        "map tiles: hold {} us, {} blocks, {} crc",
        disk.max_hold_us, disk.blocks, disk.crc_errors
    ));
}

async fn probe(fs: &Fs, store: &mut CardStore<'_>, z: u8) {
    use embassy_time::Instant;
    let Some((x, y)) = first_tile(fs, z).await else {
        crate::debug_log(format_args!("map tiles: level {z} holds no tile"));
        return;
    };
    let t = Instant::now();
    let mut column = match store.column(z, x).await {
        Ok(c) => c,
        Err(e) => {
            crate::debug_log(format_args!("map tiles: column {z}/{x}: {e:?}"));
            return;
        }
    };
    let opened = t.elapsed().as_millis();
    let mut file = match column.open(y).await {
        Ok(f) => f,
        Err(e) => {
            crate::debug_log(format_args!("map tiles: tile {z}/{x}/{y}: {e:?}"));
            return;
        }
    };
    let mut decoder = umsh_map_tiles::Decoder::new();
    decoder.start(umsh_map_tiles::Paper {
        r: 0xF2,
        g: 0xEF,
        b: 0xE9,
    });
    let mut out = alloc::vec![0u8; umsh_map_tiles::TILE_BYTES];
    let mut buf = [0u8; BLOCK];
    let mut bytes = 0usize;
    let result = 'file: loop {
        let n = match file.read(&mut buf).await {
            Ok(0) => break decoder.finish(),
            Ok(n) => n,
            Err(_) => break Err(Missing::Io),
        };
        bytes += n;
        let mut rest = &buf[..n];
        loop {
            match decoder.feed(rest, &mut out, 16) {
                Err(e) => break 'file Err(e),
                Ok(p) => {
                    rest = &rest[p.consumed..];
                    match p.status {
                        umsh_map_tiles::png::Status::Done => break 'file Ok(()),
                        umsh_map_tiles::png::Status::NeedInput => break,
                        umsh_map_tiles::png::Status::Yield => embassy_futures::yield_now().await,
                    }
                }
            }
        }
    };
    crate::debug_log(format_args!(
        "tile {z}/{x}/{y} {bytes} B {result:?} {} ms, dir {opened}",
        t.elapsed().as_millis(),
    ));
}

/// The first `x`/`y.png` under `/tiles/{z}`, by directory order.
async fn first_tile(fs: &Fs, z: u8) -> Option<(u32, u32)> {
    let mut path = heapless::String::<24>::new();
    let _ = write!(path, "tiles/{z}");
    let level = fs.root_dir().open_dir(&path).await.ok()?;
    let mut columns = level.iter();
    while let Some(Ok(column)) = columns.next().await {
        let Some(x) = number(column.short_file_name_as_bytes()) else {
            continue;
        };
        let mut files = column.to_dir().iter();
        while let Some(Ok(file)) = files.next().await {
            let name = file.short_file_name_as_bytes();
            if let Some(stem) = name.strip_suffix(b".PNG").or(name.strip_suffix(b".png"))
                && let Some(y) = number(stem)
            {
                return Some((x, y));
            }
        }
    }
    None
}

fn number(name: &[u8]) -> Option<u32> {
    core::str::from_utf8(name).ok()?.parse().ok()
}
