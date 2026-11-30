//! What the keyboard keeps through power cycles: key repeat, in the
//! `settings` partition, as a `sequential-storage` map.
//!
//! It is read once at boot, before the host is answered, and written by
//! [`task`] once a host has stopped changing it for [`SETTLE`]. A write
//! suspends the flash cache and stalls every task for its length, the I²C
//! target's included: a host read meanwhile is held until it is over,
//! which for a sector erase can be some hundreds of milliseconds, and a
//! host allows for that.
//!
//! What cannot be read as this map, such as what another firmware left in
//! the partition, is erased, and the keyboard carries on from the
//! defaults.
//!
//! The partition is found by its label in the partition table, never by a
//! fixed offset. Without one, as on a keyboard flashed with an older table,
//! the keyboard repeats at the defaults and keeps nothing.

use core::ops::Range;

use embassy_embedded_hal::adapter::BlockingAsync;
use embassy_futures::select::{Either, select};
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, signal::Signal};
use embassy_time::{Duration, Timer};
use esp_bootloader_esp_idf::partitions::{self, PARTITION_TABLE_MAX_LEN};
use esp_hal::peripherals::FLASH;
use esp_hal::rtc_cntl::WakeLock;
use esp_println::println;
use esp_storage::FlashStorage;
use firmware_tdeck_tkeyboard::protocol::Repeat;
use sequential_storage::{
    Error,
    cache::NoCache,
    map::{MapConfig, MapStorage},
};

/// The partition's label in `partitions.csv`.
const PARTITION: &str = "settings";
/// Key repeat's key in the map.
const REPEAT: u8 = 0;
/// Room to serialize one item.
const SCRATCH: usize = 32;
/// How long key repeat must go unchanged before it is written: a host
/// stepping through the choices costs one write, not one each.
const SETTLE: Duration = Duration::from_secs(1);

/// Key repeat a host set, for [`task`] to keep.
pub static KEEP: Signal<CriticalSectionRawMutex, Repeat> = Signal::new();

pub struct Settings {
    map: MapStorage<u8, BlockingAsync<FlashStorage<'static>>, NoCache>,
}

impl Settings {
    /// The `settings` partition, or `None` where the table has none.
    pub fn open(flash: FLASH<'static>) -> Option<Self> {
        let mut storage = FlashStorage::new(flash);
        let range = find(&mut storage)?;
        Some(Self {
            map: MapStorage::new(
                BlockingAsync::new(storage),
                MapConfig::new(range),
                NoCache::new(),
            ),
        })
    }

    /// Key repeat as it was kept, or `None` if nothing valid was.
    pub async fn repeat(&mut self) -> Option<Repeat> {
        let mut scratch = [0; SCRATCH];
        match self
            .map
            .fetch_item::<[u8; Repeat::LEN]>(&mut scratch, &REPEAT)
            .await
        {
            Ok(bytes) => bytes.and_then(Repeat::from_bytes),
            Err(error) => {
                println!("settings: read: {error:?}");
                if matches!(error, Error::Corrupted { .. }) {
                    self.erase().await;
                }
                None
            }
        }
    }

    /// Writes `repeat`. A map that cannot be written as it stands is
    /// erased, and the write tried once more.
    async fn keep(&mut self, repeat: Repeat) {
        for attempt in 0..2 {
            let mut scratch = [0; SCRATCH];
            match self
                .map
                .store_item(&mut scratch, &REPEAT, &repeat.to_bytes())
                .await
            {
                Ok(()) => return,
                Err(error) => {
                    println!("settings: write: {error:?}");
                    if attempt == 0 && matches!(error, Error::Corrupted { .. } | Error::FullStorage)
                    {
                        self.erase().await;
                    } else {
                        return;
                    }
                }
            }
        }
    }

    /// Discards whatever the partition holds.
    async fn erase(&mut self) {
        println!("settings: erasing");
        if let Err(error) = self.map.erase_all().await {
            println!("settings: erase: {error:?}");
        }
    }
}

/// The absolute range of the `settings` partition.
fn find(storage: &mut FlashStorage<'static>) -> Option<Range<u32>> {
    let mut table = [0; PARTITION_TABLE_MAX_LEN];
    let table = match partitions::read_partition_table(storage, &mut table) {
        Ok(table) => table,
        Err(error) => {
            println!("settings: partition table: {error:?}");
            return None;
        }
    };
    let Some(entry) = table.iter().find(|e| e.label_as_str() == PARTITION) else {
        println!("settings: no `{PARTITION}` partition; nothing is kept");
        return None;
    };
    Some(entry.offset()..entry.offset() + entry.len())
}

/// Keeps each key repeat a host sets, once it has gone unchanged for
/// [`SETTLE`]. The latest wins: one set while another is being written is
/// written next.
#[embassy_executor::task]
pub async fn task(mut settings: Settings) {
    loop {
        let mut repeat = KEEP.wait().await;
        // Awake until it is written, whatever light sleep would make of
        // the timer.
        let _awake = WakeLock::new();
        while let Either::First(newer) = select(KEEP.wait(), Timer::after(SETTLE)).await {
            repeat = newer;
        }
        settings.keep(repeat).await;
    }
}
