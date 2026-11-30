//! Where tiles come from: `/tiles/{z}/{x}/{y}.png` on some filesystem.
//!
//! A store opens one column directory (`/tiles/{z}/{x}`) and then each
//! `{y}.png` in it, so a loader that groups tiles by column walks the path
//! once per column. On a FAT card the column handle is a directory that
//! borrows the filesystem, which is why it is an associated type.

#![allow(async_fn_in_trait)]

use crate::{MAX_STORE_ZOOM, Missing};

/// A source of tile files.
pub trait TileStore {
    /// An open `/tiles/{z}/{x}` directory.
    type Column<'a>: TileColumn
    where
        Self: 'a;

    /// The zoom levels present, as a bit mask (bit z set when `/tiles/{z}`
    /// exists). Names that are not all digits, or above
    /// [`MAX_STORE_ZOOM`], are ignored, as are `._*` and `.DS_Store`. No
    /// `/tiles` is 0.
    async fn zooms(&mut self) -> u32;

    /// Open the column directory `/tiles/{z}/{x}`.
    async fn column(&mut self, z: u8, x: u32) -> Result<Self::Column<'_>, Missing>;

    /// Whether the store lost what it reads from since its levels were
    /// read, such as a card pulled out. Asking clears it. Its levels are
    /// read again the next time a map is shown.
    fn take_gone(&mut self) -> bool {
        false
    }
}

/// An open column directory.
pub trait TileColumn {
    /// An open tile file.
    type File<'a>: embedded_io_async::Read
    where
        Self: 'a;

    /// Open `{y}.png` in this column.
    async fn open(&mut self, y: u32) -> Result<Self::File<'_>, Missing>;
}

/// Whether a `/tiles` entry name is a zoom level, and which.
pub fn zoom_of(name: &str) -> Option<u8> {
    if name.starts_with("._") || name == ".DS_Store" {
        return None;
    }
    if name.is_empty() || name.len() > 2 || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let z: u8 = name.parse().ok()?;
    (z <= MAX_STORE_ZOOM).then_some(z)
}

#[cfg(feature = "std")]
mod fs {
    use std::fs;
    use std::io::{self, Read as _};
    use std::path::PathBuf;

    use super::{TileColumn, TileStore, zoom_of};
    use crate::Missing;

    /// A store over a host directory holding `tiles/`.
    pub struct FsStore {
        root: PathBuf,
    }

    impl FsStore {
        /// A store whose `/tiles` is `root/tiles`.
        pub fn new(root: impl Into<PathBuf>) -> Self {
            FsStore { root: root.into() }
        }
    }

    pub struct FsColumn {
        dir: PathBuf,
    }

    /// A tile file read through `embedded_io_async`.
    pub struct FsFile(fs::File);

    fn missing(e: &io::Error) -> Missing {
        if e.kind() == io::ErrorKind::NotFound {
            Missing::NotFound
        } else {
            Missing::Io
        }
    }

    impl TileStore for FsStore {
        type Column<'a> = FsColumn;

        async fn zooms(&mut self) -> u32 {
            let Ok(entries) = fs::read_dir(self.root.join("tiles")) else {
                return 0;
            };
            let mut mask = 0;
            for entry in entries.flatten() {
                let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
                if let (true, Some(z)) = (is_dir, entry.file_name().to_str().and_then(zoom_of)) {
                    mask |= 1 << z;
                }
            }
            mask
        }

        async fn column(&mut self, z: u8, x: u32) -> Result<FsColumn, Missing> {
            let dir = self
                .root
                .join("tiles")
                .join(std::format!("{z}"))
                .join(std::format!("{x}"));
            match fs::metadata(&dir) {
                Ok(m) if m.is_dir() => Ok(FsColumn { dir }),
                Ok(_) => Err(Missing::NotFound),
                Err(e) => Err(missing(&e)),
            }
        }
    }

    impl TileColumn for FsColumn {
        type File<'a> = FsFile;

        async fn open(&mut self, y: u32) -> Result<FsFile, Missing> {
            fs::File::open(self.dir.join(std::format!("{y}.png")))
                .map(FsFile)
                .map_err(|e| missing(&e))
        }
    }

    impl embedded_io_async::ErrorType for FsFile {
        type Error = embedded_io_async::ErrorKind;
    }

    impl embedded_io_async::Read for FsFile {
        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
            loop {
                match self.0.read(buf) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return Err(embedded_io_async::ErrorKind::Other),
                }
            }
        }
    }
}

#[cfg(feature = "std")]
pub use fs::{FsColumn, FsFile, FsStore};
