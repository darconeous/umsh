//! Images kept in flash: masks drawn in a color, and full-color bitmaps.

use crate::geometry::Size;

/// A 4-bit coverage mask, drawn in whatever color it is given: an icon.
///
/// Rows run top to bottom, two pixels a byte, the left pixel in the high
/// nibble; a row with an odd width ends with an unused nibble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mask {
    size: Size,
    data: &'static [u8],
}

impl Mask {
    /// A mask `width` by `height` over `data`.
    ///
    /// # Panics
    ///
    /// If `data` is not the length that size takes. Masks are built at
    /// compile time, where this is a build error.
    #[must_use]
    pub const fn new(width: u32, height: u32, data: &'static [u8]) -> Self {
        assert!(data.len() == (width as usize).div_ceil(2) * height as usize);
        Self {
            size: Size::new(width, height),
            data,
        }
    }

    #[must_use]
    pub const fn size(&self) -> Size {
        self.size
    }

    #[must_use]
    pub const fn data(&self) -> &'static [u8] {
        self.data
    }
}

/// A full-color image: big-endian RGB565, rows top to bottom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bitmap {
    size: Size,
    data: &'static [u8],
}

impl Bitmap {
    /// A bitmap `width` by `height` over `data`.
    ///
    /// # Panics
    ///
    /// If `data` is not the length that size takes.
    #[must_use]
    pub const fn new(width: u32, height: u32, data: &'static [u8]) -> Self {
        assert!(data.len() == 2 * width as usize * height as usize);
        Self {
            size: Size::new(width, height),
            data,
        }
    }

    #[must_use]
    pub const fn size(&self) -> Size {
        self.size
    }

    #[must_use]
    pub const fn data(&self) -> &'static [u8] {
        self.data
    }
}
