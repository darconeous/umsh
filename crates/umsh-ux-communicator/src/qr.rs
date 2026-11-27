//! A QR code's modules, for a view to draw: made where it is painted, so a
//! code needs no place of its own to live.

use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};

/// The largest code made: version 9, 53 modules a side, which holds a
/// node's link with its signed contact.
const MAX_VERSION: Version = Version::new(9);
const MAX_SIDE: usize = 53;
const BYTES: usize = (MAX_SIDE * MAX_SIDE).div_ceil(8);

/// A code's modules, each drawn `scale` pixels square, dark on light. The
/// quiet zone around them is not part of the image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrImage {
    side: u8,
    scale: u8,
    /// Row by row, one bit a module, set where it is dark.
    modules: [u8; BYTES],
}

impl QrImage {
    /// Encodes `text` at the largest scale that fits `room` pixels square
    /// with a quiet zone of `quiet` modules each side. `None` when it does
    /// not fit a version 9 code.
    #[must_use]
    pub fn encode(text: &str, room: u32, quiet: u32) -> Option<Self> {
        let mut out = [0u8; MAX_VERSION.buffer_len()];
        let mut temp = [0u8; MAX_VERSION.buffer_len()];
        let code = QrCode::encode_text(
            text,
            &mut temp,
            &mut out,
            QrCodeEcc::Low,
            Version::MIN,
            MAX_VERSION,
            None,
            true,
        )
        .ok()?;
        let side = code.size();
        let mut modules = [0u8; BYTES];
        for y in 0..side {
            for x in 0..side {
                if code.get_module(x, y) {
                    let i = (y * side + x) as usize;
                    modules[i / 8] |= 0x80 >> (i % 8);
                }
            }
        }
        let scale = room / (side as u32 + 2 * quiet);
        Some(Self {
            side: side as u8,
            scale: u8::try_from(scale.max(1)).unwrap_or(u8::MAX),
            modules,
        })
    }

    /// The pixels a module takes each way.
    #[must_use]
    pub fn scale(&self) -> u32 {
        u32::from(self.scale)
    }

    /// The modules a side.
    #[must_use]
    pub fn side(&self) -> u32 {
        u32::from(self.side)
    }

    /// Whether the module `x` across and `y` down, each below
    /// [`side`](Self::side), is dark.
    #[must_use]
    pub fn dark(&self, x: usize, y: usize) -> bool {
        let i = y * usize::from(self.side) + x;
        self.modules[i / 8] & (0x80 >> (i % 8)) != 0
    }
}
