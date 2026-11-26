//! A rectangle of the screen, in pixels from its top left.

use core::ops::Range;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Area {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl Area {
    pub const fn new(x: u16, y: u16, width: u16, height: u16) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
    /// The part of this area on a `width` by `height` screen, empty when
    /// none of it is.
    pub fn clamped(self, width: u16, height: u16) -> Self {
        let x = self.x.min(width);
        let y = self.y.min(height);
        Self {
            x,
            y,
            width: self.width.min(width - x),
            height: self.height.min(height - y),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }
    /// The screen rows it covers.
    pub fn rows(&self) -> Range<usize> {
        usize::from(self.y)..usize::from(self.y) + usize::from(self.height)
    }
}
