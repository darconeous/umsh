//! The screen drawn by both engines: `umsh-embedded-gui` over the whole
//! screen, and Buoyant for the bodies it does not own, into one frame of
//! big-endian RGB565 kept from frame to frame, as a board's.

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::pixelcolor::raw::RawU16;
use embedded_graphics::prelude::{DrawTarget, OriginDimensions, Point, Size};
use embedded_graphics::primitives::Rectangle;
use embedded_graphics_simulator::SimulatorDisplay;
use umsh_ux_communicator::dual::Dual;
use umsh_ux_communicator::shell::Interface;

/// The frame both engines paint, the size of the screen.
pub struct Canvas {
    frame: Vec<u8>,
    size: Size,
}

impl Canvas {
    pub fn new(size: Size) -> Self {
        Self {
            frame: vec![0; (size.width * size.height * 2) as usize],
            size,
        }
    }

    /// Lays `app` out and paints it, then shows the frame on `display`.
    /// Returns whether something is in motion that needs another frame.
    pub fn draw(
        &mut self,
        app: &mut Dual<'_, impl Interface>,
        display: &mut SimulatorDisplay<Rgb565>,
    ) -> bool {
        app.finalize_view();
        self.show(app, display)
    }

    /// Paints `app` as it was last laid out, then shows the frame on
    /// `display`. Returns whether something is in motion that needs
    /// another frame.
    pub fn show(
        &mut self,
        app: &mut Dual<'_, impl Interface>,
        display: &mut SimulatorDisplay<Rgb565>,
    ) -> bool {
        let animating = app
            .paint_laid_out(&mut self.frame, self.size.width, self.size.height)
            .animating;
        #[cfg(feature = "damage-check")]
        self.check(app);
        let colors = self
            .frame
            .chunks_exact(2)
            .map(|p| Rgb565::from(RawU16::new(u16::from_be_bytes([p[0], p[1]]))));
        let area = Rectangle::new(Point::zero(), display.size());
        let _ = display.fill_contiguous(&area, colors);
        animating
    }

    /// Paints the frame just painted by damage again whole, into a frame of
    /// its own: the two must agree.
    #[cfg(feature = "damage-check")]
    fn check(&mut self, app: &mut Dual<'_, impl Interface>) {
        let mut whole = vec![0; self.frame.len()];
        app.damage_all();
        if app
            .paint_engine(&mut whole, self.size.width, self.size.height)
            .is_none()
        {
            return;
        }
        if let Some(i) = (0..whole.len()).find(|&i| whole[i] != self.frame[i]) {
            let at = i / 2;
            let width = self.size.width as usize;
            panic!(
                "painted by damage apart from whole, first at {},{}",
                at % width,
                at / width
            );
        }
    }
}
