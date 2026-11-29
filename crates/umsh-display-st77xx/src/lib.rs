//! ST7789 and ST7796 color panels over SPI, async, with the frame drawn in
//! RAM and sent a stripe at a time.
//!
//! The two controllers share their command set; a board's panel differs
//! only in its size, where its window sits in the controller's memory,
//! and the settings it is brought up with. Those make up a
//! [`PanelSpec`], and one driver serves every panel. The transport
//! handles bus sharing: a stripe is one SPI transaction, so a radio on
//! the same bus waits at most one stripe.
#![no_std]

mod area;
mod framebuffer;
mod panel;

pub use area::Area;
pub use framebuffer::{Binary, Framebuffer, STRIPE_ROWS, SentStripes};
pub use panel::{PanelSpec, ST7789_TDECK, ST7796_PAGER};

use embedded_hal::digital::OutputPin;
use embedded_hal_async::{delay::DelayNs, spi::SpiDevice};

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod tests;

#[derive(Debug)]
pub enum Error<S, P> {
    Spi(S),
    Pin(P),
}

pub struct St77xx<S, P> {
    spi: S,
    dc: P,
    spec: &'static PanelSpec,
}

impl<S: SpiDevice<u8>, P: OutputPin> St77xx<S, P> {
    pub fn new(spi: S, dc: P, spec: &'static PanelSpec) -> Self {
        Self { spi, dc, spec }
    }
    pub async fn command(
        &mut self,
        command: u8,
        data: &[u8],
    ) -> Result<(), Error<S::Error, P::Error>> {
        self.dc.set_low().map_err(Error::Pin)?;
        self.spi.write(&[command]).await.map_err(Error::Spi)?;
        self.dc.set_high().map_err(Error::Pin)?;
        if !data.is_empty() {
            self.spi.write(data).await.map_err(Error::Spi)?;
        }
        Ok(())
    }
    /// Brings the panel up from any state, leaving it awake with its
    /// display off.
    pub async fn init(
        &mut self,
        delay: &mut impl DelayNs,
    ) -> Result<(), Error<S::Error, P::Error>> {
        self.command(0x01, &[]).await?;
        // ST7796S §9.2.2, ST7789V §9.1.2: reset while asleep requires
        // 120 ms before SLPOUT. Use that interval on both cold and warm
        // boots; prior mode is unknown.
        delay.delay_ms(120).await;
        self.wake(delay).await?;
        for &(cmd, data) in self.spec.init {
            self.command(cmd, data).await?;
        }
        self.command(0x28, &[]).await
    }
    pub async fn on(&mut self, on: bool) -> Result<(), Error<S::Error, P::Error>> {
        self.command(if on { 0x29 } else { 0x28 }, &[]).await
    }
    /// Sleep in: the controller's converter, oscillator, and scanning stop.
    /// Its memory keeps the frame and still takes writes. ST7796S §9.2.12:
    /// no sooner than 120 ms after [`init`](Self::init) or
    /// [`wake`](Self::wake), which the caller times.
    pub async fn sleep(&mut self) -> Result<(), Error<S::Error, P::Error>> {
        self.command(0x10, &[]).await
    }
    /// Sleep out, with the frame [`sleep`](Self::sleep) left in memory.
    pub async fn wake(
        &mut self,
        delay: &mut impl DelayNs,
    ) -> Result<(), Error<S::Error, P::Error>> {
        self.command(0x11, &[]).await?;
        // ST7796S §9.2.13: new commands may follow SLPOUT after 5 ms.
        delay.delay_ms(5).await;
        Ok(())
    }
    /// Writes whole rows from row `y`. With `continues`, the rows follow
    /// straight on from the last ones written, and only the pixels go out;
    /// otherwise the window is set first, from `y` to the bottom of the
    /// screen, so that later rows can follow on the same way.
    pub async fn stripe(
        &mut self,
        y: usize,
        pixels: &[u8],
        continues: bool,
    ) -> Result<(), Error<S::Error, P::Error>> {
        let spec = self.spec;
        let (width, height) = (spec.width as usize, spec.height as usize);
        assert!(
            y < height
                && pixels.len() <= spec.stripe_bytes()
                && pixels.len().is_multiple_of(width * 2)
        );
        let rows = pixels.len() / (width * 2);
        assert!(rows != 0 && y + rows <= height);
        if !continues {
            let y = y as u16;
            self.window(Area::new(0, y, spec.width, spec.height - y))
                .await?;
        }
        self.pixels(pixels, !continues).await
    }
    /// Sets the window that the following [`pixels`](Self::pixels) fill,
    /// left to right and then top to bottom. `area` is non-empty and on
    /// the screen.
    pub async fn window(&mut self, area: Area) -> Result<(), Error<S::Error, P::Error>> {
        let spec = self.spec;
        assert!(
            !area.is_empty()
                && u32::from(area.x) + u32::from(area.width) <= u32::from(spec.width)
                && u32::from(area.y) + u32::from(area.height) <= u32::from(spec.height)
        );
        let range = |offset: u16, start: u16, len: u16| {
            let [s0, s1] = (offset + start).to_be_bytes();
            let [e0, e1] = (offset + start + len - 1).to_be_bytes();
            [s0, s1, e0, e1]
        };
        self.command(0x2a, &range(spec.column_offset, area.x, area.width))
            .await?;
        self.command(0x2b, &range(spec.row_offset, area.y, area.height))
            .await
    }
    /// Writes pixels into the window: from its start when `first`, and
    /// otherwise on from where the last write stopped.
    pub async fn pixels(
        &mut self,
        data: &[u8],
        first: bool,
    ) -> Result<(), Error<S::Error, P::Error>> {
        debug_assert!(data.len().is_multiple_of(2));
        // Write Memory, or Write Memory Continue.
        self.command(if first { 0x2c } else { 0x3c }, data).await
    }
}
