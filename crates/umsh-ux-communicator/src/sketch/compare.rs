//! The screen as Buoyant and as the engine draw it, pixel for pixel, for
//! the tests that hold what the engine draws to what Buoyant drew.

extern crate std;

use std::boxed::Box;
use std::vec;
use std::vec::Vec;

use core::time::Duration;

use buoyant::render_target::EmbeddedGraphicsRenderTarget;
use buoyant::render_target::surface::DrawTargetSurface;
use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
use umsh_embedded_gui::{Framebuffer, Gui};

use super::Ui;
use crate::board::Board;
use crate::fixture::{self, Store};
use crate::model::State;
use crate::theme;

/// The fixture's state on `board`, changed by `set`.
pub(crate) fn state(board: &'static Board, set: impl FnOnce(&mut State)) -> State {
    let store = Box::leak(Box::new(Store::new(&std::alloc::System)));
    let mut state = fixture::state(store, board);
    set(&mut state);
    state
}

/// A screen Buoyant draws on: RGB565, a pixel a `u16`.
pub(crate) struct Screen(Vec<u16>, u32, u32);

impl embedded_graphics::geometry::OriginDimensions for Screen {
    fn size(&self) -> embedded_graphics::geometry::Size {
        embedded_graphics::geometry::Size::new(self.1, self.2)
    }
}

impl embedded_graphics::draw_target::DrawTarget for Screen {
    type Color = Rgb565;
    type Error = core::convert::Infallible;
    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = embedded_graphics::Pixel<Self::Color>>,
    {
        for embedded_graphics::Pixel(at, color) in pixels {
            if (0..self.1 as i32).contains(&at.x) && (0..self.2 as i32).contains(&at.y) {
                self.0[(at.y as u32 * self.1 + at.x as u32) as usize] =
                    RawU16::from(color).into_inner();
            }
        }
        Ok(())
    }
}

/// What `render` draws on `board`'s whole screen over the background,
/// hinted with it as the board's target is.
pub(crate) fn buoyant(
    board: &Board,
    render: impl FnOnce(&mut EmbeddedGraphicsRenderTarget<DrawTargetSurface<'_, Screen>>),
) -> Vec<u16> {
    buoyant_hinted(board, theme::BACKGROUND, render)
}

/// The same, hinted with `hint`: the color Buoyant blends glyphs' and
/// icons' faint edges into, where the engine blends them into what lies
/// under them.
pub(crate) fn buoyant_hinted(
    board: &Board,
    hint: Rgb565,
    render: impl FnOnce(&mut EmbeddedGraphicsRenderTarget<DrawTargetSurface<'_, Screen>>),
) -> Vec<u16> {
    let m = &board.metrics;
    let background = RawU16::from(theme::BACKGROUND).into_inner();
    let mut screen = Screen(
        vec![background; (m.width * m.height) as usize],
        m.width,
        m.height,
    );
    let mut target = EmbeddedGraphicsRenderTarget::new_hinted(&mut screen, hint);
    render(&mut target);
    screen.0
}

/// The whole screen as the engine paints it for `state`, built by `build`
/// in place of the root where one is given.
pub(crate) fn engine(mut state: State, build: Option<fn(&State, &mut Ui)>) -> Vec<u16> {
    let mut config = super::config(state.board);
    if let Some(build) = build {
        config.build = build;
    }
    let (w, h) = (config.size.width, config.size.height);
    let mut gui = Gui::new(config);
    gui.settle(&mut state, Duration::ZERO);
    let mut bytes = vec![0u8; (w * h * 2) as usize];
    let _ = gui.paint(&state, &mut Framebuffer::new(&mut bytes, w, h).unwrap());
    bytes
        .chunks(2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .collect()
}

/// Each channel of an RGB565 pixel.
fn channels(p: u16) -> [i32; 3] {
    [
        i32::from(p >> 11),
        i32::from((p >> 5) & 63),
        i32::from(p & 31),
    ]
}

/// A pixel that differs: where it is, and the most any channel differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Differs {
    pub x: u32,
    pub y: u32,
    pub most: i32,
}

/// The pixels of `rows` in which `theirs` and `ours` differ on `board`'s
/// screen. With `SKETCH_SHOTS` set to a directory, both are kept there as
/// images named for `name`.
pub(crate) fn differ(
    board: &Board,
    name: &str,
    theirs: &[u16],
    ours: &[u16],
    rows: core::ops::Range<u32>,
) -> Vec<Differs> {
    let w = board.metrics.width;
    let label = if board == &Board::PAGER {
        "pager"
    } else {
        "tdeck"
    };
    if let Some(dir) = std::env::var_os("SKETCH_SHOTS") {
        for (tag, px) in [("buoyant", theirs), ("engine", ours)] {
            let h = board.metrics.height;
            let mut ppm = std::format!("P6 {w} {h} 255\n").into_bytes();
            for &v in px {
                let [r, g, b] = channels(v);
                ppm.extend([
                    (r * 255 / 31) as u8,
                    (g * 255 / 63) as u8,
                    (b * 255 / 31) as u8,
                ]);
            }
            let file = std::format!("{label}-{name}-{tag}.ppm");
            std::fs::write(std::path::Path::new(&dir).join(file), ppm).unwrap();
        }
    }
    let mut diffs = Vec::new();
    for y in rows {
        for x in 0..w {
            let i = (y * w + x) as usize;
            let (p, q) = (theirs[i], ours[i]);
            if p != q {
                let most = channels(p)
                    .iter()
                    .zip(channels(q))
                    .map(|(a, b)| (a - b).abs())
                    .max()
                    .unwrap();
                diffs.push(Differs { x, y, most });
            }
        }
    }
    std::eprintln!("{label} {name}: {} differ", diffs.len());
    diffs
}
