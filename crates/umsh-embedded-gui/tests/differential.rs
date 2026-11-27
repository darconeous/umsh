//! Layout against Buoyant's: the same tree of solid rectangles, laid out
//! and painted by both, must leave the same pixels. Each leaf has its own
//! color, so equal pixels mean equal rectangles.

use core::convert::Infallible;
use core::time::Duration;

use buoyant::environment::DefaultEnvironment;
use buoyant::font::{Font, FontMetrics, FontRender, VMetrics};
use buoyant::primitives::geometry::Rectangle as BRect;
use buoyant::primitives::{Point as BPoint, Size as BSize};
use buoyant::render::Render;
use buoyant::render_target::{EmbeddedGraphicsRenderTarget, Surface};
use buoyant::view::prelude::*;
use embedded_graphics::Pixel;
use embedded_graphics::draw_target::DrawTarget;
use embedded_graphics::geometry::{OriginDimensions, Size as EgSize};
use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
use umsh_embedded_gui as g;
use umsh_embedded_gui::{Capacity, Config, FocusState, Framebuffer, Gui, Insets, Sizing};

const W: u32 = 120;
const H: u32 = 100;

const BACK: Rgb565 = Rgb565::new(0, 0, 0);
const A: Rgb565 = Rgb565::new(31, 0, 0);
const B: Rgb565 = Rgb565::new(0, 63, 0);
const C: Rgb565 = Rgb565::new(0, 0, 31);
const D: Rgb565 = Rgb565::new(31, 63, 0);

// --- Buoyant's side ---

struct Screen(Vec<u16>);

impl OriginDimensions for Screen {
    fn size(&self) -> EgSize {
        EgSize::new(W, H)
    }
}

impl DrawTarget for Screen {
    type Color = Rgb565;
    type Error = Infallible;

    fn draw_iter<I: IntoIterator<Item = Pixel<Rgb565>>>(
        &mut self,
        pixels: I,
    ) -> Result<(), Infallible> {
        for Pixel(at, color) in pixels {
            if (0..W as i32).contains(&at.x) && (0..H as i32).contains(&at.y) {
                self.0[(at.y as u32 * W + at.x as u32) as usize] = RawU16::from(color).into_inner();
            }
        }
        Ok(())
    }
}

/// The view, centered on the screen as the engine's root centers what a
/// build adds.
fn theirs<V: View<Rgb565, ()>>(view: V) -> Vec<u16> {
    let view = view.flex_frame().with_infinite_max_dimensions();
    let env = DefaultEnvironment::new(Duration::ZERO);
    let mut state = view.build_state(&mut ());
    let offer = BSize::new(W, H);
    let layout = view.layout(&offer.into(), &env, &mut (), &mut state);
    let tree = view.render_tree(
        &layout.sublayouts,
        BPoint::zero(),
        &env,
        &mut (),
        &mut state,
    );
    let mut screen = Screen(vec![RawU16::from(BACK).into_inner(); (W * H) as usize]);
    let mut target = EmbeddedGraphicsRenderTarget::new(&mut screen);
    tree.render(&mut target, &BACK);
    screen.0
}

/// Buoyant's [`Plain`].
struct BPlain;

impl FontMetrics for BPlain {
    fn rendered_size(&self, _: char) -> Option<BRect> {
        None
    }

    fn vertical_metrics(&self) -> VMetrics {
        VMetrics {
            ascent: 10,
            descent: 0,
            line_spacing: 0,
        }
    }

    fn advance(&self, character: char) -> u32 {
        if character == ' ' { 3 } else { 6 }
    }
}

impl Font for BPlain {
    type Attributes = ();

    fn metrics(&self, _: &()) -> impl FontMetrics {
        BPlain
    }
}

impl FontRender<Rgb565> for BPlain {
    fn draw(
        &self,
        _: char,
        _: BPoint,
        _: Rgb565,
        _: Option<Rgb565>,
        _: &(),
        _: &mut impl Surface<Color = Rgb565>,
    ) {
    }
}

// --- The engine's side ---

/// The engine's font: every cluster 6 wide (a space 3), lines 10 tall;
/// it draws nothing, so text shows only in the room it takes.
struct Plain;

impl g::Font for Plain {
    fn line(&self, _size: u32) -> g::LineMetrics {
        g::LineMetrics {
            ascent: 10,
            descent: 0,
            gap: 0,
        }
    }

    fn advance(&self, cluster: &str, _size: u32) -> u32 {
        if cluster == " " { 3 } else { 6 }
    }

    fn draw(&self, _: &str, _: u32, _: g::Point, _: Rgb565, _: &mut g::Painter<'_>) {}
}

struct State {
    focus: FocusState,
    build: fn(&mut g::Ui<State>),
}

fn ours(build: fn(&mut g::Ui<State>)) -> Vec<u16> {
    let mut gui = Gui::new(Config {
        size: g::Size::new(W, H),
        background: BACK,
        font: (&Plain, 0),
        build: |state: &State, ui| (state.build)(ui),
        focus: |state| Some(&mut state.focus),
        roles: g::RoleSet::from(g::Role::Button),
        touch_target: None,
        capacity: Capacity {
            nodes: 64,
            bytes: 1024,
            kept: 16,
        },
    });
    let mut state = State {
        focus: FocusState::new(),
        build,
    };
    gui.settle(&mut state, Duration::ZERO);
    let mut bytes = vec![0u8; (W * H * 2) as usize];
    let mut frame = Framebuffer::new(&mut bytes, W, H).unwrap();
    let _ = gui.paint(&state, &mut frame);
    bytes
        .chunks(2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .collect()
}

#[track_caller]
fn same(theirs: &[u16], ours: &[u16]) {
    let mut wrong = Vec::new();
    for y in 0..H {
        for x in 0..W {
            let i = (y * W + x) as usize;
            if theirs[i] != ours[i] {
                wrong.push((x, y, theirs[i], ours[i]));
            }
        }
    }
    if let (Some(first), false) = (wrong.first(), wrong.is_empty()) {
        let left = wrong.iter().map(|w| w.0).min().unwrap();
        let right = wrong.iter().map(|w| w.0).max().unwrap();
        let top = wrong.iter().map(|w| w.1).min().unwrap();
        let bottom = wrong.iter().map(|w| w.1).max().unwrap();
        panic!(
            "{} pixels differ, within x {left}..={right}, y {top}..={bottom}; first at \
             ({}, {}): Buoyant {:04x}, ours {:04x}",
            wrong.len(),
            first.0,
            first.1,
            first.2,
            first.3,
        );
    }
}

fn block(ui: &mut g::Ui<State>, w: u32, h: u32, color: Rgb565) {
    ui.rect().width(w).height(h).fill(color);
}

// --- Cases ---

#[test]
fn a_row_of_fixed_blocks_centered_across() {
    same(
        &theirs(
            HStack::new((
                Rectangle.foreground_color(A).frame_sized(20, 10),
                Rectangle.foreground_color(B).frame_sized(15, 25),
                Rectangle.foreground_color(C).frame_sized(9, 7),
            ))
            .with_spacing(3)
            .with_alignment(VerticalAlignment::Center),
        ),
        &ours(|ui| {
            ui.row(|ui| {
                block(ui, 20, 10, A);
                block(ui, 15, 25, B);
                block(ui, 9, 7, C);
            })
            .gap(3)
            .align_children(g::Align::Center);
        }),
    );
}

#[test]
fn stacks_center_across_by_default() {
    same(
        &theirs(VStack::new((
            Rectangle.foreground_color(A).frame_sized(20, 10),
            HStack::new((
                Rectangle.foreground_color(B).frame_sized(15, 25),
                Rectangle.foreground_color(C).frame_sized(9, 7),
            )),
            Rectangle.foreground_color(D).frame_sized(50, 4),
        ))),
        &ours(|ui| {
            ui.column(|ui| {
                block(ui, 20, 10, A);
                ui.row(|ui| {
                    block(ui, 15, 25, B);
                    block(ui, 9, 7, C);
                });
                block(ui, 50, 4, D);
            });
        }),
    );
}

#[test]
fn a_spacer_pushes_to_the_end() {
    same(
        &theirs(
            HStack::new((
                Rectangle.foreground_color(A).frame_sized(20, 10),
                Spacer::default(),
                Rectangle.foreground_color(B).frame_sized(30, 10),
            ))
            .with_alignment(VerticalAlignment::Top),
        ),
        &ours(|ui| {
            ui.row(|ui| {
                block(ui, 20, 10, A);
                ui.spacer();
                block(ui, 30, 10, B);
            })
            .align_children(g::Align::Start);
        }),
    );
}

#[test]
fn growing_blocks_share_what_is_left() {
    // 120 less two gaps of 4 is 112, which three cannot share evenly.
    same(
        &theirs(
            HStack::new((
                Rectangle.foreground_color(A).frame().with_height(10),
                Rectangle.foreground_color(B).frame().with_height(10),
                Rectangle.foreground_color(C).frame().with_height(10),
            ))
            .with_spacing(4)
            .with_alignment(VerticalAlignment::Top),
        ),
        &ours(|ui| {
            ui.row(|ui| {
                for color in [A, B, C] {
                    ui.rect().width(Sizing::GROW).height(10).fill(color);
                }
            })
            .gap(4)
            .align_children(g::Align::Start);
        }),
    );
}

#[test]
fn a_padded_column_aligned_left() {
    same(
        &theirs(
            VStack::new((
                Rectangle.foreground_color(A).frame_sized(40, 8),
                Rectangle.foreground_color(B).frame_sized(25, 11),
                Rectangle.foreground_color(C).frame().with_height(5),
            ))
            .with_spacing(2)
            .with_alignment(HorizontalAlignment::Leading)
            .padding(Edges::All, 7),
        ),
        &ours(|ui| {
            ui.stack(|ui| {
                ui.column(|ui| {
                    block(ui, 40, 8, A);
                    block(ui, 25, 11, B);
                    ui.rect().width(Sizing::GROW).height(5).fill(C);
                })
                .gap(2)
                .align_children(g::Align::Start);
            })
            .padding(Insets::all(7));
        }),
    );
}

#[test]
fn a_background_takes_its_content_size() {
    same(
        &theirs(
            Rectangle
                .foreground_color(A)
                .frame_sized(30, 12)
                .padding(Edges::All, 5)
                .background(Alignment::Center, Rectangle.foreground_color(D)),
        ),
        &ours(|ui| {
            ui.stack(|ui| block(ui, 30, 12, A))
                .padding(Insets::all(5))
                .fill(D);
        }),
    );
}

#[test]
fn odd_room_centers_toward_the_start() {
    // 120 - 11 and 100 - 7 are both odd.
    same(
        &theirs(Rectangle.foreground_color(B).frame_sized(11, 7)),
        &ours(|ui| block(ui, 11, 7, B)),
    );
}

#[test]
fn a_block_in_a_wider_frame_sits_where_aligned() {
    same(
        &theirs(
            Rectangle
                .foreground_color(C)
                .frame_sized(10, 10)
                .frame()
                .with_size(41, 31)
                .with_alignment(Alignment::BottomTrailing)
                .background(Alignment::Center, Rectangle.foreground_color(A)),
        ),
        &ours(|ui| {
            ui.stack(|ui| block(ui, 10, 10, C))
                .width(41)
                .height(31)
                .align_children(g::Alignment::BOTTOM_RIGHT)
                .fill(A);
        }),
    );
}

#[test]
fn wrapped_text_takes_its_widest_line() {
    // Words 24 wide, spaces 3: "aaaa bbbb cccc" wraps at 60 to "aaaa bbbb"
    // (51) and "cccc"; padded, "dd eeee ffff gg" wraps at 56 to "dd eeee"
    // and "ffff gg" (39 each).
    same(
        &theirs(
            VStack::new((
                Text::new("aaaa bbbb cccc", &BPlain)
                    .background(Alignment::Center, Rectangle.foreground_color(A)),
                Text::new("dd eeee ffff gg", &BPlain)
                    .padding(Edges::All, 2)
                    .background(Alignment::Center, Rectangle.foreground_color(B)),
            ))
            .frame()
            .with_width(60)
            .background(Alignment::Center, Rectangle.foreground_color(C)),
        ),
        &ours(|ui| {
            ui.column(|ui| {
                ui.stack(|ui| {
                    ui.text("aaaa bbbb cccc");
                })
                .fill(A);
                ui.stack(|ui| {
                    ui.text("dd eeee ffff gg");
                })
                .padding(Insets::all(2))
                .fill(B);
            })
            .width(60)
            .fill(C);
        }),
    );
}

#[test]
fn room_wrapped_text_leaves_goes_to_its_neighbors() {
    // Offered half of 60, the text wraps to one word a line, 24 wide; the
    // block takes the rest.
    same(
        &theirs(
            HStack::new((
                Text::new("aaaa bbbb cccc", &BPlain)
                    .background(Alignment::Center, Rectangle.foreground_color(A)),
                Rectangle.foreground_color(B).frame().with_height(10),
            ))
            .frame()
            .with_width(60),
        ),
        &ours(|ui| {
            ui.row(|ui| {
                ui.stack(|ui| {
                    ui.text("aaaa bbbb cccc");
                })
                .fill(A);
                ui.rect().width(Sizing::GROW).height(10).fill(B);
            })
            .width(60);
        }),
    );
}
