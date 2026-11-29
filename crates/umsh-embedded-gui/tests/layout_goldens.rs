//! Layout against recorded rectangles: a tree of solid rectangles, laid
//! out and painted, must leave exactly the pixels of its golden, a list
//! of rectangles painted in order over the background. Each leaf has its
//! own color, so equal pixels mean equal rectangles.

use core::time::Duration;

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

/// A golden rectangle: its color, then x, y, width and height.
type Golden = (Rgb565, u32, u32, u32, u32);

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

fn raw(color: Rgb565) -> u16 {
    RawU16::from(color).into_inner()
}

/// The golden's pixels: its rectangles painted in order over the
/// background.
fn golden(rects: &[Golden]) -> Vec<u16> {
    let mut screen = vec![raw(BACK); (W * H) as usize];
    for &(color, x, y, w, h) in rects {
        for row in y..y + h {
            for col in x..x + w {
                screen[(row * W + col) as usize] = raw(color);
            }
        }
    }
    screen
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

/// Each color's bounding box in `screen`, as x, y, width and height.
fn boxes(screen: &[u16]) -> Vec<(u16, u32, u32, u32, u32)> {
    let mut found: Vec<(u16, u32, u32, u32, u32)> = Vec::new();
    for y in 0..H {
        for x in 0..W {
            let color = screen[(y * W + x) as usize];
            if color == raw(BACK) {
                continue;
            }
            match found.iter_mut().find(|b| b.0 == color) {
                Some(b) => {
                    b.1 = b.1.min(x);
                    b.2 = b.2.min(y);
                    b.3 = b.3.max(x);
                    b.4 = b.4.max(y);
                }
                None => found.push((color, x, y, x, y)),
            }
        }
    }
    found
        .into_iter()
        .map(|(color, left, top, right, bottom)| {
            (color, left, top, right - left + 1, bottom - top + 1)
        })
        .collect()
}

#[track_caller]
fn same(rects: &[Golden], build: fn(&mut g::Ui<State>)) {
    let expected = golden(rects);
    let actual = ours(build);
    let wrong = (0..(W * H) as usize)
        .filter(|&i| expected[i] != actual[i])
        .count();
    if wrong != 0 {
        let hex =
            |(color, x, y, w, h): (u16, u32, u32, u32, u32)| (format!("{color:04x}"), x, y, w, h);
        let expected: Vec<_> = rects
            .iter()
            .map(|&(color, x, y, w, h)| hex((raw(color), x, y, w, h)))
            .collect();
        let actual: Vec<_> = boxes(&actual).into_iter().map(hex).collect();
        panic!(
            "{wrong} pixels differ.\n expected (color, x, y, w, h), painted in order: \
             {expected:?}\n actual bounding boxes: {actual:?}",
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
        &[(B, 58, 37, 15, 25), (A, 35, 44, 20, 10), (C, 76, 46, 9, 7)],
        |ui| {
            ui.row(|ui| {
                block(ui, 20, 10, A);
                block(ui, 15, 25, B);
                block(ui, 9, 7, C);
            })
            .gap(3)
            .align_children(g::Align::Center);
        },
    );
}

#[test]
fn stacks_center_across_by_default() {
    same(
        &[
            (B, 48, 40, 15, 25),
            (A, 50, 30, 20, 10),
            (D, 35, 65, 50, 4),
            (C, 63, 49, 9, 7),
        ],
        |ui| {
            ui.column(|ui| {
                block(ui, 20, 10, A);
                ui.row(|ui| {
                    block(ui, 15, 25, B);
                    block(ui, 9, 7, C);
                });
                block(ui, 50, 4, D);
            });
        },
    );
}

#[test]
fn a_spacer_pushes_to_the_end() {
    same(&[(B, 90, 45, 30, 10), (A, 0, 45, 20, 10)], |ui| {
        ui.row(|ui| {
            block(ui, 20, 10, A);
            ui.spacer();
            block(ui, 30, 10, B);
        })
        .align_children(g::Align::Start);
    });
}

#[test]
fn growing_blocks_share_what_is_left() {
    // 120 less two gaps of 4 is 112, which three cannot share evenly.
    same(
        &[(A, 0, 45, 38, 10), (B, 42, 45, 37, 10), (C, 83, 45, 37, 10)],
        |ui| {
            ui.row(|ui| {
                for color in [A, B, C] {
                    ui.rect().width(Sizing::GROW).height(10).fill(color);
                }
            })
            .gap(4)
            .align_children(g::Align::Start);
        },
    );
}

#[test]
fn a_padded_column_aligned_left() {
    same(
        &[(C, 7, 59, 106, 5), (A, 7, 36, 40, 8), (B, 7, 46, 25, 11)],
        |ui| {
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
        },
    );
}

#[test]
fn a_background_takes_its_content_size() {
    same(&[(D, 40, 39, 40, 22), (A, 45, 44, 30, 12)], |ui| {
        ui.stack(|ui| block(ui, 30, 12, A))
            .padding(Insets::all(5))
            .fill(D);
    });
}

#[test]
fn odd_room_centers_toward_the_start() {
    // 120 - 11 and 100 - 7 are both odd.
    same(&[(B, 54, 46, 11, 7)], |ui| block(ui, 11, 7, B));
}

#[test]
fn a_block_in_a_wider_frame_sits_where_aligned() {
    same(&[(A, 39, 34, 41, 31), (C, 70, 55, 10, 10)], |ui| {
        ui.stack(|ui| block(ui, 10, 10, C))
            .width(41)
            .height(31)
            .align_children(g::Alignment::BOTTOM_RIGHT)
            .fill(A);
    });
}

#[test]
fn wrapped_text_takes_its_widest_line() {
    // Words 24 wide, spaces 3: "aaaa bbbb cccc" wraps at 60 to "aaaa bbbb"
    // (51) and "cccc"; padded, "dd eeee ffff gg" wraps at 56 to "dd eeee"
    // and "ffff gg" (39 each).
    same(
        &[
            (C, 30, 28, 60, 44),
            (B, 38, 48, 43, 24),
            (A, 34, 28, 51, 20),
        ],
        |ui| {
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
        },
    );
}

#[test]
fn room_wrapped_text_leaves_goes_to_its_neighbors() {
    // Offered half of 60, the text wraps to one word a line, 24 wide; the
    // block takes the rest.
    same(&[(A, 30, 35, 24, 30), (B, 54, 45, 36, 10)], |ui| {
        ui.row(|ui| {
            ui.stack(|ui| {
                ui.text("aaaa bbbb cccc");
            })
            .fill(A);
            ui.rect().width(Sizing::GROW).height(10).fill(B);
        })
        .width(60);
    });
}
