//! Painting by damage, against painting everything, and animation: what
//! changed is painted again wherever it is drawn, and what moves is drawn
//! where it moves.

use core::time::Duration;

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{
    Capacity, Config, EditBuffer, EditText, FocusState, Font, Framebuffer, Gui, Insets,
    LineMetrics, Mask, Painter, Rect, Size, Touch, Transition,
};

/// Every cluster 6 wide (a space 3); lines 10 tall. Draws each cluster as a
/// solid block.
struct Blocks;

impl Font for Blocks {
    fn line(&self, _size: u32) -> LineMetrics {
        LineMetrics {
            ascent: 8,
            descent: 2,
            gap: 0,
        }
    }

    fn advance(&self, cluster: &str, _size: u32) -> u32 {
        if cluster == " " { 3 } else { 6 }
    }

    fn draw(&self, cluster: &str, _size: u32, at: Point, color: Rgb565, painter: &mut Painter<'_>) {
        if cluster == " " {
            return;
        }
        let row = [255u8; 5];
        for y in 1..9 {
            painter.coverage_span(Point::new(at.x, at.y + y), &row, color);
        }
    }
}

/// [`Blocks`], each drawn from 2 left of its cell, and 2 above its line.
struct Leaning;

impl Font for Leaning {
    fn line(&self, size: u32) -> LineMetrics {
        Blocks.line(size)
    }

    fn advance(&self, cluster: &str, size: u32) -> u32 {
        Blocks.advance(cluster, size)
    }

    fn draw(&self, cluster: &str, _size: u32, at: Point, color: Rgb565, painter: &mut Painter<'_>) {
        if cluster == " " {
            return;
        }
        let row = [255u8; 5];
        for y in -2..6 {
            painter.coverage_span(Point::new(at.x - 2, at.y + y), &row, color);
        }
    }

    fn overhang(&self, _size: u32) -> Insets {
        Insets {
            left: 2,
            top: 2,
            ..Insets::ZERO
        }
    }
}

static FONT: Blocks = Blocks;

const W: u32 = 120;
const H: u32 = 100;

#[derive(Clone, Debug, Default)]
struct Text(String);

impl AsRef<str> for Text {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl EditText for Text {
    fn splice(&mut self, range: core::ops::Range<usize>, with: &str) -> bool {
        self.0.replace_range(range, with);
        true
    }
}

struct State {
    focus: FocusState,
    n: u32,
    flip: bool,
    field: EditBuffer<Text>,
    screen: fn(&State, &mut Ui<State>),
}

fn config() -> Config<State> {
    Config {
        size: Size::new(W, H),
        background: Rgb565::new(0, 0, 0),
        font: (&FONT, 10),
        build: |state, ui| (state.screen)(state, ui),
        focus: |state| Some(&mut state.focus),
        roles: Role::Button | Role::TextEntry,
        touch_target: None,
        capacity: Capacity {
            nodes: 64,
            bytes: 2048,
            kept: 32,
        },
    }
}

/// A screen painted by damage frame after frame, and checked against
/// painting everything.
struct Rig {
    gui: Gui<State>,
    state: State,
    partial: Vec<u8>,
    now: Duration,
}

impl Rig {
    fn new(screen: fn(&State, &mut Ui<State>)) -> Self {
        let mut gui = Gui::new(config());
        let mut state = State {
            focus: FocusState::new(),
            n: 0,
            flip: false,
            field: EditBuffer::with_text(Text::default()),
            screen,
        };
        gui.settle(&mut state, Duration::ZERO);
        let mut partial = vec![0u8; (W * H * 2) as usize];
        let _ = gui.paint(&state, &mut Framebuffer::new(&mut partial, W, H).unwrap());
        Self {
            gui,
            state,
            partial,
            now: Duration::ZERO,
        }
    }

    /// Changes the state, a frame on.
    fn change(&mut self, change: impl FnOnce(&mut State)) {
        change(&mut self.state);
        self.gui.state_changed();
    }

    /// Settles a frame on and paints what changed; whether that leaves
    /// what painting everything does.
    fn frame(&mut self) -> bool {
        self.now += Duration::from_millis(16);
        self.gui.settle(&mut self.state, self.now);
        let _ = self.gui.paint(
            &self.state,
            &mut Framebuffer::new(&mut self.partial, W, H).unwrap(),
        );
        let mut full = vec![0u8; (W * H * 2) as usize];
        self.gui.damage_all();
        let _ = self
            .gui
            .paint(&self.state, &mut Framebuffer::new(&mut full, W, H).unwrap());
        full == self.partial
    }

    /// The pixel at `x`, `y`, as last painted.
    fn pixel(&self, x: u32, y: u32) -> u16 {
        let i = ((y * W + x) * 2) as usize;
        u16::from_be_bytes([self.partial[i], self.partial[i + 1]])
    }
}

fn red(n: u32) -> Rgb565 {
    Rgb565::new((n % 31) as u8 + 1, 0, 0)
}

const WHITE: Rgb565 = Rgb565::new(31, 63, 31);

fn key(n: u32) -> FocusKey {
    FocusKey(n)
}

#[test]
fn a_canvas_invalidated_frames_in_a_row_is_painted_each_time() {
    fn screen(_: &State, ui: &mut Ui<State>) {
        ui.canvas(0, |s: &State, p: &mut Painter<'_>, r: Rect| {
            p.fill(r, Corners::NONE, red(s.n));
        })
        .size(40, 40)
        .key(key(7));
    }
    let mut rig = Rig::new(screen);
    for i in 1..5 {
        rig.state.n = i;
        rig.gui.invalidate(key(7));
        assert!(rig.frame(), "frame {i}: invalidated canvas not repainted");
    }
    // Two invalidations between paints are one repaint, and nothing after.
    rig.state.n = 9;
    rig.gui.invalidate(key(7));
    rig.gui.invalidate(key(7));
    assert!(rig.frame());
    rig.now += Duration::from_millis(16);
    rig.gui.settle(&mut rig.state, rig.now);
    assert!(!rig.gui.needs_paint());
}

#[test]
fn a_change_of_order_is_painted_beside_other_changes() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.stack(|ui| {
                let a = |ui: &mut Ui<State>| {
                    ui.rect()
                        .size(30, 30)
                        .fill(Rgb565::new(31, 0, 0))
                        .align(Alignment::TOP_LEFT)
                        .key(key(1));
                };
                let b = |ui: &mut Ui<State>| {
                    ui.rect()
                        .size(30, 30)
                        .fill(Rgb565::new(0, 63, 0))
                        .align(Alignment::BOTTOM_RIGHT)
                        .key(key(2));
                };
                if s.flip {
                    b(ui);
                    a(ui);
                } else {
                    a(ui);
                    b(ui);
                }
            })
            .size(50, 50);
            ui.rect().size(10, 10).fill(red(s.n));
            if s.n > 5 {
                ui.rect().size(10, 10).fill(WHITE);
            }
        });
    }
    let mut rig = Rig::new(screen);
    rig.change(|s| s.flip = true);
    assert!(rig.frame(), "swapped alone");
    rig.change(|s| {
        s.flip = false;
        s.n = 5;
    });
    assert!(rig.frame(), "swapped beside a change");
    rig.change(|s| {
        s.flip = true;
        s.n = 6;
    });
    assert!(rig.frame(), "swapped as another item appeared");
}

#[test]
fn a_change_of_padding_alone_is_painted() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.text("Hi")
            .width(100)
            .text_align(TextAlign::Center)
            .pad_right(if s.flip { 40 } else { 0 })
            .pad_bottom(if s.flip { 6 } else { 0 })
            .color(WHITE);
    }
    let mut rig = Rig::new(screen);
    rig.change(|s| s.flip = true);
    rig.now += Duration::from_millis(16);
    rig.gui.settle(&mut rig.state, rig.now);
    assert!(rig.gui.needs_paint());
    assert!(rig.frame(), "right and bottom padding");
}

#[test]
fn text_spilling_out_of_its_node_is_painted_again() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.rect().size(30, 10).fill(red(s.n));
            // Three lines, centered down 10.
            ui.text("WWWWWWWWWWWW").size(30, 10).color(WHITE);
            ui.rect().size(30, 10).fill(red(s.n + 1));
        })
        .align(Alignment::TOP_LEFT);
    }
    let mut rig = Rig::new(screen);
    assert_ne!(rig.pixel(1, 2), 0, "the text spills over the rect");
    rig.change(|s| s.n = 3);
    assert!(rig.frame(), "spilled text erased by its neighbors' damage");
    rig.change(|s| s.n = 4);
    assert!(rig.frame());
}

#[test]
fn glyphs_that_overhang_are_painted_again() {
    static LEANING: Leaning = Leaning;
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.rect().size(30, 10).fill(red(s.n));
            ui.row(|ui| {
                ui.rect().size(10, 10).fill(red(s.n));
                ui.text("AB").font(&LEANING, 10).color(WHITE);
            });
        });
    }
    let mut rig = Rig::new(screen);
    rig.change(|s| s.n = 3);
    assert!(
        rig.frame(),
        "overhanging glyphs erased by their neighbors' damage"
    );
}

#[test]
fn an_image_larger_than_its_node_is_painted_again() {
    static MASK: Mask = Mask::new(20, 20, &[0xff; 200]);
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.rect().size(30, 10).fill(red(s.n));
            ui.mask(&MASK).size(10, 10).color(WHITE);
        });
    }
    let mut rig = Rig::new(screen);
    rig.change(|s| s.n = 3);
    assert!(rig.frame(), "the image erased by its neighbor's damage");
}

#[test]
fn a_canvas_draws_only_within_its_node() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.rect().size(30, 10).fill(red(s.n));
            ui.canvas(0, |_: &State, p: &mut Painter<'_>, r: Rect| {
                p.fill(r.outset(Insets::all(5)), Corners::NONE, WHITE);
            })
            .size(20, 20);
        })
        .align(Alignment::TOP_LEFT)
        .align_children(Align::Start);
    }
    let mut rig = Rig::new(screen);
    assert_ne!(rig.pixel(0, 12), 0, "the canvas draws");
    assert_eq!(rig.pixel(0, 8), 0x0800, "within its node");
    rig.change(|s| s.n = 3);
    assert!(rig.frame());
}

#[test]
fn a_placeholder_wider_than_its_field_is_painted_again() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.text_field(key(1), &s.field, |s: &mut State| Some(&mut s.field))
                .placeholder("A long placeholder", WHITE)
                .size(30, 10);
            ui.rect().size(10, 10).fill(red(s.n)).margin_x(40);
        })
        .align_children(Align::Start);
    }
    let mut rig = Rig::new(screen);
    rig.change(|s| s.n = 3);
    assert!(
        rig.frame(),
        "the placeholder erased by its neighbor's damage"
    );
}

/// A field in the top-left corner, at most three lines tall, with an inset
/// placeholder and a scroll bar of its own colors.
fn inset_field(s: &State, ui: &mut Ui<State>) {
    ui.column(|ui| {
        ui.text_field(key(1), &s.field, |s: &mut State| Some(&mut s.field))
            .placeholder("Ab", WHITE)
            .placeholder_inset(4)
            .max_lines(3)
            .scroll_bar(red(5), red(20))
            .width(60);
    })
    .font(&FONT, 10)
    .align_children(Align::Start)
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// D-D: the placeholder begins its inset right of where the text would,
/// and is erased by damage once editing starts.
#[test]
fn an_inset_placeholder_is_painted_and_erased_by_damage() {
    let mut rig = Rig::new(inset_field);
    let at = rig.gui.rect_of(key(1)).expect("the field").origin;
    let (x, y) = (at.x as u32, at.y as u32);
    // The first block, from x + 4 to x + 9, and nothing before it.
    assert_eq!(rig.pixel(x + 3, y + 4), 0);
    assert_eq!(rig.pixel(x + 4, y + 4), 0xffff);
    assert_eq!(rig.pixel(x + 8, y + 4), 0xffff);
    assert_eq!(rig.pixel(x + 9, y + 4), 0);
    rig.change(|s| s.focus.request(key(1)));
    assert!(rig.frame());
    assert_eq!(rig.gui.select(&mut rig.state), KeyResponse::Handled);
    assert!(rig.frame(), "the placeholder erased as editing starts");
    assert_eq!(rig.pixel(x + 6, y + 4), 0);
    _ = rig.gui.key(&mut rig.state, Key::Character('a'));
    assert!(rig.frame(), "the text typed in its place");
    assert_eq!(rig.pixel(x + 4, y + 4), 0xffff, "the text at the origin");
    assert_eq!(rig.pixel(x + 12, y + 4), 0, "no placeholder after it");
}

/// D-E: text past the field's three lines shows a scroll bar in the colors
/// given, its thumb over the lines shown at the end, painted by damage.
#[test]
fn a_fields_scroll_bar_takes_its_colors() {
    let mut rig = Rig::new(inset_field);
    rig.change(|s| s.field = EditBuffer::with_text(Text("a\nb\nc\nd\ne".into())));
    assert!(rig.frame());
    let field = rig.gui.rect_of(key(1)).expect("the field");
    assert_eq!(field.size.height, 30);
    // The bar's middle column, near its top and near its bottom.
    let x = (field.right() - 2) as u32;
    let top = field.origin.y as u32;
    let raw = |c: Rgb565| {
        use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
        RawU16::from(c).into_inner()
    };
    assert_eq!(rig.pixel(x, top + 3), raw(red(5)), "the track");
    assert_eq!(rig.pixel(x, top + 27), raw(red(20)), "the thumb");
    // Back to two lines, the bar goes.
    rig.change(|s| s.field = EditBuffer::with_text(Text("a\nb".into())));
    assert!(rig.frame());
    assert_eq!(rig.pixel(x, top + 3), 0);
}

#[test]
fn an_animation_paints_by_damage_what_it_paints_in_full() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.stack(|ui| {
            ui.rect().size(80, 60).fill(Rgb565::new(0, 0, 10));
            ui.stack(|ui| {
                ui.text("Hello there").color(if s.flip {
                    Rgb565::new(31, 0, 0)
                } else {
                    Rgb565::new(0, 63, 0)
                });
            })
            .fill(Rgb565::new(10, 10, 10))
            .opacity(if s.flip { 100 } else { 255 })
            .align(if s.flip {
                Alignment::BOTTOM_RIGHT
            } else {
                Alignment::TOP_LEFT
            })
            .key(key(9))
            .animation(Animation::ease_in_out(Duration::from_millis(200)));
        })
        .size(80, 60)
        .clip();
    }
    let mut rig = Rig::new(screen);
    for round in 0..3 {
        rig.change(|s| s.flip = !s.flip);
        let mut frames = 0;
        loop {
            assert!(rig.frame(), "round {round} frame {frames}");
            frames += 1;
            // Turned back halfway, the second time.
            if round == 1 && frames == 4 {
                rig.change(|s| s.flip = !s.flip);
            }
            if rig.gui.next_frame().is_none() {
                break;
            }
            assert!(frames < 100);
        }
    }
}

/// A column moving across a stack, which gains a row as it starts.
fn moving_column(s: &State, ui: &mut Ui<State>) {
    ui.stack(|ui| {
        ui.rect().size(100, 80);
        ui.column(|ui| {
            if s.n > 0 {
                ui.text("Top").key(key(22));
            }
            ui.text("Row").key(key(20));
            if s.flip {
                ui.text("New").key(key(21));
            }
        })
        .fill(Rgb565::new(10, 10, 10))
        .align(if s.flip {
            Alignment::BOTTOM_RIGHT
        } else {
            Alignment::TOP_LEFT
        })
        .key(key(19))
        .animation(Animation::linear(Duration::from_millis(200)));
    })
    .size(100, 80)
    .align(Alignment::TOP_LEFT);
}

/// Where the node under `child` is drawn from the column's top left.
fn in_column(rig: &Rig, child: u32) -> Point {
    let parent = rig.gui.rect_of(key(19)).unwrap();
    rig.gui.rect_of(key(child)).unwrap().origin - parent.origin
}

#[test]
fn what_appears_in_a_moving_node_moves_with_it() {
    let mut rig = Rig::new(moving_column);
    rig.change(|s| s.flip = true);
    for frame in 0..20 {
        assert!(rig.frame(), "frame {frame}");
        assert_eq!(in_column(&rig, 20), Point::new(0, 0), "frame {frame}");
        assert_eq!(in_column(&rig, 21), Point::new(0, 10), "frame {frame}");
    }
    assert_eq!(rig.gui.next_frame(), None);
    assert_eq!(rig.gui.rect_of(key(19)).unwrap().bottom(), 80);
}

#[test]
fn a_child_moved_while_its_parent_moves_arrives_with_it() {
    let mut rig = Rig::new(moving_column);
    rig.change(|s| s.flip = true);
    for _ in 0..4 {
        rig.frame();
    }
    // A row above moves the rest down within the column, mid-motion.
    rig.change(|s| s.n = 1);
    let mut frames = 0;
    loop {
        assert!(rig.frame());
        frames += 1;
        let parent = rig.gui.rect_of(key(19)).unwrap();
        if parent.bottom() == 80 {
            break;
        }
        assert!(frames < 100);
    }
    // Both arrive together, on the parent's time.
    assert_eq!(in_column(&rig, 20), Point::new(0, 10), "{frames} frames");
    assert_eq!(rig.gui.next_frame(), None);
}

const FADE: Duration = Duration::from_millis(160);

/// A white card over the top left that fades, while `flip`.
fn faded_card(s: &State, ui: &mut Ui<State>) {
    ui.rect().size(10, 10);
    if s.flip {
        ui.floating(|ui| {
            ui.rect().size(20, 20).fill(WHITE);
        })
        .align(Alignment::TOP_LEFT)
        .fade(Animation::linear(FADE));
    }
}

/// Frames until nothing moves, each checked against painting everything;
/// the pixel at `x`, `y` in each.
fn until_still(rig: &mut Rig, x: u32, y: u32) -> Vec<u16> {
    let mut seen = Vec::new();
    while rig.gui.next_frame().is_some() {
        assert!(rig.frame(), "frame {}", seen.len());
        seen.push(rig.pixel(x, y));
        assert!(seen.len() < 100);
    }
    seen
}

/// A rig with the card open, settled.
fn opened(screen: fn(&State, &mut Ui<State>)) -> Rig {
    let mut rig = Rig::new(screen);
    rig.change(|s| s.flip = true);
    assert!(rig.frame());
    until_still(&mut rig, 5, 5);
    rig
}

#[test]
fn a_floating_layer_fades_in_and_out() {
    let mut rig = Rig::new(faded_card);
    rig.change(|s| s.flip = true);
    assert!(rig.frame());
    // From nothing, through less than all of it, to all of it.
    let mut seen = vec![rig.pixel(5, 5)];
    seen.extend(until_still(&mut rig, 5, 5));
    assert_eq!(seen.len(), 11, "{seen:x?}");
    assert_eq!(seen[0], 0);
    assert!(seen[5] != 0 && seen[5] != 0xffff, "{seen:x?}");
    assert_eq!(seen[10], 0xffff);
    // Closed, it shows as it last did, then fades to nothing.
    let open = rig.partial.clone();
    rig.change(|s| s.flip = false);
    assert!(rig.frame());
    assert!(rig.partial == open, "the close is not continuous");
    let mut seen = vec![rig.pixel(5, 5)];
    seen.extend(until_still(&mut rig, 5, 5));
    assert_eq!(seen.len(), 11, "{seen:x?}");
    assert_eq!(seen[0], 0xffff);
    assert!(seen[5] != 0 && seen[5] != 0xffff, "{seen:x?}");
    assert!(seen.windows(2).all(|w| w[1] <= w[0]), "{seen:x?}");
    assert_eq!(seen[10], 0);
    assert!(rig.partial.iter().all(|&b| b == 0));
    // Then all is quiet.
    rig.now += Duration::from_millis(16);
    rig.gui.settle(&mut rig.state, rig.now);
    assert_eq!(rig.gui.next_frame(), None);
    assert!(!rig.gui.needs_paint());
    assert_eq!(rig.gui.stats().dropped, 0);
    // Opened again, it fades in again.
    rig.change(|s| s.flip = true);
    assert!(rig.frame());
    assert!(rig.frame());
    assert_ne!(rig.pixel(5, 5), 0xffff);
}

#[test]
fn a_closed_layer_takes_no_input() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.button(key(1), |_, _| {})
            .size(30, 10)
            .on_press(|s: &mut State| s.n += 1);
        if s.flip {
            ui.floating(|ui| {
                ui.button(key(2), |_, _| {})
                    .size(20, 10)
                    .on_press(|s: &mut State| s.n += 100);
            })
            .fill(WHITE)
            .align(Alignment::BOTTOM_RIGHT)
            .modal()
            .fade(Animation::linear(FADE));
        }
    }
    let mut rig = opened(screen);
    assert_eq!(rig.state.focus.current(), Some(key(2)));
    rig.change(|s| s.flip = false);
    assert!(rig.frame());
    // Focus is beneath from the frame it closes, while it still shows.
    assert_eq!(rig.state.focus.current(), Some(key(1)));
    assert_eq!(rig.pixel(W - 4, H - 4), 0xffff);
    assert!(rig.gui.next_frame().is_some());
    // As it fades, keys and touches reach what is beneath.
    assert_eq!(
        rig.gui.key(&mut rig.state, Key::Enter),
        KeyResponse::Handled
    );
    assert_eq!(rig.state.n, 1);
    assert!(rig.frame());
    let target = rig.gui.rect_of(key(1)).unwrap();
    let at = Point::new(target.origin.x + 4, target.origin.y + 4);
    let t = rig.now;
    rig.gui
        .touch(&mut rig.state, Touch::new(0, Phase::Began, at), t);
    rig.gui.touch(
        &mut rig.state,
        Touch::new(0, Phase::Ended, at),
        t + Duration::from_millis(40),
    );
    rig.now += Duration::from_millis(40);
    assert!(rig.frame());
    assert_eq!(rig.state.n, 2);
    // A touch where it was is no longer going back, nor pressing it.
    let card = Point::new(W as i32 - 4, H as i32 - 4);
    let t = rig.now;
    rig.gui
        .touch(&mut rig.state, Touch::new(0, Phase::Began, card), t);
    rig.gui.touch(
        &mut rig.state,
        Touch::new(0, Phase::Ended, card),
        t + Duration::from_millis(40),
    );
    assert!(rig.frame());
    assert_eq!(rig.state.n, 2);
    until_still(&mut rig, 5, 5);
}

#[test]
fn a_new_screen_cuts_a_fade_out() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.screen(1, s.n, Transition::Cut);
        ui.rect().size(10, 10).fill(red(s.n));
        faded_card(s, ui);
    }
    let mut rig = opened(screen);
    rig.change(|s| {
        s.flip = false;
        s.n = 1;
    });
    assert!(rig.frame());
    assert_eq!(rig.gui.next_frame(), None);
    // As a fresh engine paints the new screen.
    let mut fresh = Rig::new(screen);
    fresh.change(|s| s.n = 1);
    assert!(fresh.frame());
    assert!(fresh.partial == rig.partial);
}

#[test]
fn a_fresh_buffer_at_the_close_cuts() {
    let mut rig = opened(faded_card);
    rig.change(|s| s.flip = false);
    rig.gui.damage_all();
    assert!(rig.frame());
    assert_eq!(rig.pixel(5, 5), 0);
    assert_eq!(rig.gui.next_frame(), None);
}

#[test]
fn what_lies_beneath_changes_as_it_fades() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.rect().size(W, H).fill(red(s.n));
        faded_card(s, ui);
    }
    let mut rig = opened(screen);
    rig.change(|s| s.flip = false);
    assert!(rig.frame());
    let mut frames = 0;
    while rig.gui.next_frame().is_some() {
        rig.change(|s| s.n += 1);
        assert!(rig.frame(), "frame {frames}");
        frames += 1;
        assert!(frames < 100);
    }
    assert_eq!(frames, 10);
    // No trace of it: beneath it is as beside it.
    assert_eq!(rig.pixel(5, 5), rig.pixel(60, 60));
    assert_ne!(rig.pixel(5, 5), 0);
}

#[test]
fn a_second_close_while_fading() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.rect().size(10, 10);
        for (bit, align) in [(1, Alignment::TOP_LEFT), (2, Alignment::BOTTOM_RIGHT)] {
            if s.n & bit != 0 {
                ui.floating(|ui| {
                    ui.rect().size(20, 20).fill(WHITE);
                })
                .key(key(10 + bit))
                .align(align)
                .fade(Animation::linear(FADE));
            }
        }
    }
    let mut rig = Rig::new(screen);
    rig.change(|s| s.n = 3);
    assert!(rig.frame());
    until_still(&mut rig, 5, 5);
    rig.change(|s| s.n = 2);
    for _ in 0..3 {
        assert!(rig.frame());
    }
    let first = rig.pixel(5, 5);
    assert!(first != 0 && first != 0xffff, "{first:x}");
    // The second closes into what is left of the first.
    let before = rig.partial.clone();
    rig.change(|s| s.n = 0);
    assert!(rig.frame());
    assert!(rig.partial == before, "the second close is not continuous");
    let seen = until_still(&mut rig, W - 5, H - 5);
    assert_eq!(seen.len(), 10, "{seen:x?}");
    assert!(rig.partial.iter().all(|&b| b == 0));
    assert_eq!(rig.gui.stats().dropped, 0);
}

#[test]
fn reopened_while_fading() {
    let mut rig = opened(faded_card);
    rig.change(|s| s.flip = false);
    for _ in 0..4 {
        assert!(rig.frame());
    }
    rig.change(|s| s.flip = true);
    let seen = until_still(&mut rig, 5, 5);
    assert_eq!(*seen.last().unwrap(), 0xffff, "{seen:x?}");
    assert_eq!(rig.gui.next_frame(), None);
}

#[test]
fn a_layer_faded_out_by_the_app_leaves_no_ghost() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.rect().size(10, 10);
        if s.flip {
            ui.floating(|ui| {
                ui.rect().size(20, 20).fill(WHITE);
            })
            .align(Alignment::TOP_LEFT)
            .fade(Animation::linear(FADE))
            .animation(Animation::linear(FADE))
            .opacity(if s.n == 1 { 0 } else { 255 });
        }
    }
    let mut rig = opened(screen);
    rig.change(|s| s.n = 1);
    let seen = until_still(&mut rig, 5, 5);
    assert_eq!(*seen.last().unwrap(), 0, "{seen:x?}");
    rig.change(|s| s.flip = false);
    assert!(rig.frame());
    assert_eq!(rig.gui.next_frame(), None);
}

const GREEN: Rgb565 = Rgb565::new(0, 63, 0);
const BLUE: Rgb565 = Rgb565::new(0, 0, 31);

/// The red and green of a pixel as painted.
fn red_of(pixel: u16) -> u16 {
    pixel >> 11
}

fn green_of(pixel: u16) -> u16 {
    (pixel >> 5) & 63
}

/// A plain green bar over the top left, 30 by 10, under `key`.
fn green_bar(ui: &mut Ui<State>, key: FocusKey) {
    ui.floating(|ui| {
        ui.rect().size(30, 10).fill(GREEN);
    })
    .key(key)
    .align(Alignment::TOP_LEFT);
}

/// A white card over the top left, 20 by 20, that fades, under `key`.
fn white_card(ui: &mut Ui<State>, key: FocusKey) {
    ui.floating(|ui| {
        ui.rect().size(20, 20).fill(WHITE);
    })
    .key(key)
    .align(Alignment::TOP_LEFT)
    .fade(Animation::linear(FADE));
}

/// Under one key: nothing (`n` 0), the white card that fades (1), or the
/// green bar, which does not (2). The bar covers the card's top half.
fn one_place(s: &State, ui: &mut Ui<State>) {
    ui.rect().size(10, 10);
    match s.n {
        1 => white_card(ui, key(30)),
        2 => green_bar(ui, key(30)),
        _ => {}
    }
}

/// The frame a fresh engine paints of `screen` showing `n`, once it is
/// still.
fn fresh_of(screen: fn(&State, &mut Ui<State>), n: u32) -> Vec<u8> {
    let mut fresh = Rig::new(screen);
    fresh.change(|s| s.n = n);
    assert!(fresh.frame());
    until_still(&mut fresh, 5, 5);
    fresh.partial
}

/// A faded layer whose place a plain one takes under its key fades out
/// beneath it, the plain one showing at once over it.
#[test]
fn a_plain_layer_taking_a_faded_ones_place_shows_over_it_as_it_fades() {
    let mut rig = Rig::new(one_place);
    rig.change(|s| s.n = 1);
    assert!(rig.frame());
    until_still(&mut rig, 5, 5);
    rig.change(|s| s.n = 2);
    assert!(rig.frame());
    // The bar at once, over all the card; below it the card as it was.
    assert_eq!(rig.pixel(5, 5), 0x07E0);
    assert_eq!(rig.pixel(5, 15), 0xffff);
    let mut under = Vec::new();
    while rig.gui.next_frame().is_some() {
        assert!(rig.frame(), "frame {}", under.len());
        assert_eq!(rig.pixel(5, 5), 0x07E0, "the card over the bar");
        under.push(rig.pixel(5, 15));
        assert!(under.len() < 100);
    }
    assert_eq!(under.len(), 10, "{under:x?}");
    assert!(under[4] != 0 && under[4] != 0xffff, "{under:x?}");
    assert!(under.windows(2).all(|w| w[1] <= w[0]), "{under:x?}");
    assert!(rig.partial == fresh_of(one_place, 2));
    assert_eq!(rig.gui.stats().dropped, 0);
}

/// A plain layer whose place a faded one takes under its key fades out
/// beneath it as the faded one fades in over it.
#[test]
fn a_faded_layer_taking_a_plain_ones_place_cross_fades() {
    let mut rig = Rig::new(one_place);
    rig.change(|s| s.n = 2);
    assert!(rig.frame());
    assert_eq!(rig.gui.next_frame(), None);
    rig.change(|s| s.n = 1);
    assert!(rig.frame());
    // The bar as it was; the card not yet.
    assert_eq!(rig.pixel(5, 5), 0x07E0);
    assert_eq!(rig.pixel(25, 5), 0x07E0);
    let mut frames = 0;
    while rig.gui.next_frame().is_some() {
        assert!(rig.frame(), "frame {frames}");
        frames += 1;
        assert!(frames < 100);
        let (over, card, bar) = (rig.pixel(5, 5), rig.pixel(5, 15), rig.pixel(25, 5));
        if frames == 5 {
            // Halfway, both show: the bar beside the card, and under it.
            assert!(bar != 0 && bar != 0x07E0, "{bar:x}");
            assert!(card != 0 && card != 0xffff, "{card:x}");
            assert!(green_of(over) > green_of(card), "{over:x} {card:x}");
        }
        // The card lies over the bar: its red is as it is over nothing.
        assert_eq!(red_of(over), red_of(card), "{over:x} {card:x}");
    }
    assert_eq!(frames, 10);
    assert!(rig.partial == fresh_of(one_place, 1));
    // Plain to nothing, nothing fades; from nothing and to nothing the
    // card fades.
    rig.change(|s| s.n = 2);
    assert!(rig.frame());
    until_still(&mut rig, 5, 5);
    rig.change(|s| s.n = 0);
    assert!(rig.frame());
    assert_eq!(rig.gui.next_frame(), None);
    assert!(
        rig.partial == fresh_of(one_place, 0),
        "the bar left a ghost"
    );
    rig.change(|s| s.n = 1);
    assert!(rig.frame());
    assert_eq!(rig.pixel(5, 5), 0);
    let seen = until_still(&mut rig, 5, 5);
    assert_eq!(*seen.last().unwrap(), 0xffff, "{seen:x?}");
    rig.change(|s| s.n = 0);
    assert!(rig.frame());
    let seen = until_still(&mut rig, 5, 5);
    assert_eq!(seen.len(), 10, "{seen:x?}");
    assert!(seen[4] != 0 && seen[4] != 0xffff, "{seen:x?}");
    assert!(rig.partial == fresh_of(one_place, 0));
    assert_eq!(rig.gui.stats().dropped, 0);
}

/// The white card (bit 1) and the green bar under its own key (bit 2):
/// the bar is built after the card, so lies over it.
fn card_and_bar(s: &State, ui: &mut Ui<State>) {
    ui.rect().size(10, 10);
    if s.n & 1 != 0 {
        white_card(ui, key(31));
    }
    if s.n & 2 != 0 {
        green_bar(ui, key(32));
    }
}

/// A plain layer opened as a card fades out shows at once, over what is
/// left of the card.
#[test]
fn a_plain_layer_opened_as_a_card_fades_out_shows_over_it() {
    let mut rig = Rig::new(card_and_bar);
    rig.change(|s| s.n = 1);
    assert!(rig.frame());
    until_still(&mut rig, 5, 5);
    rig.change(|s| s.n = 2);
    assert!(rig.frame());
    let mut under = vec![rig.pixel(5, 15)];
    assert_eq!(rig.pixel(5, 5), 0x07E0);
    while rig.gui.next_frame().is_some() {
        assert!(rig.frame(), "frame {}", under.len());
        assert_eq!(rig.pixel(5, 5), 0x07E0, "the card over the bar");
        under.push(rig.pixel(5, 15));
        assert!(under.len() < 100);
    }
    assert_eq!(under.len(), 11, "{under:x?}");
    assert!(under[5] != 0 && under[5] != 0xffff, "{under:x?}");
    assert!(rig.partial == fresh_of(card_and_bar, 2));
}

/// Over the green bar (bit 1), the white card (bit 2), and a blue bar
/// down the left (bit 4), built in that order.
fn three_layers(s: &State, ui: &mut Ui<State>) {
    ui.rect().size(10, 10);
    if s.n & 1 != 0 {
        green_bar(ui, key(33));
    }
    if s.n & 2 != 0 {
        white_card(ui, key(34));
    }
    if s.n & 4 != 0 {
        ui.floating(|ui| {
            ui.rect().size(10, 30).fill(BLUE);
        })
        .key(key(35))
        .align(Alignment::TOP_LEFT);
    }
}

/// A layer that was beneath a card as it closed stays beneath what is
/// left of it, while one opened as it closed shows over it.
#[test]
fn a_layer_beneath_a_closing_card_stays_beneath_its_ghost() {
    let mut rig = Rig::new(three_layers);
    rig.change(|s| s.n = 3);
    assert!(rig.frame());
    until_still(&mut rig, 5, 5);
    assert_eq!(rig.pixel(15, 5), 0xffff);
    rig.change(|s| s.n = 5);
    assert!(rig.frame());
    assert_eq!(rig.pixel(15, 5), 0xffff, "the bar beneath shows through");
    let mut frames = 0;
    while rig.gui.next_frame().is_some() {
        assert!(rig.frame(), "frame {frames}");
        frames += 1;
        assert!(frames < 100);
        // The blue bar, opened as it closed, at once, over all of it.
        assert_eq!(rig.pixel(5, 15), 0x001F, "frame {frames}");
        let (over_bar, alone) = (rig.pixel(15, 5), rig.pixel(15, 15));
        if frames < 10 {
            assert_ne!(over_bar, 0x07E0, "the green bar over the card");
            assert_eq!(red_of(over_bar), red_of(alone), "{over_bar:x} {alone:x}");
        }
    }
    assert_eq!(frames, 10);
    assert!(rig.partial == fresh_of(three_layers, 5));
    assert_eq!(rig.gui.stats().dropped, 0);
}

/// A fresh framebuffer, damaged whole, is painted whole though a settle
/// comes between.
#[test]
fn damage_all_outlasts_a_settle() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.rect().size(40, 40).fill(red(s.n));
    }
    let mut rig = Rig::new(screen);
    let mut fresh = vec![0xAAu8; (W * H * 2) as usize];
    rig.gui.damage_all();
    rig.now += Duration::from_millis(16);
    rig.gui.settle(&mut rig.state, rig.now);
    let _ = rig
        .gui
        .paint(&rig.state, &mut Framebuffer::new(&mut fresh, W, H).unwrap());
    assert!(fresh == rig.partial, "damage_all was lost to the settle");
}

/// D-A: rows easing to where a row that changed height moved them are
/// painted by damage as they are in full, frame by frame, and a slide
/// turned back halfway too.
#[test]
fn sliding_rows_paint_by_damage_what_they_paint_in_full() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        let options = umsh_embedded_gui::ScrollOptions {
            pin_to_end: Some(0),
            ..umsh_embedded_gui::ScrollOptions::default()
        };
        ui.scroll_with(options, |ui| {
            ui.list(
                10,
                Extent::Natural {
                    estimate: 20,
                    remember: 16,
                },
                |i| key(100 + i as u32),
                |ui, i, row| {
                    let grown = if s.flip && i == 8 { 15 } else { 0 };
                    ui.stack(|ui| {
                        ui.button(row, |ui, _| {
                            ui.text(format_args!("Row {i}"));
                        })
                        .fill(red(i as u32 * 3))
                        .fill_width()
                        .height(20 + grown);
                    })
                    .fill_width();
                },
            )
            .gap(2)
            .row_motion(Animation::ease_out(Duration::from_millis(400)));
        })
        .fill_width()
        .fill_height();
    }
    let mut rig = Rig::new(screen);
    for _ in 0..3 {
        assert!(rig.frame());
    }
    for round in 0..3 {
        rig.change(|s| s.flip = !s.flip);
        let mut frames = 0;
        loop {
            assert!(rig.frame(), "round {round} frame {frames}");
            frames += 1;
            if round == 1 && frames == 6 {
                rig.change(|s| s.flip = !s.flip);
            }
            if rig.gui.next_frame().is_none() {
                break;
            }
            assert!(frames < 100);
        }
        assert!(frames > 20, "round {round}: it slid, {frames} frames");
    }
}

/// D-B: a stack fading in again on a change of value is painted again each
/// frame it fades, by damage as painting everything would, and not once it
/// is done.
#[test]
fn a_fade_on_change_paints_by_damage_until_it_ends() {
    fn screen(s: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.text("Above");
            ui.stack(|ui| {
                for _ in 0..s.n {
                    ui.rect().size(20, 20).fill(WHITE);
                }
            })
            .fade_on_change(s.n, Animation::linear(FADE));
            ui.text("Below");
        })
        .font(&FONT, 10)
        .align_children(Align::Start)
        .fill_width()
        .fill_height();
    }
    let mut rig = Rig::new(screen);
    rig.change(|s| s.n = 1);
    assert!(rig.frame());
    let mut seen = vec![rig.pixel(5, 15)];
    seen.extend(until_still(&mut rig, 5, 15));
    assert_eq!(seen.len(), 11, "{seen:x?}");
    assert_eq!(seen[0], 0);
    assert!(seen[5] != 0 && seen[5] != 0xffff, "{seen:x?}");
    assert!(seen.windows(2).all(|w| w[1] >= w[0]), "{seen:x?}");
    assert_eq!(seen[10], 0xffff);
    // Settled, nothing is painted again.
    rig.now += Duration::from_millis(16);
    rig.gui.settle(&mut rig.state, rig.now);
    assert_eq!(rig.gui.next_frame(), None);
    assert!(!rig.gui.needs_paint());
    // A change mid-fade starts it again, and it ends as it would.
    rig.change(|s| s.n = 2);
    assert!(rig.frame());
    assert!(rig.frame());
    rig.change(|s| s.n = 1);
    assert!(rig.frame());
    assert_eq!(rig.pixel(5, 15), 0);
    let seen = until_still(&mut rig, 5, 15);
    assert_eq!(seen.last(), Some(&0xffff));
    assert_eq!(rig.gui.stats().dropped, 0);
}
