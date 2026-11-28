//! Painting a scroll that moved by moving its pixels: what each frame
//! leaves is what painting everything leaves, byte for byte, with what lies
//! over the scroll, behind it, and in it changing as it moves.

use core::time::Duration;

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{
    Capacity, Config, FocusState, Font, Framebuffer, Gui, LineMetrics, Painter, Rect,
    ScrollOptions, Size, Touch,
};

/// Every cluster 6 wide (a space 3); lines 10 tall. Draws each cluster as a
/// block whose top row is lighter, so a block moved by a row shows.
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
        painter.coverage_span(Point::new(at.x, at.y + 1), &[90; 5], color);
        for y in 2..9 {
            painter.coverage_span(Point::new(at.x, at.y + y), &[255; 5], color);
        }
    }
}

static FONT: Blocks = Blocks;

const W: u32 = 120;
const H: u32 = 100;
const WHITE: Rgb565 = Rgb565::new(31, 63, 31);
const CARD: Rgb565 = Rgb565::new(4, 8, 4);
const FADE: Duration = Duration::from_millis(160);

/// What lies behind the scroll.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Behind {
    Nothing,
    /// A card filling its width, rounded where the scroll does not reach.
    Card,
    /// A card with a border, its corners inside the scroll.
    Bordered,
}

/// What lies over it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Over {
    Nothing,
    /// A chip built after it in the same stack.
    Chip,
    /// A floating card.
    Floating,
    /// A floating card that fades, open while `open`.
    Faded,
}

struct State {
    focus: FocusState,
    rows: usize,
    /// Changes what some rows say.
    n: u32,
    behind: Behind,
    over: Over,
    open: bool,
    /// Rows that hold a canvas.
    canvas: bool,
    /// The scroll runs across.
    across: bool,
    /// Rows short and far apart, so a small step can uncover nothing but
    /// the space between them.
    sparse: bool,
}

fn config() -> Config<State> {
    Config {
        size: Size::new(W, H),
        background: Rgb565::new(0, 0, 0),
        font: (&FONT, 10),
        build: screen,
        focus: |state| Some(&mut state.focus),
        roles: Role::Button.into(),
        touch_target: None,
        capacity: Capacity {
            nodes: 256,
            bytes: 8192,
            kept: 128,
        },
    }
}

fn red(n: u32) -> Rgb565 {
    Rgb565::new((n % 31) as u8 + 1, (n * 7 % 60) as u8, 3)
}

/// How tall row `i` is: some shorter than a line, some most of the view.
fn height(i: usize) -> u32 {
    [12, 30, 18, 55, 24, 9, 40][i % 7]
}

fn row(s: &State, ui: &mut Ui<State>, i: usize, key: FocusKey) {
    let canvas = s.canvas && i % 3 == 1;
    let b = ui.button(key, |ui, _| {
        if i.is_multiple_of(5) {
            ui.text(format_args!("R{i} {}", s.n)).color(WHITE);
        } else {
            ui.text(format_args!("Row {i}")).color(WHITE);
        }
        if canvas {
            ui.canvas(0, |_: &State, p: &mut Painter<'_>, r: Rect| {
                p.fill(
                    Rect::new(r.origin, Size::new(r.size.width / 2, 2)),
                    Corners::NONE,
                    WHITE,
                );
            })
            .size(20, 6);
        }
    });
    let b = b
        .fill(red(i as u32 * 5))
        .height(if s.sparse { 10 } else { height(i) });
    let b = if s.across {
        b.width(30)
    } else {
        b.fill_width()
    };
    if i.is_multiple_of(4) {
        let _ = b.radius(5).border(1, WHITE);
    }
}

fn screen(s: &State, ui: &mut Ui<State>) {
    ui.column(|ui| {
        ui.text("Head").color(WHITE);
        ui.stack(|ui| {
            let options = ScrollOptions {
                across: s.across,
                ..ScrollOptions::default()
            };
            let scroll = ui.scroll_with(options, |ui| {
                if s.across {
                    ui.row(|ui| {
                        for i in 0..s.rows {
                            row(s, ui, i, FocusKey(100 + i as u32));
                        }
                    })
                    .gap(2);
                } else {
                    ui.list(
                        s.rows,
                        Extent::Natural {
                            estimate: 20,
                            remember: 16,
                        },
                        |i| FocusKey(100 + i as u32),
                        |ui, i, key| row(s, ui, i, key),
                    )
                    .gap(if s.sparse { 40 } else { 2 });
                }
            });
            let scroll = scroll
                .fill_width()
                .fill_height()
                .focus_margin(3)
                .focus_scope(Boundary::Stop);
            let _ = match s.behind {
                Behind::Nothing => scroll,
                Behind::Card => scroll.fill(CARD),
                // Rows inset from it, so it shows around them.
                Behind::Bordered => scroll
                    .fill(CARD)
                    .radius(6)
                    .border(2, WHITE)
                    .padding(Insets::all(4)),
            };
            if s.over == Over::Chip {
                ui.text("Chip")
                    .color(Rgb565::new(0, 0, 31))
                    .fill(WHITE)
                    .align(Alignment::TOP_RIGHT);
            }
        })
        .fill_width()
        .height(72)
        .padding(Insets::all(2))
        .fill(if s.behind == Behind::Card {
            CARD
        } else {
            Rgb565::new(0, 0, 0)
        })
        .radius(if s.behind == Behind::Card { 2 } else { 0 });
        ui.text("Foot").color(WHITE);
    })
    .fill_width()
    .fill_height();
    if s.over == Over::Floating || (s.over == Over::Faded && s.open) {
        let card = ui
            .floating(|ui| {
                ui.text("Pop up").color(WHITE);
            })
            .fill(Rgb565::new(0, 20, 10))
            .radius(4)
            .padding(Insets::all(3))
            .align(Alignment::CENTER);
        if s.over == Over::Faded {
            let _ = card.fade(Animation::linear(FADE));
        }
    }
}

/// A screen painted frame after frame by damage, and checked against
/// painting everything each frame.
struct Rig {
    gui: Gui<State>,
    state: State,
    partial: Vec<u8>,
    now: Duration,
    /// Frames painted, and how many of them moved pixels.
    frames: u32,
    moved: u32,
}

impl Rig {
    fn new(change: impl FnOnce(&mut State)) -> Self {
        let mut state = State {
            focus: FocusState::new(),
            rows: 30,
            n: 0,
            behind: Behind::Nothing,
            over: Over::Nothing,
            open: false,
            canvas: false,
            across: false,
            sparse: false,
        };
        change(&mut state);
        let mut rig = Self {
            gui: Gui::new(config()),
            state,
            partial: vec![0u8; (W * H * 2) as usize],
            now: Duration::ZERO,
            frames: 0,
            moved: 0,
        };
        rig.gui.settle(&mut rig.state, rig.now);
        rig.paint("first");
        rig
    }

    /// Paints what changed, then everything into a fresh frame: they must
    /// agree.
    fn paint(&mut self, what: &str) {
        let before = self.partial.clone();
        let needs = self.gui.needs_paint();
        let sent: Vec<Rect> = self
            .gui
            .paint(
                &self.state,
                &mut Framebuffer::new(&mut self.partial, W, H).unwrap(),
            )
            .to_vec();
        let area = |rects: &[Rect]| -> u64 {
            rects
                .iter()
                .map(|r| u64::from(r.size.width) * u64::from(r.size.height))
                .sum()
        };
        // Moved pixels are sent, not painted.
        let painted = self.gui.repainted().to_vec();
        if area(&painted) < area(&sent) {
            self.moved += 1;
        }
        // Everything painted is sent, and every pixel that changed.
        for p in &painted {
            for y in p.origin.y..p.bottom() {
                for x in p.origin.x..p.right() {
                    let at = Point::new(x, y);
                    assert!(
                        sent.iter().any(|s| s.contains(at)),
                        "{what}: {at:?} painted, not sent"
                    );
                }
            }
        }
        assert!(
            needs || before == self.partial,
            "{what}: frame {} changed pixels, yet needed no paint",
            self.frames + 1
        );
        for i in (0..before.len()).step_by(2) {
            if before[i..i + 2] != self.partial[i..i + 2] {
                let at = Point::new((i / 2) as i32 % W as i32, (i / 2) as i32 / W as i32);
                assert!(
                    sent.iter().any(|s| s.contains(at)),
                    "{what}: {at:?} changed, not sent"
                );
            }
        }
        self.frames += 1;
        let mut full = vec![0u8; (W * H * 2) as usize];
        self.gui.damage_all();
        let _ = self
            .gui
            .paint(&self.state, &mut Framebuffer::new(&mut full, W, H).unwrap());
        if let Some(i) = (0..full.len()).find(|&i| full[i] != self.partial[i]) {
            let at = i / 2;
            panic!(
                "{what}: frame {} by damage apart from in full, first at {},{}",
                self.frames,
                at % W as usize,
                at / W as usize
            );
        }
    }

    /// A frame `ms` on.
    fn frame(&mut self, ms: u64, what: &str) {
        self.now += Duration::from_millis(ms);
        self.gui.settle(&mut self.state, self.now);
        self.paint(what);
    }

    /// Frames `ms` apart until nothing moves, with `each` before each.
    fn until_still(&mut self, ms: u64, what: &str, each: &mut dyn FnMut(&mut State) -> bool) {
        let mut frames = 0;
        while self.gui.next_frame().is_some() {
            if each(&mut self.state) {
                self.gui.state_changed();
            }
            self.frame(ms, what);
            frames += 1;
            assert!(frames < 400, "{what}: never still");
        }
    }

    /// Turns `turns` times toward `to`, gliding to rest after each with
    /// frames `ms` apart.
    fn turn(&mut self, to: Move, turns: u32, ms: u64, each: &mut dyn FnMut(&mut State) -> bool) {
        for turn in 0..turns {
            if self.gui.move_focus(&mut self.state, to) != KeyResponse::Handled {
                break;
            }
            self.until_still(ms, &format!("{to:?} turn {turn}"), each);
        }
    }

    /// Down to the end and back, each turn glided at `ms` a frame.
    fn walk(&mut self, ms: u64, each: &mut dyn FnMut(&mut State) -> bool) {
        let moved = self.moved;
        self.turn(Move::Next, 40, ms, each);
        self.turn(Move::Previous, 40, ms, each);
        assert!(
            self.moved > moved + 10,
            "{} of {} frames moved pixels",
            self.moved - moved,
            self.frames
        );
    }

    /// A finger drags from `from` by `step` a frame, `steps` times, and
    /// lets go.
    fn drag(&mut self, from: Point, step: Point, steps: i32) {
        let mut at = from;
        self.gui
            .touch(&mut self.state, Touch::new(0, Phase::Began, at), self.now);
        for i in 0..steps {
            self.now += Duration::from_millis(16);
            at = at + step;
            self.gui
                .touch(&mut self.state, Touch::new(0, Phase::Moved, at), self.now);
            self.gui.settle(&mut self.state, self.now);
            self.paint(&format!("drag step {i}"));
        }
        self.gui
            .touch(&mut self.state, Touch::new(0, Phase::Ended, at), self.now);
        self.until_still(16, "fling", &mut |_| false);
    }
}

fn nothing(_: &mut State) -> bool {
    false
}

#[test]
fn a_glide_moves_pixels_and_paints_what_moving_does_not() {
    for ms in [16, 33, 45, 120] {
        let mut rig = Rig::new(|_| {});
        rig.walk(ms, &mut nothing);
    }
}

#[test]
fn a_glide_behind_a_card_moves_its_pixels_and_one_with_a_border_paints_them() {
    let mut rig = Rig::new(|s| s.behind = Behind::Card);
    rig.walk(33, &mut nothing);
    // A border and its corners lie in the view, which is painted again
    // whole.
    let mut rig = Rig::new(|s| s.behind = Behind::Bordered);
    rig.turn(Move::Next, 40, 33, &mut nothing);
    rig.turn(Move::Previous, 40, 33, &mut nothing);
    assert!(rig.frames > 100, "{} frames", rig.frames);
}

#[test]
fn what_lies_over_a_glide_is_painted_where_it_lies() {
    for over in [Over::Chip, Over::Floating] {
        let mut rig = Rig::new(|s| s.over = over);
        rig.walk(33, &mut nothing);
    }
}

#[test]
fn a_layer_fading_in_and_out_over_a_glide() {
    let mut rig = Rig::new(|s| s.over = Over::Faded);
    // Opened and closed partway through glides, so it fades while they
    // move, and moves start while its ghost fades.
    let mut frame = 0u32;
    let mut toggle = |s: &mut State| {
        frame += 1;
        // In bursts, with stretches between for the glides to rest.
        if frame % 7 == 3 && frame % 70 < 40 {
            s.open = !s.open;
            return true;
        }
        false
    };
    rig.walk(16, &mut toggle);
}

#[test]
fn rows_changing_while_the_glide_moves() {
    let mut rig = Rig::new(|_| {});
    let mut frame = 0u32;
    // What rows say changes every few frames, and the list grows.
    let mut change = |s: &mut State| {
        frame += 1;
        if frame.is_multiple_of(3) {
            s.n += 1;
            if frame.is_multiple_of(9) {
                s.rows += 1;
            }
            return true;
        }
        false
    };
    rig.walk(33, &mut change);
}

#[test]
fn a_drag_both_ways_and_steps_larger_than_the_view() {
    let mut rig = Rig::new(|s| s.behind = Behind::Card);
    // Up and down by a few pixels, by most of the view, and by more than
    // all of it.
    for (step, steps) in [(3, 20), (-3, 20), (40, 4), (-40, 4), (90, 3), (-90, 3)] {
        rig.drag(Point::new(60, 50), Point::new(0, -step), steps);
    }
    assert!(rig.moved > 20, "{} frames moved pixels", rig.moved);
}

#[test]
fn a_canvas_in_a_glide_is_painted_again() {
    let mut rig = Rig::new(|s| s.canvas = true);
    rig.walk(33, &mut nothing);
}

#[test]
fn a_scroll_across_moves_its_pixels_across() {
    let mut rig = Rig::new(|s| {
        s.across = true;
        s.rows = 12;
        s.over = Over::Chip;
    });
    rig.walk(33, &mut nothing);
    rig.drag(Point::new(60, 50), Point::new(-7, 0), 10);
}

#[test]
fn a_frame_that_only_moves_pixels_needs_a_paint() {
    let mut rig = Rig::new(|s| {
        s.behind = Behind::Card;
        s.sparse = true;
    });
    // Small steps through rows far apart: most uncover only space between.
    for (step, steps) in [(1, 60), (-1, 60), (2, 30), (3, 20), (-3, 20)] {
        rig.drag(Point::new(60, 50), Point::new(0, -step), steps);
    }
    assert!(rig.moved > 40, "{} frames moved pixels", rig.moved);
}
