//! The engine end to end, through its public API: screens built, laid out,
//! focused, keyed, touched, and painted, with a font of fixed widths.

use core::time::Duration;

use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{
    Capacity, Config, EditBuffer, EditText, FocusState, Font, Framebuffer, Gui, LineMetrics,
    Painter, Rect, ScrollOptions, Size, Touch, Transition,
};

/// Every cluster 6 wide (a space 3); lines 10 tall. Draws each cluster as a
/// solid block, so painting is visible.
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

static FONT: Blocks = Blocks;

const W: u32 = 120;
const H: u32 = 100;

/// A field's text.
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
    presses: u32,
    backs: u32,
    /// Times a finger held on a button did its hold.
    holds: u32,
    items: usize,
    flag: bool,
    field: EditBuffer<Text>,
    /// What the field last said of its editing.
    active: Option<bool>,
    /// A list's rows, by the ids their keys are made from.
    ids: Vec<u32>,
    extent: Extent,
    row_height: u32,
    gap: u32,
    /// A scroll's padding, top and bottom.
    pad: (u32, u32),
    /// The pin generation of a pinned scroll.
    generation: u32,
    /// The drags a node was told of: phase, where, and `changed`.
    drags: Vec<(Phase, Point, bool)>,
    /// Rows taller than `row_height`, and rows with room at their tops:
    /// by id, how much.
    grown: Vec<(u32, u32)>,
    insets: Vec<(u32, u32)>,
    screen: fn(&State, &mut Ui<State>),
}

impl State {
    fn new(screen: fn(&State, &mut Ui<State>)) -> Self {
        Self {
            focus: FocusState::new(),
            presses: 0,
            backs: 0,
            holds: 0,
            items: 0,
            flag: false,
            field: EditBuffer::with_text(Text::default()),
            active: None,
            ids: Vec::new(),
            extent: Extent::Fixed(20),
            row_height: 20,
            gap: 0,
            pad: (0, 0),
            generation: 0,
            drags: Vec::new(),
            grown: Vec::new(),
            insets: Vec::new(),
            screen,
        }
    }

    /// A list of `len` rows, each `height` tall, laid out as `extent` says.
    fn list(screen: fn(&State, &mut Ui<State>), len: u32, extent: Extent, height: u32) -> Self {
        Self {
            ids: (0..len).collect(),
            extent,
            row_height: height,
            ..Self::new(screen)
        }
    }

    fn press(&mut self) {
        self.presses += 1;
    }

    fn back(&mut self) -> bool {
        self.backs += 1;
        true
    }

    fn hold(&mut self) {
        self.holds += 1;
    }
}

fn config() -> Config<State> {
    config_for(64)
}

fn config_for(nodes: usize) -> Config<State> {
    Config {
        size: Size::new(W, H),
        background: Rgb565::new(0, 0, 0),
        font: (&FONT, 10),
        build: |state, ui| (state.screen)(state, ui),
        focus: |state| Some(&mut state.focus),
        roles: Role::Button | Role::TextEntry,
        touch_target: None,
        capacity: Capacity {
            nodes,
            bytes: 4096,
            kept: 64,
        },
    }
}

fn key(n: u32) -> FocusKey {
    FocusKey(n)
}

fn three_buttons(_: &State, ui: &mut Ui<State>) {
    ui.column(|ui| {
        for i in 0..3 {
            let focused = ui.interaction(key(i)).focused;
            ui.button(key(i), |ui, _| {
                ui.text("Row");
            })
            .height(20)
            .fill_width()
            .radius(4)
            .when(focused, |b| {
                b.fill(Rgb565::new(0, 20, 31))
                    .border(2, Rgb565::new(31, 63, 31))
            })
            .on_press(State::press);
        }
    })
    .font(&FONT, 10)
    .fill_width()
    .gap(4)
    .pad_x(5)
    .focus_scope(Boundary::Stop)
    .on_back(State::back);
}

fn settled(screen: fn(&State, &mut Ui<State>)) -> (Gui<State>, State) {
    let mut gui = Gui::new(config());
    let mut state = State::new(screen);
    gui.settle(&mut state, Duration::ZERO);
    (gui, state)
}

fn rect(x: i32, y: i32, w: u32, h: u32) -> Rect {
    Rect::new(Point::new(x, y), Size::new(w, h))
}

#[test]
fn column_lays_out_buttons() {
    let (gui, _) = settled(three_buttons);
    // The column is centered on the screen by the root stack; it fills its
    // width, and its height is its rows'.
    let column_h = 3 * 20 + 2 * 4;
    let top = (H as i32 - column_h) / 2;
    assert_eq!(gui.rect_of(key(0)), Some(rect(5, top, W - 10, 20)));
    assert_eq!(gui.rect_of(key(1)), Some(rect(5, top + 24, W - 10, 20)));
    assert_eq!(gui.rect_of(key(2)), Some(rect(5, top + 48, W - 10, 20)));
}

#[test]
fn focus_lands_first_and_stops_at_the_edges() {
    let (mut gui, mut state) = settled(three_buttons);
    assert_eq!(state.focus.current(), Some(key(0)));
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    assert_eq!(state.focus.current(), Some(key(1)));
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Ignored);
    assert_eq!(state.focus.current(), Some(key(2)));
}

#[test]
fn a_request_moves_focus_when_it_settles() {
    let (mut gui, mut state) = settled(three_buttons);
    state.focus.request(key(2));
    gui.state_changed();
    gui.settle(&mut state, Duration::from_millis(16));
    assert_eq!(state.focus.current(), Some(key(2)));
    assert_eq!(state.focus.pending(), None);
    // A request for a key nothing holds is dropped, and focus stays.
    state.focus.request(key(99));
    gui.state_changed();
    gui.settle(&mut state, Duration::from_millis(32));
    assert_eq!(state.focus.current(), Some(key(2)));
    assert_eq!(state.focus.pending(), None);
}

#[test]
fn enter_presses_and_backspace_goes_back() {
    let (mut gui, mut state) = settled(three_buttons);
    assert_eq!(gui.key(&mut state, Key::Enter), KeyResponse::Handled);
    assert_eq!(state.presses, 1);
    assert_eq!(gui.key(&mut state, Key::Backspace), KeyResponse::Handled);
    assert_eq!(state.backs, 1);
    assert_eq!(gui.key(&mut state, Key::Escape), KeyResponse::Ignored);
}

#[test]
fn a_tap_focuses_and_presses() {
    let (mut gui, mut state) = settled(three_buttons);
    let target = gui.rect_of(key(2)).unwrap();
    let at = Point::new(target.origin.x + 4, target.origin.y + 4);
    let t = Duration::from_millis(100);
    gui.touch(&mut state, Touch::new(0, Phase::Began, at), t);
    gui.touch(
        &mut state,
        Touch::new(0, Phase::Ended, at),
        t + Duration::from_millis(80),
    );
    gui.settle(&mut state, t + Duration::from_millis(96));
    assert_eq!(state.presses, 1);
    assert_eq!(state.focus.current(), Some(key(2)));
}

fn long_list(state: &State, ui: &mut Ui<State>) {
    let count = state.items;
    ui.scroll(|ui| {
        ui.list(
            count,
            Extent::Fixed(20),
            |i| FocusKey(1000 + i as u32),
            |ui, i, key| {
                ui.button(key, |ui, _| {
                    ui.text(format_args!("Item {i}"));
                })
                .fill_width()
                .fill_height();
            },
        );
    })
    .font(&FONT, 10)
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

#[test]
fn a_list_builds_only_what_shows() {
    let mut gui = Gui::new(config());
    let mut state = State {
        items: 1000,
        ..State::new(long_list)
    };
    gui.settle(&mut state, Duration::ZERO);
    assert!(gui.stats().nodes < 40, "{:?}", gui.stats());
    assert_eq!(gui.rect_of(FocusKey(1000)), Some(rect(0, 0, W, 20)));
    assert!(gui.rect_of(FocusKey(1100)).is_none());
}

#[test]
fn a_list_builds_a_row_a_request_names() {
    let mut gui = Gui::new(config());
    let mut state = State {
        items: 1000,
        ..State::new(long_list)
    };
    gui.settle(&mut state, Duration::ZERO);
    state.focus.request(FocusKey(1500));
    gui.state_changed();
    let mut now = Duration::from_millis(16);
    for _ in 0..60 {
        gui.settle(&mut state, now);
        now += Duration::from_millis(16);
    }
    assert_eq!(state.focus.current(), Some(FocusKey(1500)));
    let row = gui.rect_of(FocusKey(1500)).expect("built");
    assert!(row.origin.y >= 0 && row.bottom() <= H as i32, "{row:?}");
}

#[test]
fn turning_through_a_list_scrolls_it() {
    let mut gui = Gui::new(config());
    let mut state = State {
        items: 50,
        ..State::new(long_list)
    };
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    for _ in 0..10 {
        assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
        for _ in 0..30 {
            now += Duration::from_millis(16);
            gui.settle(&mut state, now);
        }
    }
    assert_eq!(state.focus.current(), Some(FocusKey(1010)));
    let row = gui.rect_of(FocusKey(1010)).expect("built");
    assert!(row.origin.y >= 0 && row.bottom() <= H as i32, "{row:?}");
}

/// Rows of mixed heights, some taller than the view, stepped through and
/// revealed with a margin, as a conversation's are.
fn mixed_rows(state: &State, ui: &mut Ui<State>) {
    ui.scroll(|ui| {
        ui.list(
            state.ids.len(),
            state.extent,
            |i| FocusKey(1000 + state.ids[i]),
            |ui, i, key| {
                let height = [20, 130, 20, 20, 60][i % 5];
                ui.button(key, |ui, _| {
                    ui.rect();
                })
                .fill_width()
                .height(height);
            },
        )
        .gap(4);
    })
    .step(30)
    .focus_margin(6)
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// A turn builds the rows its glide comes to rest on, so no frame of the
/// glide builds; and the glide still runs, however long the screen sat
/// still before the turn.
#[test]
fn a_turn_builds_where_its_glide_ends() {
    for extent in [
        Extent::Fixed(20),
        Extent::Natural {
            estimate: 12,
            remember: 4,
        },
    ] {
        let mut state = State::list(mixed_rows, 60, extent, 20);
        let mut gui = Gui::new(config_for(256));
        let mut now = Duration::ZERO;
        gui.settle(&mut state, now);
        frames(&mut gui, &mut state, &mut now, 30);
        let mut glided = 0;
        for turn in 0..60 {
            now += Duration::from_secs(1);
            assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
            gui.settle(&mut state, now);
            let mut moving = 0;
            while gui.next_frame().is_some() {
                frames(&mut gui, &mut state, &mut now, 1);
                assert_eq!(gui.stats().builds, 0, "{extent:?}: turn {turn}");
                moving += 1;
                assert!(moving < 100, "{extent:?}: turn {turn} never rests");
            }
            glided += usize::from(moving > 1);
        }
        assert!(glided >= 20, "{extent:?}: {glided} turns glided");
    }
}

/// Turned again while each glide is still moving, a frame between turns
/// builds nothing and paints by damage as it paints in full; and a list of
/// natural heights comes to rest where turning slowly leaves it.
#[test]
fn turns_in_a_glide_build_where_it_ends() {
    let rest_after = |extent: Extent, apart: u32| {
        let mut state = State::list(mixed_rows, 60, extent, 20);
        let mut gui = Gui::new(config_for(256));
        let mut partial = vec![0u8; (W * H * 2) as usize];
        let mut now = Duration::ZERO;
        gui.settle(&mut state, now);
        frames(&mut gui, &mut state, &mut now, 30);
        for turn in 0..40 {
            assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
            gui.settle(&mut state, now);
            assert!(
                damage_matches_full(&mut gui, &state, &mut partial),
                "{extent:?}: turn {turn}"
            );
            for frame in 0..apart {
                frames(&mut gui, &mut state, &mut now, 1);
                if apart < 10 {
                    assert_eq!(gui.stats().builds, 0, "{extent:?}: turn {turn} {frame}");
                    assert!(
                        damage_matches_full(&mut gui, &state, &mut partial),
                        "{extent:?}: turn {turn} frame {frame}"
                    );
                }
            }
        }
        frames(&mut gui, &mut state, &mut now, 60);
        let focused = state.focus.current().unwrap();
        (focused, gui.rect_of(focused).expect("built"))
    };
    // Turns 33 ms apart, with a frame between; and 1 s apart. Fixed rows
    // hold buttons taller than they are, which focus reveals whole.
    rest_after(Extent::Fixed(20), 2);
    let natural = Extent::Natural {
        estimate: 12,
        remember: 4,
    };
    assert_eq!(rest_after(natural, 2), rest_after(natural, 60));
}

/// Rows 50 tall from the focused row on, 20 above it: the row a turn
/// leaves shrinks, and the rows after it move up.
fn shrinking_rows(state: &State, ui: &mut Ui<State>) {
    let focused = state.focus.current().map_or(0, |k| k.0 - 1000);
    ui.scroll(|ui| {
        ui.list(
            state.ids.len(),
            state.extent,
            |i| FocusKey(1000 + state.ids[i]),
            |ui, i, key| {
                let height = if i as u32 >= focused { 50 } else { 20 };
                ui.button(key, |ui, _| {
                    ui.rect();
                })
                .fill_width()
                .height(height);
            },
        )
        .gap(4);
    })
    .focus_margin(6)
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// A turn down onto a row below the view, as the row it leaves shrinks,
/// comes to rest with the row's margin at the view's bottom: it is
/// revealed where it lies once laid out, not where it lay before.
#[test]
fn a_turn_reveals_focus_where_it_is_laid_out() {
    for remember in [4, 64] {
        let extent = Extent::Natural {
            estimate: 12,
            remember,
        };
        let mut state = State::list(shrinking_rows, 30, extent, 20);
        let mut gui = Gui::new(config_for(256));
        let mut now = Duration::ZERO;
        gui.settle(&mut state, now);
        frames(&mut gui, &mut state, &mut now, 30);
        let mut scrolled = 0;
        // Up to the row before the last, which the end keeps from its
        // margin.
        for turn in 0..28 {
            let left = FocusKey(1000 + turn);
            let before = gui.rect_of(left).expect("built");
            assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
            frames(&mut gui, &mut state, &mut now, 60);
            let row = gui.rect_of(FocusKey(1001 + turn)).expect("built");
            assert!(
                row.origin.y >= 6 && row.bottom() <= H as i32 - 6,
                "{extent:?}: turn {turn}: {row:?}"
            );
            // Scrolled, only as far as shows it.
            if gui
                .rect_of(left)
                .is_none_or(|r| r.origin.y != before.origin.y)
            {
                assert_eq!(row.bottom(), H as i32 - 6, "{extent:?}: turn {turn}");
                scrolled += 1;
            }
        }
        assert!(scrolled >= 20, "{extent:?}: {scrolled} turns scrolled");
    }
}

/// Turning through rows whose heights the list forgets as it goes, each
/// turn builds once: the rows a forgotten height moves, and the anchor and
/// scroll with them, move in the layout that forgot it, so the next build
/// does not find other rows shown.
#[test]
fn forgetting_heights_builds_no_more() {
    let mut state = State::list(
        mixed_rows,
        80,
        Extent::Natural {
            estimate: 12,
            remember: 2,
        },
        20,
    );
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 30);
    for (to, turns) in [(Move::Next, 70), (Move::Previous, 70)] {
        for turn in 0..turns {
            now += Duration::from_secs(1);
            assert_eq!(gui.move_focus(&mut state, to), KeyResponse::Handled);
            gui.settle(&mut state, now);
            assert!(gui.stats().builds <= 1, "{to:?} {turn}: {:?}", gui.stats());
            frames(&mut gui, &mut state, &mut now, 40);
        }
    }
}

/// Turned fast down a list and back a little, it comes to rest where it
/// would have turned slowly: focus stepping back into what the glide will
/// show leaves the glide alone, rather than pulling it back from where it
/// was mid-way.
#[test]
fn a_quick_turn_back_rests_where_a_slow_one_does() {
    let rest_after = |frames_per_step: u32| {
        let mut gui = Gui::new(config());
        let mut state = State {
            items: 50,
            ..State::new(long_list)
        };
        let mut now = Duration::ZERO;
        gui.settle(&mut state, now);
        let mut step = |gui: &mut Gui<State>, state: &mut State, to: Move| {
            assert_eq!(gui.move_focus(state, to), KeyResponse::Handled);
            for _ in 0..frames_per_step {
                now += Duration::from_millis(16);
                gui.settle(state, now);
            }
        };
        for _ in 0..10 {
            step(&mut gui, &mut state, Move::Next);
        }
        for _ in 0..2 {
            step(&mut gui, &mut state, Move::Previous);
        }
        for _ in 0..60 {
            now += Duration::from_millis(16);
            gui.settle(&mut state, now);
        }
        assert_eq!(state.focus.current(), Some(FocusKey(1008)));
        gui.rect_of(FocusKey(1008)).expect("built")
    };
    assert_eq!(rest_after(1), rest_after(30));
}

/// Painting what changed leaves the same pixels as painting everything.
#[test]
fn damage_paints_what_a_full_paint_does() {
    let (mut gui, mut state) = settled(three_buttons);
    let mut partial = vec![0u8; (W * H * 2) as usize];
    let mut full = partial.clone();
    {
        let mut frame = Framebuffer::new(&mut partial, W, H).unwrap();
        let _ = gui.paint(&state, &mut frame);
    }
    let mut now = Duration::ZERO;
    for step in 0..6 {
        match step % 3 {
            0 => {
                let _ = gui.move_focus(&mut state, Move::Next);
            }
            1 => {
                let _ = gui.key(&mut state, Key::Enter);
            }
            _ => {
                let _ = gui.move_focus(&mut state, Move::Previous);
            }
        }
        now += Duration::from_millis(16);
        gui.settle(&mut state, now);
        {
            let mut frame = Framebuffer::new(&mut partial, W, H).unwrap();
            let _ = gui.paint(&state, &mut frame);
        }
        gui.damage_all();
        {
            let mut frame = Framebuffer::new(&mut full, W, H).unwrap();
            let _ = gui.paint(&state, &mut frame);
        }
        assert!(partial == full, "step {step}: damage left stale pixels");
    }
}

/// Paints the screen by damage and in full, and says whether they agree.
fn damage_matches_full(gui: &mut Gui<State>, state: &State, partial: &mut [u8]) -> bool {
    let mut full = vec![0u8; partial.len()];
    {
        let mut frame = Framebuffer::new(partial, W, H).unwrap();
        let _ = gui.paint(state, &mut frame);
    }
    gui.damage_all();
    {
        let mut frame = Framebuffer::new(&mut full, W, H).unwrap();
        let _ = gui.paint(state, &mut frame);
    }
    partial == full.as_slice()
}

#[test]
fn text_with_no_font_set_takes_the_configs() {
    fn screen(_: &State, ui: &mut Ui<State>) {
        ui.text("Hi").key(key(1));
    }
    let (gui, _) = settled(screen);
    assert_eq!(gui.rect_of(key(1)).map(|r| r.size), Some(Size::new(12, 10)));
}

#[test]
fn an_arena_too_large_to_have_drops_what_it_would_hold() {
    fn screen(state: &State, ui: &mut Ui<State>) {
        ui.text(format_args!("{} items", state.items)).key(key(1));
    }
    let mut gui = Gui::new(Config {
        capacity: Capacity {
            nodes: 8,
            bytes: usize::MAX,
            kept: 4,
        },
        ..config()
    });
    let mut state = State::new(screen);
    state.items = 3;
    gui.settle(&mut state, Duration::ZERO);
    assert!(gui.stats().dropped > 0, "{:?}", gui.stats());
    assert!(gui.rect_of(key(1)).is_some());
}

/// A canvas and a field whose captures the arena cannot hold are dropped,
/// and the setters chained on them do not land on the node before.
#[test]
fn setters_on_a_dropped_node_do_nothing() {
    fn screen(state: &State, ui: &mut Ui<State>) {
        let n = state.items;
        ui.column(|ui| {
            ui.button(key(1), |_, _| {}).size(30, 10);
            ui.canvas(0, move |_, _, _| {
                core::hint::black_box(n);
            })
            .key(key(2))
            .size(50, 20);
            ui.button(key(3), |_, _| {}).size(30, 10);
            ui.text_field(key(4), &state.field, move |s: &mut State| {
                core::hint::black_box(n);
                Some(&mut s.field)
            })
            .key(key(5))
            .size(60, 25);
        });
    }
    let mut gui = Gui::new(Config {
        capacity: Capacity {
            nodes: 16,
            bytes: usize::MAX,
            kept: 4,
        },
        ..config()
    });
    let mut state = State::new(screen);
    gui.settle(&mut state, Duration::ZERO);
    assert!(gui.stats().dropped >= 2, "{:?}", gui.stats());
    assert_eq!(gui.rect_of(key(1)).map(|r| r.size), Some(Size::new(30, 10)));
    assert_eq!(gui.rect_of(key(3)).map(|r| r.size), Some(Size::new(30, 10)));
    for k in [2, 4, 5] {
        assert_eq!(gui.rect_of(key(k)), None, "key {k}");
    }
}

/// A turn handler that asks for focus elsewhere and redirects has the turn
/// given again, to what then has focus.
#[test]
fn a_redirected_turn_goes_to_the_new_focus() {
    fn screen(_: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.button(key(1), |_, _| {})
                .size(30, 10)
                .on_turn(|s: &mut State, _| {
                    s.focus.request(key(2));
                    KeyResponse::Redirect
                });
            ui.button(key(2), |_, _| {})
                .size(30, 10)
                .on_turn(|s: &mut State, _| {
                    s.presses += 1;
                    KeyResponse::Handled
                });
        })
        .focus_scope(Boundary::Stop);
    }
    let (mut gui, mut state) = settled(screen);
    assert_eq!(state.focus.current(), Some(key(1)));
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    assert_eq!(state.focus.current(), Some(key(2)));
    assert_eq!(state.presses, 1);
}

/// Two turns through a tall focused item, the second while the first still
/// glides, scroll to its far edge and no further.
#[test]
fn quick_turns_stop_at_a_tall_items_edge() {
    fn screen(_: &State, ui: &mut Ui<State>) {
        ui.scroll(|ui| {
            ui.column(|ui| {
                ui.button(key(1), |_, _| {}).height(90).fill_width();
                ui.button(key(2), |_, _| {}).height(130).fill_width();
                ui.rect().height(100).fill_width();
            })
            .fill_width();
        })
        .step(20)
        .fill_width()
        .fill_height()
        .focus_scope(Boundary::Stop);
    }
    let (mut gui, mut state) = settled(screen);
    let mut now = Duration::ZERO;
    let rest = |gui: &mut Gui<State>, state: &mut State, now: &mut Duration| {
        for _ in 0..60 {
            *now += Duration::from_millis(16);
            gui.settle(state, *now);
        }
    };
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    rest(&mut gui, &mut state, &mut now);
    assert_eq!(gui.rect_of(key(2)), Some(rect(0, 0, W, 130)));
    // 30 is hidden: the first turn shows 20 of it, the second the rest.
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    rest(&mut gui, &mut state, &mut now);
    assert_eq!(gui.rect_of(key(2)), Some(rect(0, -30, W, 130)));
}

/// Fonts of no size, which may share an address, are told apart.
#[test]
fn a_change_between_fonts_of_no_size_is_painted() {
    struct Bar;
    impl Font for Bar {
        fn line(&self, size: u32) -> LineMetrics {
            FONT.line(size)
        }
        fn advance(&self, cluster: &str, size: u32) -> u32 {
            FONT.advance(cluster, size)
        }
        fn draw(&self, _: &str, _: u32, at: Point, color: Rgb565, painter: &mut Painter<'_>) {
            painter.coverage_span(Point::new(at.x, at.y + 4), &[255; 6], color);
        }
    }
    fn screen(state: &State, ui: &mut Ui<State>) {
        let font: &'static dyn Font = if state.flag { &Bar } else { &Blocks };
        ui.text("Hi").font(font, 10);
    }
    let (mut gui, mut state) = settled(screen);
    let mut partial = vec![0u8; (W * H * 2) as usize];
    assert!(damage_matches_full(&mut gui, &state, &mut partial));
    state.flag = true;
    gui.state_changed();
    gui.settle(&mut state, Duration::from_millis(16));
    assert!(damage_matches_full(&mut gui, &state, &mut partial));
}

// --- Lists, scrolling, and focus ---

/// A row of the list in `rows`: a button `row_height` tall.
fn list_row(state: &State, ui: &mut Ui<State>, key: FocusKey) {
    ui.button(key, |ui, _| {
        ui.rect();
    })
    .fill_width()
    .height(state.row_height);
}

/// The list of `state.ids`, keyed from 1000.
fn rows(state: &State, ui: &mut Ui<State>) {
    ui.list(
        state.ids.len(),
        state.extent,
        |i| FocusKey(1000 + state.ids[i]),
        |ui, _, key| list_row(state, ui, key),
    )
    .gap(state.gap);
}

/// The list alone in a scroll, padded by `state.pad`, pinned while `flag`.
fn list_screen(state: &State, ui: &mut Ui<State>) {
    let options = ScrollOptions {
        pin_to_end: state.flag.then_some(state.generation),
        ..ScrollOptions::default()
    };
    ui.scroll_with(options, |ui| rows(state, ui))
        .pad_top(state.pad.0)
        .pad_bottom(state.pad.1)
        .fill_width()
        .fill_height()
        .focus_scope(Boundary::Stop);
}

fn frames(gui: &mut Gui<State>, state: &mut State, now: &mut Duration, count: u32) {
    for _ in 0..count {
        *now += Duration::from_millis(16);
        gui.settle(state, *now);
    }
}

/// Whether a frame with nothing changed builds nothing and asks for no
/// other at once (a finger still down may ask for one when it would be
/// held).
fn at_rest(gui: &mut Gui<State>, state: &mut State, now: &mut Duration) -> bool {
    frames(gui, state, now, 1);
    gui.stats().builds == 0 && gui.next_frame().is_none_or(|t| t > *now)
}

/// A finger down at `from`, moved to `to` in `steps` moves of a frame
/// each, and still down.
fn drag(
    gui: &mut Gui<State>,
    state: &mut State,
    now: &mut Duration,
    from: Point,
    to: Point,
    steps: i32,
) {
    gui.touch(state, Touch::new(0, Phase::Began, from), *now);
    for step in 1..=steps {
        *now += Duration::from_millis(16);
        let at = Point::new(
            from.x + (to.x - from.x) * step / steps,
            from.y + (to.y - from.y) * step / steps,
        );
        gui.touch(state, Touch::new(0, Phase::Moved, at), *now);
        gui.settle(state, *now);
    }
}

#[test]
fn a_list_at_rest_stops_building() {
    // The view's edges in the gaps between rows.
    let mut state = State::list(list_screen, 100, Extent::Fixed(20), 20);
    state.gap = 4;
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    let mut at = Point::new(60, 90);
    gui.touch(&mut state, Touch::new(0, Phase::Began, at), now);
    for _ in 0..30 {
        now += Duration::from_millis(16);
        at.y -= 1;
        gui.touch(&mut state, Touch::new(0, Phase::Moved, at), now);
        gui.settle(&mut state, now);
        assert!(
            at_rest(&mut gui, &mut state, &mut now),
            "finger at {at:?}: {:?}, {:?} at {now:?}",
            gui.stats(),
            gui.next_frame()
        );
    }

    // A padded scroll.
    let mut state = State::list(list_screen, 100, Extent::Fixed(20), 20);
    state.pad = (30, 10);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 2);
    assert!(at_rest(&mut gui, &mut state, &mut now), "{:?}", gui.stats());

    // More rows in view than a list builds at most.
    let mut state = State::list(list_screen, 1000, Extent::Fixed(1), 1);
    let mut gui = Gui::new(config_for(1024));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 2);
    assert!(at_rest(&mut gui, &mut state, &mut now), "{:?}", gui.stats());
}

#[test]
fn the_content_follows_the_finger() {
    let mut state = State::list(list_screen, 100, Extent::Fixed(20), 20);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    let y = |gui: &Gui<State>| gui.rect_of(FocusKey(1005)).unwrap().origin.y;
    assert_eq!(y(&gui), 100);
    // Up 40, slowly: the content goes up with it.
    drag(
        &mut gui,
        &mut state,
        &mut now,
        Point::new(60, 80),
        Point::new(60, 40),
        20,
    );
    let held = y(&gui);
    assert!((55..=65).contains(&held), "{held}");
    // Flung up and lifted: it coasts on up.
    drag(
        &mut gui,
        &mut state,
        &mut now,
        Point::new(60, 40),
        Point::new(60, 10),
        3,
    );
    let flung = y(&gui);
    gui.touch(
        &mut state,
        Touch::new(0, Phase::Ended, Point::new(60, 10)),
        now,
    );
    frames(&mut gui, &mut state, &mut now, 30);
    let coasted = gui.rect_of(FocusKey(1005)).map_or(i32::MIN, |r| r.origin.y);
    assert!(coasted < flung - 20, "{flung} -> {coasted}");
}

/// A list under a header, in a column in the scroll.
fn headed_list(state: &State, ui: &mut Ui<State>) {
    ui.scroll(|ui| {
        ui.column(|ui| {
            ui.rect().height(30).fill_width();
            rows(state, ui);
        })
        .fill_width();
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

#[test]
fn a_list_deep_in_a_scroll_reaches_its_end() {
    let mut state = State::list(headed_list, 20, Extent::Fixed(30), 30);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    for _ in 0..19 {
        assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
        frames(&mut gui, &mut state, &mut now, 20);
    }
    assert_eq!(state.focus.current(), Some(FocusKey(1019)));
    let row = gui.rect_of(FocusKey(1019)).expect("built");
    assert_eq!(row.bottom(), H as i32);
    assert!(at_rest(&mut gui, &mut state, &mut now));
}

#[test]
#[cfg_attr(debug_assertions, should_panic(expected = "a list runs down"))]
fn a_list_in_a_scroll_across_is_dropped() {
    fn screen(state: &State, ui: &mut Ui<State>) {
        let options = ScrollOptions {
            across: true,
            pin_to_end: None,
        };
        ui.scroll_with(options, |ui| rows(state, ui))
            .fill_width()
            .fill_height();
    }
    let mut state = State::list(screen, 5, Extent::Fixed(30), 30);
    let mut gui = Gui::new(config_for(64));
    gui.settle(&mut state, Duration::ZERO);
    assert!(gui.stats().dropped > 0);
    assert_eq!(gui.rect_of(FocusKey(1000)), None);
}

#[test]
fn focus_stays_on_its_row_when_rows_come_before_it() {
    let mut state = State::list(list_screen, 100, Extent::Fixed(20), 20);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    frames(&mut gui, &mut state, &mut now, 30);
    assert_eq!(state.focus.current(), Some(FocusKey(1001)));
    // A finger takes row 1 far out of view.
    for _ in 0..3 {
        drag(
            &mut gui,
            &mut state,
            &mut now,
            Point::new(60, 95),
            Point::new(60, 5),
            30,
        );
        now += Duration::from_millis(400);
        gui.touch(
            &mut state,
            Touch::new(0, Phase::Ended, Point::new(60, 5)),
            now,
        );
        frames(&mut gui, &mut state, &mut now, 10);
    }
    assert!(gui.rect_of(FocusKey(1001)).unwrap().bottom() < 0);
    state.ids.insert(0, 500);
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 3);
    assert_eq!(state.focus.current(), Some(FocusKey(1001)));
}

#[test]
fn a_new_screen_keeps_nothing_of_the_old() {
    fn first(state: &State, ui: &mut Ui<State>) {
        ui.screen(1, 0, Transition::Cut);
        list_screen(state, ui);
    }
    fn second(state: &State, ui: &mut Ui<State>) {
        ui.screen(2, 0, Transition::Cut);
        list_screen(state, ui);
    }
    let mut state = State::list(first, 100, Extent::Fixed(20), 20);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    state.focus.request(FocusKey(1080));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 60);
    assert_eq!(state.focus.current(), Some(FocusKey(1080)));
    state.screen = second;
    state.focus.set_current(None);
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 1);
    assert_eq!(state.focus.current(), Some(FocusKey(1000)));
    assert_eq!(gui.rect_of(FocusKey(1000)), Some(rect(0, 0, W, 20)));
    assert_eq!(gui.rect_of(FocusKey(1080)), None);
}

#[test]
fn a_scroll_with_nothing_to_focus_takes_focus_and_turns() {
    fn screen(_: &State, ui: &mut Ui<State>) {
        ui.scroll(|ui| {
            ui.column(|ui| {
                for i in 0..20 {
                    ui.rect().height(20).fill_width().key(key(100 + i));
                }
            })
            .fill_width();
        })
        .step(20)
        .focus_self(key(42))
        .fill_width()
        .fill_height()
        .focus_scope(Boundary::Stop);
    }
    let (mut gui, mut state) = settled(screen);
    assert_eq!(state.focus.current(), Some(key(42)));
    let mut now = Duration::ZERO;
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    frames(&mut gui, &mut state, &mut now, 30);
    assert_eq!(gui.rect_of(key(102)).map(|r| r.origin.y), Some(0));
    assert_eq!(
        gui.move_focus(&mut state, Move::Previous),
        KeyResponse::Handled
    );
    frames(&mut gui, &mut state, &mut now, 30);
    assert_eq!(gui.rect_of(key(101)).map(|r| r.origin.y), Some(0));
    assert_eq!(state.focus.current(), Some(key(42)));
}

#[test]
fn editing_survives_a_sibling_coming_before_the_field() {
    fn screen(state: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            if state.flag {
                ui.text("Waiting for airtime");
            }
            ui.text_field(key(1), &state.field, |s: &mut State| Some(&mut s.field))
                .fill_width()
                .on_submit(State::press);
        })
        .fill_width()
        .focus_scope(Boundary::Stop);
    }
    let (mut gui, mut state) = settled(screen);
    let mut now = Duration::ZERO;
    assert_eq!(state.focus.current(), Some(key(1)));
    assert_eq!(gui.key(&mut state, Key::Enter), KeyResponse::Handled);
    frames(&mut gui, &mut state, &mut now, 1);
    state.flag = true;
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 1);
    assert_eq!(gui.key(&mut state, Key::Enter), KeyResponse::Handled);
    assert_eq!(state.presses, 1);
}

#[test]
fn a_far_row_of_natural_height_settles_in_view() {
    let extent = Extent::Natural {
        estimate: 10,
        remember: 64,
    };
    let mut state = State::list(list_screen, 60, extent, 40);
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    state.focus.request(FocusKey(1030));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 80);
    assert_eq!(state.focus.current(), Some(FocusKey(1030)));
    let row = gui.rect_of(FocusKey(1030)).expect("built");
    assert!(row.origin.y >= 0 && row.bottom() <= H as i32, "{row:?}");
    // A step from it goes to the row before it.
    assert_eq!(
        gui.move_focus(&mut state, Move::Previous),
        KeyResponse::Handled
    );
    assert_eq!(state.focus.current(), Some(FocusKey(1029)));
}

#[test]
fn wrapped_text_is_as_wide_as_its_widest_line() {
    fn screen(_: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            // Words 24 wide, spaces 3: 78 in all, and "aaaa bbbb" 51.
            ui.button(key(1), |ui, _| {
                ui.text("aaaa bbbb cccc");
            });
            ui.button(key(2), |ui, _| {
                ui.text("aaaa bbbb cccc");
            })
            .pad_x(2);
        })
        .width(60);
    }
    let (gui, _) = settled(screen);
    assert_eq!(gui.rect_of(key(1)).unwrap().size.width, 51);
    // Its padding around that; and centered in the column.
    assert_eq!(gui.rect_of(key(2)).unwrap(), rect(32, 50, 55, 20));
}

#[test]
fn rows_measured_above_stay_under_the_finger() {
    let extent = Extent::Natural {
        estimate: 10,
        remember: 64,
    };
    let mut state = State::list(list_screen, 60, extent, 40);
    state.flag = true;
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 30);
    let shown = |gui: &Gui<State>| -> Vec<(u32, i32)> {
        (0..60)
            .filter_map(|i| gui.rect_of(FocusKey(1000 + i)).map(|r| (i, r.origin.y)))
            .filter(|&(_, y)| y > -40 && y < H as i32)
            .collect()
    };
    // A finger moving down takes the content down with it, toward older
    // rows, which measure taller than estimated as they are built.
    let mut at = Point::new(60, 5);
    gui.touch(&mut state, Touch::new(0, Phase::Began, at), now);
    let mut before = shown(&gui);
    for _ in 0..16 {
        now += Duration::from_millis(16);
        at.y += 5;
        gui.touch(&mut state, Touch::new(0, Phase::Moved, at), now);
        gui.settle(&mut state, now);
        let after = shown(&gui);
        for &(row, y) in &after {
            if let Some(&(_, was)) = before.iter().find(|&&(r, _)| r == row) {
                assert_eq!(y - was, 5, "row {row} at {y}, was {was}: {after:?}");
            }
        }
        before = after;
    }
    // Still, nothing moves.
    for _ in 0..3 {
        frames(&mut gui, &mut state, &mut now, 1);
        assert_eq!(shown(&gui), before);
    }
}

#[test]
fn a_step_from_a_row_scrolled_away_goes_to_its_neighbor() {
    let mut state = State::list(list_screen, 100, Extent::Fixed(20), 20);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    state.focus.request(FocusKey(1030));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 30);
    // A finger takes row 30 out of view, below.
    drag(
        &mut gui,
        &mut state,
        &mut now,
        Point::new(60, 5),
        Point::new(60, 95),
        30,
    );
    now += Duration::from_millis(400);
    gui.touch(
        &mut state,
        Touch::new(0, Phase::Ended, Point::new(60, 95)),
        now,
    );
    frames(&mut gui, &mut state, &mut now, 30);
    assert!(gui.rect_of(FocusKey(1030)).unwrap().origin.y >= H as i32);
    assert_eq!(
        gui.move_focus(&mut state, Move::Previous),
        KeyResponse::Handled
    );
    assert_eq!(state.focus.current(), Some(FocusKey(1029)));
    frames(&mut gui, &mut state, &mut now, 30);
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    assert_eq!(state.focus.current(), Some(FocusKey(1030)));
}

/// A turn from a focused row scrolled far out of view finds the row after
/// the next built too, so focus landing there needs no second build to
/// reach the row a further turn goes to.
#[test]
fn a_turn_from_a_row_scrolled_away_builds_once() {
    let mut state = State::list(list_screen, 100, Extent::Fixed(20), 20);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    state.focus.request(FocusKey(1030));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 30);
    // A finger takes row 30 far out of view, below.
    for _ in 0..3 {
        drag(
            &mut gui,
            &mut state,
            &mut now,
            Point::new(60, 5),
            Point::new(60, 95),
            30,
        );
        now += Duration::from_millis(400);
        gui.touch(
            &mut state,
            Touch::new(0, Phase::Ended, Point::new(60, 95)),
            now,
        );
        frames(&mut gui, &mut state, &mut now, 30);
    }
    assert!(gui.rect_of(FocusKey(1030)).unwrap().origin.y >= 2 * H as i32);
    for to in 1031..1034 {
        assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
        now += Duration::from_millis(16);
        gui.settle(&mut state, now);
        assert_eq!(state.focus.current(), Some(FocusKey(to)));
        assert_eq!(gui.stats().builds, 1, "to {to}: {:?}", gui.stats());
    }
}

#[test]
fn editing_lost_with_its_screen_is_reported_ended() {
    fn screen(state: &State, ui: &mut Ui<State>) {
        ui.screen(u16::from(state.flag), 0, Transition::Cut);
        ui.text_field(key(1), &state.field, |s: &mut State| Some(&mut s.field))
            .fill_width()
            .on_active(|s: &mut State, active| s.active = Some(active));
    }
    let (mut gui, mut state) = settled(screen);
    let mut now = Duration::ZERO;
    assert_eq!(gui.key(&mut state, Key::Enter), KeyResponse::Handled);
    assert_eq!(state.active, Some(true));
    frames(&mut gui, &mut state, &mut now, 1);
    state.flag = true;
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 1);
    assert_eq!(state.focus.current(), Some(key(1)));
    assert_eq!(state.active, Some(false));
}

/// A pinned list of rows that take focus opens at its end, focus on a row
/// that shows, and stays there.
#[test]
fn a_pinned_list_of_buttons_opens_at_its_end() {
    let mut gui = Gui::new(config_for(256));
    let mut state = State {
        flag: true,
        ..State::list(list_screen, 60, Extent::Fixed(40), 40)
    };
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 40);
    let last = gui.rect_of(FocusKey(1059)).expect("the last row is built");
    assert_eq!(last.bottom(), H as i32, "{last:?}");
    let focused = state.focus.current().and_then(|k| gui.rect_of(k)).unwrap();
    assert!(
        focused.bottom() > 0 && focused.origin.y < H as i32,
        "{focused:?}"
    );
}

const CARD: Rgb565 = Rgb565::new(31, 0, 0);
const UNDER: Rgb565 = Rgb565::new(0, 0, 31);

/// The pixel at `(x, y)` of a frame `W` wide.
fn pixel(frame: &[u8], x: u32, y: u32) -> Rgb565 {
    use embedded_graphics::pixelcolor::raw::RawU16;
    let i = ((y * W + x) * 2) as usize;
    RawU16::new(u16::from_be_bytes([frame[i], frame[i + 1]])).into()
}

/// A frame of `W` by `H` filled with `color`, as something else painted
/// it.
fn painted_with(color: Rgb565) -> Vec<u8> {
    use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
    let raw = RawU16::from(color).into_inner().to_be_bytes();
    raw.repeat((W * H) as usize)
}

/// With `flag`, the app keeps no focus for the engine.
fn config_unbound_while_flagged() -> Config<State> {
    Config {
        focus: |state| {
            if state.flag {
                None
            } else {
                Some(&mut state.focus)
            }
        },
        ..config()
    }
}

#[test]
fn focus_kept_elsewhere_is_left_alone() {
    let mut gui = Gui::new(config_unbound_while_flagged());
    let mut state = State {
        flag: true,
        ..State::new(three_buttons)
    };
    state.focus.request(key(2));
    gui.settle(&mut state, Duration::ZERO);
    // Nothing is taken or recorded, though buttons were built.
    assert_eq!(state.focus.current(), None);
    assert_eq!(state.focus.pending(), Some(key(2)));
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    assert_eq!(state.focus.current(), None);
    // Bound again, the request is met.
    state.flag = false;
    gui.state_changed();
    gui.settle(&mut state, Duration::from_millis(16));
    assert_eq!(state.focus.current(), Some(key(2)));
    assert_eq!(state.focus.pending(), None);
}

/// A list in a scroll, under a card across the middle of the screen that
/// lets touches through, or (with `items` set) one that does not.
fn list_under_card(state: &State, ui: &mut Ui<State>) {
    list_screen(state, ui);
    let card = ui
        .floating(|ui| {
            ui.rect().fill_width().height(70).fill(CARD);
        })
        .fill_width()
        .align(Alignment::TOP_LEFT)
        .margin_top(20);
    if state.items == 0 {
        card.pass_through();
    }
}

/// How far a drag up 40 over the card moves the list's sixth row.
fn dragged_over_card(takes_touches: bool) -> i32 {
    let mut state = State::list(list_under_card, 100, Extent::Fixed(20), 20);
    state.items = usize::from(takes_touches);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    let y = |gui: &Gui<State>| gui.rect_of(FocusKey(1005)).unwrap().origin.y;
    let before = y(&gui);
    drag(
        &mut gui,
        &mut state,
        &mut now,
        Point::new(60, 80),
        Point::new(60, 40),
        20,
    );
    before - y(&gui)
}

#[test]
fn a_layer_that_passes_touches_through_lets_them_reach_under_it() {
    let moved = dragged_over_card(false);
    assert!((35..=45).contains(&moved), "{moved}");
}

#[test]
fn a_layer_that_takes_touches_keeps_them_from_under_it() {
    assert_eq!(dragged_over_card(true), 0);
}

/// Six columns, the outer two of each side blank: `..##..`, three rows.
static INKED: umsh_embedded_gui::Mask = umsh_embedded_gui::Mask::new(
    6,
    3,
    &[0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00],
);

/// Two masks in a row from the left, the first counting only its inked
/// columns (or, with `flag`, all of them).
fn inked_row(state: &State, ui: &mut Ui<State>) {
    ui.row(|ui| {
        let first = ui.mask(&INKED).color(CARD);
        if !state.flag {
            first.ink(2, 2);
        }
        ui.mask(&INKED).color(CARD);
    })
    .align(Alignment::TOP_LEFT);
}

#[test]
fn an_image_counts_only_its_inked_columns() {
    let (mut gui, state) = settled(inked_row);
    let mut frame = painted_with(UNDER);
    let _ = Framebuffer::new(&mut frame, W, H).map(|mut f| gui.paint(&state, &mut f).len());
    let inked =
        |frame: &[u8]| -> Vec<u32> { (0..12).filter(|&x| pixel(frame, x, 1) == CARD).collect() };
    // The first, two wide, is drawn two columns left, so its ink lies in
    // columns 0 and 1; the second follows it at 2, inked at 4 and 5.
    assert_eq!(inked(&frame), [0, 1, 4, 5]);

    let mut state = State {
        flag: true,
        ..State::new(inked_row)
    };
    let mut gui = Gui::new(config());
    gui.settle(&mut state, Duration::ZERO);
    let _ = Framebuffer::new(&mut frame, W, H).map(|mut f| gui.paint(&state, &mut f).len());
    assert_eq!(inked(&frame), [2, 3, 8, 9]);
}

/// Two lines of text, each by pointer (or, with `flag`, each formatted
/// into the frame).
fn static_lines(state: &State, ui: &mut Ui<State>) {
    ui.column(|ui| {
        for (i, text) in ["Static", "Text"].into_iter().enumerate() {
            let line = if state.flag {
                ui.text(text)
            } else {
                ui.text_static(text)
            };
            line.key(key(i as u32));
        }
    });
}

#[test]
fn static_text_takes_none_of_the_frames_bytes() {
    let built = |flag: bool| {
        let mut gui = Gui::new(config());
        let mut state = State {
            flag,
            ..State::new(static_lines)
        };
        gui.settle(&mut state, Duration::ZERO);
        gui
    };
    let gui = built(false);
    assert_eq!(gui.stats().bytes, 0, "{:?}", gui.stats());
    assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
    assert_eq!(gui.rect_of(key(0)).map(|r| r.size), Some(Size::new(36, 10)));
    assert_eq!(gui.rect_of(key(1)).map(|r| r.size), Some(Size::new(24, 10)));
    // Formatted, the same words are copied into the frame.
    let gui = built(true);
    assert_eq!(gui.stats().bytes, 10, "{:?}", gui.stats());
}

/// The three buttons, and over them, with `flag`, a modal card of two
/// choices, keyed 10 and 11. Going back from the card closes it and asks
/// for focus on the last button, as an app says where focus goes.
fn buttons_and_card(state: &State, ui: &mut Ui<State>) {
    three_buttons(state, ui);
    if !state.flag {
        return;
    }
    ui.floating(|ui| {
        for i in 10..12 {
            ui.button(key(i), |ui, _| {
                ui.text("Choice");
            })
            .height(16)
            .fill_width()
            .on_press(State::press);
        }
    })
    .width(60)
    .fill(CARD)
    .modal()
    .on_back(|s: &mut State| {
        s.flag = false;
        s.backs += 1;
        s.focus.request(key(2));
    });
}

/// A card that is modal, end to end: it opens on the choice requested,
/// keeps focus and keys to itself, closes on Backspace or a touch outside
/// it (which presses nothing under it), and hands focus to where the app
/// asks.
#[test]
fn a_modal_card_keeps_focus_and_goes_back_on_a_touch_outside() {
    let (mut gui, mut state) = settled(buttons_and_card);
    let mut now = Duration::ZERO;
    let open = |gui: &mut Gui<State>, state: &mut State, now: &mut Duration| {
        state.flag = true;
        state.focus.request(key(11));
        gui.state_changed();
        *now += Duration::from_millis(16);
        gui.settle(state, *now);
    };

    open(&mut gui, &mut state, &mut now);
    assert_eq!(state.focus.current(), Some(key(11)));
    // Turning wraps within the card, and never reaches the buttons under
    // it.
    for expected in [10, 11, 10] {
        let _ = gui.move_focus(&mut state, Move::Next);
        assert_eq!(state.focus.current(), Some(key(expected)));
    }
    assert_eq!(gui.key(&mut state, Key::Enter), KeyResponse::Handled);
    assert_eq!(state.presses, 1);
    // Backspace goes back from the card, and focus goes where it asks.
    assert_eq!(gui.key(&mut state, Key::Backspace), KeyResponse::Handled);
    assert_eq!((state.flag, state.backs), (false, 1));
    gui.state_changed();
    now += Duration::from_millis(16);
    gui.settle(&mut state, now);
    assert_eq!(state.focus.current(), Some(key(2)));
    assert_eq!(gui.rect_of(key(10)), None);

    // A touch outside the card, on a button under it, goes back and
    // presses nothing.
    open(&mut gui, &mut state, &mut now);
    assert_eq!(state.focus.current(), Some(key(11)));
    let under = gui.rect_of(key(0)).unwrap();
    let card = gui.rect_of(key(10)).unwrap();
    let at = Point::new(under.origin.x + 2, under.origin.y + 2);
    assert!(!card.contains(at));
    now += Duration::from_millis(100);
    gui.touch(&mut state, Touch::new(0, Phase::Began, at), now);
    now += Duration::from_millis(80);
    gui.touch(&mut state, Touch::new(0, Phase::Ended, at), now);
    gui.state_changed();
    now += Duration::from_millis(16);
    gui.settle(&mut state, now);
    assert_eq!((state.flag, state.backs, state.presses), (false, 2, 1));
    assert_eq!(state.focus.current(), Some(key(2)));
}

/// A row of a scrolling list whose right end takes drags across, and taps:
/// a level's steps. The handler says a drag changed something once it has
/// moved.
fn level_row(_: &State, ui: &mut Ui<State>) {
    ui.scroll(|ui| {
        for i in 0..8 {
            ui.button(key(i), |ui, _| {
                ui.text("Row");
                if i == 0 {
                    ui.rect()
                        .width(50)
                        .fill_height()
                        .align(Alignment::RIGHT)
                        .on_drag(DragAxes::X.with_taps(), |s: &mut State, drag| {
                            s.drags.push((drag.phase, drag.at, drag.changed));
                            drag.phase != Phase::Began
                        });
                }
            })
            .height(20)
            .fill_width()
            .on_press(State::press);
        }
    })
    .font(&FONT, 10)
    .fill_width()
    .fill_height();
}

/// A finger on a drag that takes taps: a tap is one `Ended`, pressing and
/// focusing nothing, however long it is held; a slide is told as any drag,
/// `changed` once the handler has said so; and a finger the list scrolls
/// is never the drag's.
#[test]
fn a_drag_taking_taps_is_told_a_tap_and_presses_nothing() {
    let (mut gui, mut state) = settled(level_row);
    state.focus.request(key(1));
    gui.state_changed();
    let mut now = Duration::from_millis(16);
    gui.settle(&mut state, now);
    let row = gui.rect_of(key(0)).unwrap();
    let right = row.origin.x + row.size.width as i32;
    let y = row.origin.y + 10;
    let mut touch = |gui: &mut Gui<State>, state: &mut State, phase, x, y, ms| {
        now += Duration::from_millis(ms);
        gui.touch(state, Touch::new(0, phase, Point::new(x, y)), now);
        gui.settle(state, now);
    };

    // A tap held past a hold.
    touch(&mut gui, &mut state, Phase::Began, right - 20, y, 0);
    touch(&mut gui, &mut state, Phase::Ended, right - 20, y, 900);
    assert_eq!(state.drags, [(Phase::Ended, Point::new(30, 10), false)]);
    assert_eq!(state.presses, 0);
    assert_eq!(state.focus.current(), Some(key(1)));

    // A slide.
    state.drags.clear();
    touch(&mut gui, &mut state, Phase::Began, right - 45, y, 100);
    touch(&mut gui, &mut state, Phase::Moved, right - 30, y, 16);
    touch(&mut gui, &mut state, Phase::Moved, right - 10, y, 16);
    touch(&mut gui, &mut state, Phase::Ended, right - 10, y, 16);
    let phases: Vec<(Phase, bool)> = state.drags.iter().map(|&(p, _, c)| (p, c)).collect();
    assert_eq!(
        phases,
        [
            (Phase::Began, false),
            (Phase::Moved, false),
            (Phase::Moved, true),
            (Phase::Ended, true)
        ]
    );
    assert_eq!(state.presses, 0);

    // Down the list: the scroll takes it, and the drag hears nothing.
    state.drags.clear();
    touch(&mut gui, &mut state, Phase::Began, right - 20, y, 100);
    touch(&mut gui, &mut state, Phase::Moved, right - 20, y - 10, 16);
    touch(&mut gui, &mut state, Phase::Moved, right - 40, y - 10, 16);
    touch(&mut gui, &mut state, Phase::Ended, right - 40, y - 10, 16);
    assert_eq!(state.drags, []);
    assert_eq!(state.presses, 0);

    // Elsewhere on the row, once the list has come to rest (a touch off the
    // screen passes the time), a tap presses it as ever.
    touch(&mut gui, &mut state, Phase::Began, -1, -1, 2000);
    touch(&mut gui, &mut state, Phase::Ended, -1, -1, 0);
    let row = gui.rect_of(key(0)).unwrap();
    let (x, y) = (row.origin.x + 4, row.origin.y + 10);
    touch(&mut gui, &mut state, Phase::Began, x, y, 100);
    touch(&mut gui, &mut state, Phase::Ended, x, y, 50);
    assert_eq!(state.presses, 1);
    assert_eq!(state.focus.current(), Some(key(0)));
}

/// A button with a key handler of its own: the keys it lets by still reach
/// it as any button's do, Enter pressing it.
#[test]
fn enter_presses_a_button_whose_key_handler_lets_it_by() {
    fn screen(_: &State, ui: &mut Ui<State>) {
        ui.button(key(0), |ui, _| {
            ui.text("Row");
        })
        .height(20)
        .fill_width()
        .on_press(State::press)
        .on_key(|s, key| match key {
            Key::RightArrow => {
                s.flag = true;
                KeyResponse::Handled
            }
            _ => KeyResponse::Ignored,
        });
    }
    let (mut gui, mut state) = settled(screen);
    assert_eq!(gui.key(&mut state, Key::RightArrow), KeyResponse::Handled);
    assert!(state.flag);
    assert_eq!(state.presses, 0);
    assert_eq!(gui.key(&mut state, Key::Enter), KeyResponse::Handled);
    assert_eq!(state.presses, 1);
}

/// A field 100 wide whose 3-pixel caret and text keep to its end: typed
/// into, tapped, and painted by damage as in full.
#[test]
fn a_field_aligned_to_its_end_with_a_wide_caret() {
    const CARET: Rgb565 = Rgb565::new(0, 63, 0);
    fn screen(state: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.text_field(key(1), &state.field, |s: &mut State| Some(&mut s.field))
                .caret(CARET)
                .caret_width(3)
                .text_align(TextAlign::Right)
                .width(100)
                .margin_left(10);
        })
        .align(Alignment::TOP_LEFT)
        .align_children(Align::Start)
        .focus_scope(Boundary::Stop);
    }
    let (mut gui, mut state) = settled(screen);
    let mut now = Duration::ZERO;
    let mut frame = vec![0u8; (W * H * 2) as usize];
    assert!(damage_matches_full(&mut gui, &state, &mut frame));
    assert_eq!(gui.key(&mut state, Key::Enter), KeyResponse::Handled);
    for c in ['a', 'b'] {
        assert_eq!(gui.key(&mut state, Key::Character(c)), KeyResponse::Handled);
        gui.state_changed();
        frames(&mut gui, &mut state, &mut now, 1);
        assert!(damage_matches_full(&mut gui, &state, &mut frame), "{c}");
    }
    let area = gui.rect_of(key(1)).unwrap();
    let (x, y) = (area.origin.x as u32, area.origin.y as u32 + 5);
    // "ab" is 12 wide, then the caret's 3: from 85 of the 100. Each block
    // is 5 of its 6.
    for across in (85..90).chain(91..96) {
        assert_ne!(
            pixel(&frame, x + across, y),
            Rgb565::new(0, 0, 0),
            "{across}"
        );
    }
    for across in 97..100 {
        assert_eq!(pixel(&frame, x + across, y), CARET, "{across}");
    }
    assert_eq!(pixel(&frame, x + 84, y), Rgb565::new(0, 0, 0));

    // A tap just inside the text's start puts the caret before it.
    let at = Point::new((x + 87) as i32, y as i32);
    now += Duration::from_millis(100);
    gui.touch(&mut state, Touch::new(0, Phase::Began, at), now);
    now += Duration::from_millis(80);
    gui.touch(&mut state, Touch::new(0, Phase::Ended, at), now);
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 1);
    assert_eq!(state.field.cursor(), 0);
    assert!(damage_matches_full(&mut gui, &state, &mut frame));
    for across in 85..88 {
        assert_eq!(pixel(&frame, x + across, y), CARET, "{across}");
    }
}

/// Spaces typed at the end of a field aligned to its end move its text
/// over, not its caret out of the field, and painting by damage keeps up
/// with them as they are typed and erased.
#[test]
fn a_field_aligned_to_its_end_takes_trailing_spaces() {
    const CARET: Rgb565 = Rgb565::new(0, 63, 0);
    fn screen(state: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.text_field(key(1), &state.field, |s: &mut State| Some(&mut s.field))
                .caret(CARET)
                .caret_width(3)
                .text_align(TextAlign::Right)
                .width(60)
                .margin_left(10);
        })
        .align(Alignment::TOP_LEFT)
        .align_children(Align::Start)
        .focus_scope(Boundary::Stop);
    }
    let (mut gui, mut state) = settled(screen);
    let mut now = Duration::ZERO;
    let mut frame = vec![0u8; (W * H * 2) as usize];
    let area = gui.rect_of(key(1)).unwrap();
    let (left, y) = (area.origin.x as u32, area.origin.y as u32 + 5);
    let right = left + area.size.width;
    let caret_at = |frame: &[u8]| -> Vec<u32> {
        (0..W)
            .filter(|&x| pixel(frame, x, y) == CARET)
            .collect::<Vec<_>>()
    };
    assert_eq!(gui.key(&mut state, Key::Enter), KeyResponse::Handled);
    let keys = "ab        "
        .chars()
        .map(Key::Character)
        .chain(core::iter::repeat_n(Key::Backspace, 8));
    for (step, k) in keys.enumerate() {
        assert_eq!(gui.key(&mut state, k), KeyResponse::Handled);
        gui.state_changed();
        frames(&mut gui, &mut state, &mut now, 1);
        assert!(
            damage_matches_full(&mut gui, &state, &mut frame),
            "step {step}: damage left stale pixels"
        );
        let caret = caret_at(&frame);
        assert_eq!(caret, (right - 3..right).collect::<Vec<_>>(), "step {step}");
    }
    // Back to "ab": its blocks just left of the caret again.
    assert_eq!(state.field.text(), "ab");
    for across in (right - 15..right - 10).chain(right - 9..right - 4) {
        assert_ne!(pixel(&frame, across, y), Rgb565::new(0, 0, 0), "{across}");
    }

    // "ab  " lies 18 wide before the caret; a tap just inside its start
    // puts the caret before it, as it is drawn.
    for _ in 0..2 {
        assert_eq!(
            gui.key(&mut state, Key::Character(' ')),
            KeyResponse::Handled
        );
    }
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 1);
    assert!(damage_matches_full(&mut gui, &state, &mut frame));
    let start = right - 3 - 18;
    assert_ne!(pixel(&frame, start + 1, y), Rgb565::new(0, 0, 0));
    assert_eq!(pixel(&frame, start - 1, y), Rgb565::new(0, 0, 0));
    let at = Point::new((start + 2) as i32, y as i32);
    now += Duration::from_millis(100);
    gui.touch(&mut state, Touch::new(0, Phase::Began, at), now);
    now += Duration::from_millis(80);
    gui.touch(&mut state, Touch::new(0, Phase::Ended, at), now);
    assert_eq!(state.field.cursor(), 0);
}

/// Every fourth row takes focus; the three between only read out.
fn sparse_list(state: &State, ui: &mut Ui<State>) {
    let count = state.items;
    ui.scroll(|ui| {
        ui.list(
            count,
            Extent::Fixed(20),
            |i| FocusKey(1000 + i as u32),
            |ui, i, key| {
                if i % 4 == 0 {
                    ui.button(key, |ui, _| {
                        ui.text(format_args!("Item {i}"));
                    })
                    .fill_width()
                    .fill_height();
                } else {
                    ui.text(format_args!("Reading {i}"));
                }
            },
        );
    })
    .step(20)
    .font(&FONT, 10)
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// A turn steps over rows that take no focus to the next that does,
/// though it is not yet built where the scroll lies, and though no time
/// passes for the scroll to move: the rows between are kept built with the
/// focused one. Back up the same way.
#[test]
fn a_turn_steps_over_rows_that_take_no_focus() {
    let mut gui = Gui::new(config());
    let mut state = State {
        items: 40,
        ..State::new(sparse_list)
    };
    let now = Duration::ZERO;
    gui.settle(&mut state, now);
    let mut reached = vec![state.focus.current().unwrap().0 - 1000];
    for _ in 0..9 {
        assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
        gui.settle(&mut state, now);
        reached.push(state.focus.current().unwrap().0 - 1000);
    }
    assert_eq!(reached, (0..40).step_by(4).collect::<Vec<u32>>());
    let mut back = Vec::new();
    for _ in 0..9 {
        assert_eq!(
            gui.move_focus(&mut state, Move::Previous),
            KeyResponse::Handled
        );
        gui.settle(&mut state, now);
        back.push(state.focus.current().unwrap().0 - 1000);
    }
    assert_eq!(back, (0..36).step_by(4).rev().collect::<Vec<u32>>());
    assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
}

/// As [`sparse_list`], but three rows in every four are buttons for touch
/// alone ([`Role::Pointer`]): a finger presses them, a turn passes them.
fn pointer_list(state: &State, ui: &mut Ui<State>) {
    let count = state.items;
    ui.scroll(|ui| {
        ui.list(
            count,
            Extent::Fixed(20),
            |i| FocusKey(1000 + i as u32),
            |ui, i, key| {
                let row = ui
                    .button(key, |ui, _| {
                        ui.text(format_args!("Item {i}"));
                    })
                    .fill_width()
                    .fill_height();
                if i % 4 != 0 {
                    row.role(Role::Pointer);
                }
            },
        );
    })
    .step(20)
    .font(&FONT, 10)
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// A turn steps over rows for touch alone as it steps over rows that take
/// no focus, to the next it reaches, though that is not built yet: the
/// rows kept around the focused one reach past them.
#[test]
fn a_turn_steps_over_rows_for_touch_alone() {
    let mut gui = Gui::new(config());
    let mut state = State {
        items: 40,
        ..State::new(pointer_list)
    };
    let now = Duration::ZERO;
    gui.settle(&mut state, now);
    let mut reached = vec![state.focus.current().unwrap().0 - 1000];
    for _ in 0..9 {
        assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
        gui.settle(&mut state, now);
        reached.push(state.focus.current().unwrap().0 - 1000);
    }
    assert_eq!(reached, (0..40).step_by(4).collect::<Vec<u32>>());
    assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
}

/// Rows before `state.flag`'s end take no focus: the first four, or with
/// `flag` the last four. The rest are buttons.
fn edged_list(state: &State, ui: &mut Ui<State>) {
    let count = state.items;
    let at_end = state.flag;
    ui.scroll(|ui| {
        ui.list(
            count,
            Extent::Fixed(20),
            |i| FocusKey(1000 + i as u32),
            |ui, i, key| {
                let plain = if at_end { i + 4 >= count } else { i < 4 };
                if plain {
                    ui.text(format_args!("Reading {i}"));
                } else {
                    ui.button(key, |ui, _| {
                        ui.text(format_args!("Item {i}"));
                    })
                    .fill_width()
                    .fill_height();
                }
            },
        );
    })
    .step(20)
    .font(&FONT, 10)
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// A list that starts or ends with rows that take no focus, scrolled so
/// they lie outside the rows shown, builds once a frame once settled: the
/// rows kept around the focused one do not flip between a wide reach and
/// a narrow one.
#[test]
fn rows_without_focus_at_a_lists_edge_build_once() {
    for at_end in [false, true] {
        let mut gui = Gui::new(config());
        let mut state = State {
            items: 30,
            flag: at_end,
            ..State::new(edged_list)
        };
        let mut now = Duration::ZERO;
        gui.settle(&mut state, now);
        let (there, back) = if at_end {
            (Move::Previous, Move::Next)
        } else {
            (Move::Next, Move::Previous)
        };
        if at_end {
            // To the last row that takes focus.
            for _ in 0..25 {
                assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
                frames(&mut gui, &mut state, &mut now, 30);
            }
        }
        let edge = state.focus.current().unwrap().0 - 1000;
        assert_eq!(edge, if at_end { 25 } else { 4 });
        for _ in 0..14 {
            assert_eq!(gui.move_focus(&mut state, there), KeyResponse::Handled);
            frames(&mut gui, &mut state, &mut now, 30);
        }
        for _ in 0..14 {
            assert_eq!(gui.move_focus(&mut state, back), KeyResponse::Handled);
            frames(&mut gui, &mut state, &mut now, 30);
        }
        assert_eq!(state.focus.current().unwrap().0 - 1000, edge);
        for _ in 0..3 {
            gui.state_changed();
            now += Duration::from_millis(16);
            gui.settle(&mut state, now);
            assert_eq!(gui.stats().builds, 1, "at_end {at_end}: {:?}", gui.stats());
        }
    }
}

/// Three buttons that press: the first does nothing else, the second does
/// a hold of its own, and the third does that hold and takes a tap only
/// to focus.
fn held_buttons(_: &State, ui: &mut Ui<State>) {
    ui.column(|ui| {
        ui.button(key(0), |ui, _| _ = ui.text("Plain"))
            .height(20)
            .fill_width()
            .on_press(State::press);
        ui.button(key(1), |ui, _| _ = ui.text("Held"))
            .height(20)
            .fill_width()
            .on_press(State::press)
            .on_touch_hold(State::hold);
        ui.button(key(2), |ui, _| _ = ui.text("Both"))
            .height(20)
            .fill_width()
            .on_press(State::press)
            .on_touch_hold(State::hold)
            .hold_to_press();
    })
    .font(&FONT, 10)
    .fill_width()
    .focus_scope(Boundary::Stop);
}

/// A finger on the button under `which`: down, held `ms`, moved `by`
/// across on the way, then lifted.
fn finger_on(
    gui: &mut Gui<State>,
    state: &mut State,
    which: u32,
    ms: u64,
    by: i32,
    now: &mut Duration,
) {
    let target = gui.rect_of(key(which)).unwrap();
    let at = Point::new(target.origin.x + 30, target.origin.y + 10);
    gui.touch(state, Touch::new(0, Phase::Began, at), *now);
    gui.settle(state, *now);
    if by != 0 {
        *now += Duration::from_millis(16);
        let to = Point::new(at.x + by, at.y);
        gui.touch(state, Touch::new(0, Phase::Moved, to), *now);
        gui.settle(state, *now);
    }
    // Settled along the way, as a board's loop does, so that a hold fires
    // at its time.
    let end = *now + Duration::from_millis(ms);
    while *now < end {
        *now += Duration::from_millis(50);
        gui.settle(state, *now);
    }
    let lift = Point::new(at.x + by, at.y);
    gui.touch(state, Touch::new(0, Phase::Ended, lift), *now);
    *now += Duration::from_millis(16);
    gui.settle(state, *now);
}

/// A finger held on a button with a hold of its own does the hold, not
/// the press, and focuses it; lifting it then presses nothing. A tap
/// presses it, as any button.
#[test]
fn a_held_finger_does_a_buttons_hold_in_place_of_its_press() {
    let (mut gui, mut state) = settled(held_buttons);
    let mut now = Duration::from_millis(100);
    finger_on(&mut gui, &mut state, 1, 600, 0, &mut now);
    assert_eq!((state.holds, state.presses), (1, 0));
    assert_eq!(state.focus.current(), Some(key(1)));
    finger_on(&mut gui, &mut state, 1, 80, 0, &mut now);
    assert_eq!((state.holds, state.presses), (1, 1));
    // Enter presses it.
    assert_eq!(gui.key(&mut state, Key::Enter), KeyResponse::Handled);
    assert_eq!((state.holds, state.presses), (1, 2));
}

/// A finger that moves away before the hold time does neither.
#[test]
fn a_finger_that_moves_away_does_neither_hold_nor_press() {
    let (mut gui, mut state) = settled(held_buttons);
    let mut now = Duration::from_millis(100);
    finger_on(&mut gui, &mut state, 1, 600, 20, &mut now);
    assert_eq!((state.holds, state.presses), (0, 0));
}

/// A finger held on a button with no hold of its own presses it, once.
#[test]
fn a_held_finger_presses_a_button_with_no_hold() {
    let (mut gui, mut state) = settled(held_buttons);
    let mut now = Duration::from_millis(100);
    finger_on(&mut gui, &mut state, 0, 600, 0, &mut now);
    assert_eq!((state.holds, state.presses), (0, 1));
}

/// With `hold_to_press` as well, a tap only focuses, and a hold does the
/// hold.
#[test]
fn a_hold_to_press_button_with_a_hold_is_focused_by_a_tap() {
    let (mut gui, mut state) = settled(held_buttons);
    let mut now = Duration::from_millis(100);
    finger_on(&mut gui, &mut state, 2, 80, 0, &mut now);
    assert_eq!((state.holds, state.presses), (0, 0));
    assert_eq!(state.focus.current(), Some(key(2)));
    finger_on(&mut gui, &mut state, 2, 600, 0, &mut now);
    assert_eq!((state.holds, state.presses), (1, 0));
}

/// A field and a button under it, as on a page that takes text.
fn field_and_button(state: &State, ui: &mut Ui<State>) {
    ui.column(|ui| {
        ui.text_field(key(1), &state.field, |s: &mut State| Some(&mut s.field))
            .fill_width()
            .on_submit(State::press)
            .on_active(|s: &mut State, on| s.active = Some(on));
        ui.button(key(2), |ui, _| _ = ui.text("Go"))
            .height(20)
            .fill_width()
            .on_press(State::back);
    })
    .font(&FONT, 10)
    .fill_width()
    .focus_scope(Boundary::Stop);
}

/// A press of the wheel on a field being edited ends the edit without
/// submitting it, where Enter submits it; on a field at rest it starts
/// the edit, and on a button it presses it, as Enter does.
#[test]
fn select_ends_an_edit_without_submitting_it() {
    let (mut gui, mut state) = settled(field_and_button);
    let mut now = Duration::ZERO;
    assert_eq!(state.focus.current(), Some(key(1)));
    assert_eq!(gui.select(&mut state), KeyResponse::Handled);
    assert_eq!(state.active, Some(true));
    _ = gui.key(&mut state, Key::Character('a'));
    frames(&mut gui, &mut state, &mut now, 1);
    assert_eq!(gui.select(&mut state), KeyResponse::Handled);
    assert_eq!(state.active, Some(false));
    assert_eq!(state.presses, 0);
    assert_eq!(state.field.text(), "a");
    // Enter, while editing, submits.
    assert_eq!(gui.select(&mut state), KeyResponse::Handled);
    assert_eq!(state.active, Some(true));
    assert_eq!(gui.key(&mut state, Key::Enter), KeyResponse::Handled);
    assert_eq!((state.presses, state.active), (1, Some(false)));
    // A button.
    frames(&mut gui, &mut state, &mut now, 1);
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
    assert_eq!(state.focus.current(), Some(key(2)));
    assert_eq!(gui.select(&mut state), KeyResponse::Handled);
    assert_eq!(state.backs, 1);
}

/// A button taller than the view, then one that fits, in a scroll that
/// keeps a margin past the focused one.
fn tall_first(_: &State, ui: &mut Ui<State>) {
    ui.scroll(|ui| {
        ui.button(FocusKey(1), |ui, _| {
            ui.text("Tall");
        })
        .fill_width()
        .height(3 * H);
        ui.button(FocusKey(2), |ui, _| {
            ui.text("Next");
        })
        .fill_width()
        .height(20);
    })
    .step(20)
    .focus_margin(12)
    .font(&FONT, 10)
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// Focus on a node taller than the view, at the top of what scrolls,
/// shows its top, the margin notwithstanding; turns step through it until
/// its bottom and the margin past it show, then move to the next; turning
/// back shows its bottom first.
#[test]
fn a_tall_node_first_in_a_scroll_shows_its_top() {
    let mut gui = Gui::new(config());
    let mut state = State::new(tall_first);
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    let mut run = |gui: &mut Gui<State>, state: &mut State| {
        for _ in 0..60 {
            now += Duration::from_millis(16);
            gui.settle(state, now);
        }
    };
    run(&mut gui, &mut state);
    assert_eq!(state.focus.current(), Some(FocusKey(1)));
    assert_eq!(gui.rect_of(FocusKey(1)).unwrap().origin.y, 0);
    // A step at a time while its bottom is hidden, then to the next.
    let mut turns = 0;
    let mut last = gui.rect_of(FocusKey(1)).unwrap();
    while state.focus.current() == Some(FocusKey(1)) {
        last = gui.rect_of(FocusKey(1)).unwrap();
        assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
        run(&mut gui, &mut state);
        turns += 1;
        assert!(turns < 20, "never left the tall node");
    }
    assert!(turns > 5, "stepped through in {turns} turns");
    // Its bottom, and the margin past it, showed before focus moved on.
    assert_eq!(last.origin.y + last.size.height as i32 + 12, H as i32);
    assert_eq!(state.focus.current(), Some(FocusKey(2)));
    assert_eq!(
        gui.move_focus(&mut state, Move::Previous),
        KeyResponse::Handled
    );
    run(&mut gui, &mut state);
    assert_eq!(state.focus.current(), Some(FocusKey(1)));
    let tall = gui.rect_of(FocusKey(1)).unwrap();
    assert!(
        tall.origin.y + (tall.size.height as i32) <= H as i32,
        "its bottom is hidden: {tall:?}"
    );
}

/// Buttons that keep 3 of room around what focus reveals of them, in a
/// scroll that keeps a margin past the focused one: ten 20 tall, or with
/// `flag`, one taller than the view first.
fn inset_buttons(state: &State, ui: &mut Ui<State>) {
    let tall = state.flag;
    ui.scroll(|ui| {
        for i in 0..10 {
            ui.button(FocusKey(i), |ui, _| {
                ui.text("Row");
            })
            .fill_width()
            .height(if tall && i == 0 { 3 * H } else { 20 })
            .padding(Insets::all(4))
            .focus_inset(Insets::all(3));
        }
    })
    .step(20)
    .focus_margin(12)
    .font(&FONT, 10)
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// Focus reveals a button's box less its focus inset, with the margin past
/// that: the inset of its box may lie beyond the view. A scroll steps
/// through a tall one until that much of it shows.
#[test]
fn focus_reveals_a_button_less_its_focus_inset() {
    let settle = |gui: &mut Gui<State>, state: &mut State, now: &mut Duration| {
        for _ in 0..60 {
            *now += Duration::from_millis(16);
            gui.settle(state, *now);
        }
    };
    let mut gui = Gui::new(config());
    let mut state = State::new(inset_buttons);
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    while state.focus.current() != Some(FocusKey(5)) {
        assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
        settle(&mut gui, &mut state, &mut now);
    }
    let shown = gui.focus_rect_of(FocusKey(5)).unwrap();
    let whole = gui.rect_of(FocusKey(5)).unwrap();
    assert_eq!(shown, whole.inset(Insets::all(3)));
    assert_eq!(shown.bottom() + 12, H as i32);
    // Its box reaches 3 past that, into the margin.
    assert_eq!(whole.bottom() + 12, H as i32 + 3);

    let mut gui = Gui::new(config());
    let mut state = State::new(inset_buttons);
    state.flag = true;
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    let mut last = gui.focus_rect_of(FocusKey(0)).unwrap();
    while state.focus.current() == Some(FocusKey(0)) {
        last = gui.focus_rect_of(FocusKey(0)).unwrap();
        assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
        settle(&mut gui, &mut state, &mut now);
    }
    assert_eq!(last.bottom() + 12, H as i32);
}

/// A row of natural height whose height follows its id: 20, 30 or 40.
fn varied_row(_: &State, ui: &mut Ui<State>, key: FocusKey) {
    ui.button(key, |ui, _| {
        ui.rect();
    })
    .fill_width()
    .height(20 + (key.0 % 3) * 10);
}

/// The list of `state.ids` in rows of varied height, alone in a scroll
/// pinned while `flag`.
fn varied_screen(state: &State, ui: &mut Ui<State>) {
    let options = ScrollOptions {
        pin_to_end: state.flag.then_some(state.generation),
        ..ScrollOptions::default()
    };
    ui.scroll_with(options, |ui| {
        ui.list(
            state.ids.len(),
            state.extent,
            |i| FocusKey(1000 + state.ids[i]),
            |ui, _, key| varied_row(state, ui, key),
        )
        .gap(state.gap);
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

const NATURAL: Extent = Extent::Natural {
    estimate: 10,
    remember: 16,
};

/// T-C1, T-C2: rows coming or going at the front of a list of natural
/// heights read back from its end leave the row shown where it was, its
/// remembered heights going with their rows.
#[test]
fn rows_coming_and_going_at_the_front_leave_the_row_shown_still() {
    let mut state = State::list(varied_screen, 60, NATURAL, 0);
    state.flag = true;
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 20);
    // Back from the end, a row at a time, measuring the rows passed.
    for _ in 0..20 {
        let _ = gui.move_focus(&mut state, Move::Previous);
        frames(&mut gui, &mut state, &mut now, 20);
    }
    let shown = state.focus.current().expect("a row has focus");
    let was = gui.rect_of(shown).expect("shown");
    state.ids.insert(0, 500);
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 3);
    assert_eq!(gui.rect_of(shown), Some(was));
    state.ids.drain(..5);
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 3);
    assert_eq!(gui.rect_of(shown), Some(was));
}

/// T1: a pinned list read back from its end glides to its new end when
/// its pin's generation changes, and focus stays where it was. Its rows
/// measured, it arrives within two glides' time: one there, and one more
/// for the new row, which measures other than estimated as it comes into
/// view.
#[test]
fn a_new_pin_generation_glides_to_the_end_and_leaves_focus() {
    let extent = Extent::Natural {
        estimate: 10,
        remember: 64,
    };
    let mut state = State::list(varied_screen, 40, extent, 0);
    state.flag = true;
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 20);
    // Read back a row at a time, which measures every row.
    while state.focus.current() != Some(FocusKey(1010)) {
        assert_eq!(
            gui.move_focus(&mut state, Move::Previous),
            KeyResponse::Handled
        );
        frames(&mut gui, &mut state, &mut now, 20);
    }
    assert!(gui.rect_of(FocusKey(1039)).is_none());

    state.ids.push(40);
    state.generation += 1;
    gui.state_changed();
    let at_end = |gui: &Gui<State>| {
        gui.rect_of(FocusKey(1040))
            .is_some_and(|r| r.bottom() == H as i32)
    };
    frames(&mut gui, &mut state, &mut now, 1);
    assert!(!at_end(&gui), "it glides, rather than jumping");
    frames(&mut gui, &mut state, &mut now, 25);
    assert!(at_end(&gui), "{:?}", gui.rect_of(FocusKey(1040)));
    assert_eq!(state.focus.current(), Some(FocusKey(1010)));
    frames(&mut gui, &mut state, &mut now, 10);
    assert!(at_end(&gui));
    assert!(at_rest(&mut gui, &mut state, &mut now));
}

/// A pinned list read far back, its rows between unmeasured, glides on to
/// its new end as the rows it passes measure taller than estimated.
#[test]
fn a_new_pin_generation_reaches_an_end_past_unmeasured_rows() {
    let mut state = State::list(varied_screen, 60, NATURAL, 0);
    state.flag = true;
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    state.focus.request(FocusKey(1010));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 60);
    assert_eq!(state.focus.current(), Some(FocusKey(1010)));

    state.ids.push(60);
    state.generation += 1;
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 90);
    let last = gui.rect_of(FocusKey(1060)).expect("the new end is built");
    assert_eq!(last.bottom(), H as i32, "{last:?}");
    assert_eq!(state.focus.current(), Some(FocusKey(1010)));
    assert!(at_rest(&mut gui, &mut state, &mut now));
}

/// T2: a pinned list too short to fill its scroll sits on the scroll's
/// bottom edge, and stays there as a row is added.
#[test]
fn short_pinned_content_sits_on_the_bottom_edge() {
    fn screen(state: &State, ui: &mut Ui<State>) {
        let options = ScrollOptions {
            pin_to_end: Some(state.generation),
            ..ScrollOptions::default()
        };
        ui.scroll_with(options, |ui| rows(state, ui))
            .short_content(Align::End)
            .fill_width()
            .fill_height()
            .focus_scope(Boundary::Stop);
    }
    let mut state = State::list(screen, 2, NATURAL, 20);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 2);
    assert_eq!(gui.rect_of(FocusKey(1001)).unwrap().bottom(), H as i32);
    assert_eq!(gui.rect_of(FocusKey(1000)).unwrap().origin.y, H as i32 - 40);
    state.ids.push(2);
    gui.state_changed();
    for _ in 0..20 {
        frames(&mut gui, &mut state, &mut now, 1);
        assert_eq!(gui.rect_of(FocusKey(1002)).unwrap().bottom(), H as i32);
        assert_eq!(gui.rect_of(FocusKey(1000)).unwrap().origin.y, H as i32 - 60);
    }
}

/// T3: a field below a pinned list growing from one line to three keeps
/// the list at its end, above the field.
#[test]
fn a_field_growing_below_a_pinned_list_keeps_it_at_its_end() {
    fn screen(state: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            let options = ScrollOptions {
                pin_to_end: Some(0),
                ..ScrollOptions::default()
            };
            ui.scroll_with(options, |ui| rows(state, ui))
                .fill_width()
                .fill_height();
            ui.text_field(key(1), &state.field, |s: &mut State| Some(&mut s.field))
                .max_lines(3)
                .fill_width();
        })
        .fill_width()
        .fill_height()
        .focus_scope(Boundary::Stop);
    }
    let mut state = State::list(screen, 30, NATURAL, 20);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    // Written in, as a composer is.
    state.focus.request(key(1));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 20);
    assert_eq!(state.focus.current(), Some(key(1)));
    let field = gui.rect_of(key(1)).expect("the field");
    assert_eq!(
        gui.rect_of(FocusKey(1029)).unwrap().bottom(),
        field.origin.y
    );

    state.field = EditBuffer::with_text(Text("a ".repeat(40)));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 30);
    let grown = gui.rect_of(key(1)).expect("the field");
    assert_eq!(
        grown.size.height,
        field.size.height + 20,
        "{field:?} -> {grown:?}"
    );
    assert_eq!(
        gui.rect_of(FocusKey(1029)).unwrap().bottom(),
        grown.origin.y
    );
}

// --- Row motion ---

const ROW_MOTION: Animation = Animation::ease_out(Duration::from_millis(400));

/// How much `of` says for the row `id`.
fn extra(of: &[(u32, u32)], id: u32) -> u32 {
    of.iter().find(|&&(i, _)| i == id).map_or(0, |&(_, n)| n)
}

/// The rows of `state.ids`, each `row_height` tall and as much more as
/// `grown` says, with as much room at its top as `insets` says, easing to
/// where a row that changed height moves them; in a scroll pinned while
/// `flag`, where content shorter than the view sits at its end.
fn sliding_screen(state: &State, ui: &mut Ui<State>) {
    let options = ScrollOptions {
        pin_to_end: state.flag.then_some(state.generation),
        ..ScrollOptions::default()
    };
    ui.scroll_with(options, |ui| {
        ui.list(
            state.ids.len(),
            state.extent,
            |i| FocusKey(1000 + state.ids[i]),
            |ui, i, key| {
                let id = state.ids[i];
                let inset = extra(&state.insets, id);
                ui.stack(|ui| {
                    ui.button(key, |ui, _| {
                        ui.rect();
                    })
                    .fill_width()
                    .height(state.row_height + extra(&state.grown, id));
                })
                .fill_width()
                .pad_top(inset)
                .row_inset(inset);
            },
        )
        .gap(state.gap)
        .row_motion(ROW_MOTION);
    })
    .short_content(Align::End)
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// `len` rows 20 tall, measured, shown to their end and focused on the
/// last when `pinned`, else from their start and focused on the first.
fn sliding(len: u32, pinned: bool) -> (Gui<State>, State, Duration) {
    let mut state = State::list(sliding_screen, len, NATURAL, 20);
    state.flag = pinned;
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    state
        .focus
        .request(FocusKey(1000 + if pinned { len - 1 } else { 0 }));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 30);
    (gui, state, now)
}

/// Where the row `id` is drawn.
fn row_at(gui: &Gui<State>, id: u32) -> Rect {
    gui.rect_of(FocusKey(1000 + id))
        .unwrap_or_else(|| panic!("row {id} is built"))
}

/// The slide's curve: `from` at the start, easing out to nothing over
/// 400 ms.
fn slide_curve(from: i32, elapsed: Duration) -> i32 {
    let total = 400i64;
    let left = (total - elapsed.as_millis() as i64).max(0);
    (i64::from(from) * left * left / (total * total)) as i32
}

/// Every pair of neighbors built lies edge to edge: nothing slides.
fn edge_to_edge(gui: &Gui<State>, state: &State) -> bool {
    state.ids.windows(2).all(|pair| {
        match (
            gui.rect_of(FocusKey(1000 + pair[0])),
            gui.rect_of(FocusKey(1000 + pair[1])),
        ) {
            (Some(a), Some(b)) => {
                b.origin.y == a.bottom() + (state.gap + extra(&state.insets, pair[1])) as i32
            }
            _ => true,
        }
    })
}

/// T-A1: in a list shown to its end, a row grown pushes the rows before it
/// up; they ease there from where they were, and it and the rows after it
/// never move.
#[test]
fn rows_before_a_row_grown_at_the_end_ease_up_to_it() {
    let (mut gui, mut state, mut now) = sliding(30, true);
    assert_eq!(row_at(&gui, 29).origin.y, 80);
    assert_eq!(row_at(&gui, 26).origin.y, 20);
    state.grown.push((27, 10));
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    loop {
        frames(&mut gui, &mut state, &mut now, 1);
        let elapsed = now - start;
        assert_eq!(row_at(&gui, 27).bottom(), 60);
        assert_eq!(row_at(&gui, 28).origin.y, 60);
        assert_eq!(row_at(&gui, 29).origin.y, 80);
        let y = row_at(&gui, 26).origin.y;
        let want = 10 + slide_curve(10, elapsed);
        assert!((y - want).abs() <= 1, "{elapsed:?}: {y}, not {want}");
        assert_eq!(row_at(&gui, 25).origin.y, y - 20);
        if elapsed >= Duration::from_millis(400) {
            break;
        }
    }
    assert_eq!(now - start, Duration::from_millis(400));
    assert_eq!(row_at(&gui, 26).origin.y, 10);
    assert!(at_rest(&mut gui, &mut state, &mut now));
}

/// T-A2: in a list shown from its start, a row grown pushes the rows after
/// it down; they ease there, and the rows before it never move.
#[test]
fn rows_after_a_row_grown_ease_down_from_it() {
    let (mut gui, mut state, mut now) = sliding(30, false);
    state.grown.push((2, 10));
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    let mut slid = false;
    loop {
        frames(&mut gui, &mut state, &mut now, 1);
        let elapsed = now - start;
        assert_eq!(row_at(&gui, 0).origin.y, 0);
        assert_eq!(row_at(&gui, 1).origin.y, 20);
        assert_eq!(row_at(&gui, 2).origin.y, 40);
        let y = row_at(&gui, 3).origin.y;
        let want = 70 - slide_curve(10, elapsed);
        assert!((y - want).abs() <= 1, "{elapsed:?}: {y}, not {want}");
        slid |= y < 70;
        assert_eq!(row_at(&gui, 4).origin.y, y + 20);
        if elapsed >= Duration::from_millis(400) {
            break;
        }
    }
    assert!(slid);
    assert_eq!(row_at(&gui, 3).origin.y, 70);
    assert!(at_rest(&mut gui, &mut state, &mut now));
}

/// T-A3: rows measured for the first time as focus reaches them, taller
/// or shorter than estimated, never slide.
#[test]
fn rows_measured_as_they_come_into_view_never_slide() {
    let mut state = State::list(sliding_screen, 40, NATURAL, 20);
    state.grown = (0..40).map(|id| (id, (id % 3) * 10)).collect();
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    for _ in 0..39 {
        let _ = gui.move_focus(&mut state, Move::Next);
        for _ in 0..4 {
            frames(&mut gui, &mut state, &mut now, 1);
            assert!(edge_to_edge(&gui, &state), "at {now:?}");
        }
    }
    assert_eq!(state.focus.current(), Some(FocusKey(1039)));
    // And back, rows measured, then the first rows measured again.
    for _ in 0..39 {
        let _ = gui.move_focus(&mut state, Move::Previous);
        frames(&mut gui, &mut state, &mut now, 1);
        assert!(edge_to_edge(&gui, &state), "at {now:?}");
    }
}

/// T-A4: a row grown while the rows before it still ease from another
/// moves them on from where they are, with no jump.
#[test]
fn a_slide_retargeted_goes_on_from_where_it_is() {
    let (mut gui, mut state, mut now) = sliding(30, true);
    state.grown.push((27, 10));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 12);
    let before = row_at(&gui, 26).origin.y;
    assert!(before > 10, "still easing: {before}");
    state.grown.push((28, 10));
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    frames(&mut gui, &mut state, &mut now, 1);
    let after = row_at(&gui, 26).origin.y;
    // A frame on, it eased a little further: up, and by no more than a
    // frame's easing.
    assert!(
        after <= before && before - after <= 2,
        "{before} -> {after}"
    );
    // Row 27 eases up to 28 now too, from where it was.
    assert_eq!(
        row_at(&gui, 27).bottom(),
        50 + slide_curve(10, now - start).max(0)
    );
    loop {
        frames(&mut gui, &mut state, &mut now, 1);
        if now - start >= Duration::from_millis(400) {
            break;
        }
    }
    assert_eq!(row_at(&gui, 26).origin.y, 0);
    assert_eq!(row_at(&gui, 27).bottom(), 50);
    assert!(at_rest(&mut gui, &mut state, &mut now));
}

/// T-A5: a row added to pinned content shorter than the view, which sits
/// at the view's end, slides nothing; a row there grown eases the rows
/// before it up, as at the end of a long list.
#[test]
fn a_row_added_to_short_content_slides_nothing() {
    let (mut gui, mut state, mut now) = sliding(2, true);
    assert_eq!(row_at(&gui, 1).bottom(), H as i32);
    state.ids.push(2);
    gui.state_changed();
    for _ in 0..30 {
        frames(&mut gui, &mut state, &mut now, 1);
        assert!(edge_to_edge(&gui, &state), "at {now:?}");
        assert_eq!(row_at(&gui, 2).bottom(), H as i32);
        assert_eq!(row_at(&gui, 0).origin.y, H as i32 - 60);
    }

    state.grown.push((1, 10));
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    loop {
        frames(&mut gui, &mut state, &mut now, 1);
        let elapsed = now - start;
        assert_eq!(row_at(&gui, 2).origin.y, 80);
        assert_eq!(row_at(&gui, 1).bottom(), 80);
        let y = row_at(&gui, 0).origin.y;
        let want = 30 + slide_curve(10, elapsed);
        assert!((y - want).abs() <= 1, "{elapsed:?}: {y}, not {want}");
        if elapsed >= Duration::from_millis(400) {
            break;
        }
    }
    assert_eq!(row_at(&gui, 0).origin.y, 30);
    assert!(at_rest(&mut gui, &mut state, &mut now));
}

/// T-A6: a pinned list read back glides to its new end when its pin's
/// generation changes, and slides nothing on the way.
#[test]
fn a_glide_to_a_new_end_slides_nothing() {
    let (mut gui, mut state, mut now) = sliding(30, true);
    for _ in 0..12 {
        let _ = gui.move_focus(&mut state, Move::Previous);
        frames(&mut gui, &mut state, &mut now, 20);
    }
    state.ids.push(30);
    state.generation += 1;
    gui.state_changed();
    for _ in 0..40 {
        frames(&mut gui, &mut state, &mut now, 1);
        assert!(edge_to_edge(&gui, &state), "at {now:?}");
    }
    assert_eq!(row_at(&gui, 30).bottom(), H as i32);
}

/// T-A7: room opening at a row's top moves what it shows and the rows
/// after it, which ease there; the rows before it stay.
#[test]
fn room_opening_at_a_rows_top_eases_what_it_shows_down() {
    let (mut gui, mut state, mut now) = sliding(30, false);
    state.insets.push((2, 20));
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    frames(&mut gui, &mut state, &mut now, 1);
    assert_eq!(row_at(&gui, 1).origin.y, 20);
    let y = row_at(&gui, 2).origin.y;
    assert!((40..60).contains(&y), "{y}");
    assert_eq!(y, 60 - slide_curve(20, now - start));
    assert_eq!(row_at(&gui, 3).origin.y, y + 20);
    frames(&mut gui, &mut state, &mut now, 30);
    assert_eq!(row_at(&gui, 2).origin.y, 60);
    assert_eq!(row_at(&gui, 3).origin.y, 80);
    assert_eq!(row_at(&gui, 1).origin.y, 20);
}

/// T-A8: the slide eases out along its curve, to within a pixel.
#[test]
fn a_slide_eases_out() {
    let (mut gui, mut state, mut now) = sliding(30, false);
    state.grown.push((0, 50));
    gui.state_changed();
    now += Duration::from_millis(16);
    let start = now;
    for ms in [0u64, 100, 200, 300, 400] {
        let at = start + Duration::from_millis(ms);
        gui.settle(&mut state, at);
        let y = row_at(&gui, 1).origin.y;
        let want = 70 - slide_curve(50, at - start);
        assert!((y - want).abs() <= 1, "{ms} ms: {y}, not {want}");
    }
    assert_eq!(row_at(&gui, 1).origin.y, 70);
}

/// T-A9: a row grown while the list coasts from a fling moves the rows it
/// pushes by its growth alone: the coast moves every row alike.
#[test]
fn a_row_grown_in_a_fling_slides_by_its_growth_alone() {
    let (mut gui, mut state, mut now) = sliding(60, false);
    let from = Point::new(60, 90);
    let to = Point::new(60, 60);
    drag(&mut gui, &mut state, &mut now, from, to, 3);
    gui.touch(&mut state, Touch::new(0, Phase::Ended, to), now);
    frames(&mut gui, &mut state, &mut now, 3);
    // The row coming into view next, past the bottom.
    let shown: Vec<u32> = state
        .ids
        .iter()
        .copied()
        .filter(|&id| {
            gui.rect_of(FocusKey(1000 + id))
                .is_some_and(|r| r.origin.y > 0 && r.bottom() < H as i32)
        })
        .collect();
    let k = shown[shown.len() - 1] + 1;
    state.grown.push((k, 10));
    gui.state_changed();
    let (mut gaps, mut tops) = (Vec::new(), Vec::new());
    for _ in 0..30 {
        frames(&mut gui, &mut state, &mut now, 1);
        let rows = [k - 1, k, k + 1].map(|id| gui.rect_of(FocusKey(1000 + id)));
        let [Some(before), Some(grown), Some(after)] = rows else {
            break;
        };
        let gap = after.origin.y - grown.bottom();
        assert!((-10..=0).contains(&gap), "{gaps:?} {gap}");
        assert_eq!(grown.origin.y, before.bottom());
        gaps.push(gap);
        tops.push(grown.origin.y);
    }
    assert!(gaps.len() >= 10, "{gaps:?}");
    assert!(tops[0] > tops[9], "it coasts: {tops:?}");
    assert!(gaps.windows(2).all(|w| w[0] <= w[1]), "{gaps:?}");
    assert!(gaps[0] < 0, "{gaps:?}");
    if gaps.len() > 25 {
        assert_eq!(gaps[25], 0, "{gaps:?}");
    }
}

/// T-A10: sent while shown to its end, a new row comes and the row that
/// was newest loses its caption as the list glides to its new end: only
/// the rows that caption held up ease, by the caption's height.
#[test]
fn a_caption_lost_as_a_row_is_sent_eases_the_rows_it_held() {
    const CAPTION: u32 = 21;
    let (mut gui, mut state, mut now) = sliding(30, true);
    state.grown.push((29, CAPTION));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 40);
    assert_eq!(row_at(&gui, 29).bottom(), H as i32);
    state.grown.clear();
    state.ids.push(30);
    state.generation += 1;
    gui.state_changed();
    let mut gaps = Vec::new();
    for _ in 0..40 {
        frames(&mut gui, &mut state, &mut now, 1);
        let gap = row_at(&gui, 29).origin.y - row_at(&gui, 28).bottom();
        assert!((0..=CAPTION as i32).contains(&gap), "{gaps:?} {gap}");
        if let Some(new) = gui.rect_of(FocusKey(1030)) {
            assert_eq!(new.origin.y, row_at(&gui, 29).bottom());
        }
        assert_eq!(row_at(&gui, 28).origin.y, row_at(&gui, 27).bottom());
        gaps.push(gap);
    }
    assert!(gaps.windows(2).all(|w| w[0] >= w[1]), "{gaps:?}");
    assert_eq!(*gaps.last().unwrap(), 0, "{gaps:?}");
    assert_eq!(row_at(&gui, 30).bottom(), H as i32);
}

/// T-A11: a settle built several times, focus moving after the row grew,
/// keeps the slide the first build started.
#[test]
fn a_slide_outlasts_the_builds_after_it() {
    let (mut gui, mut state, mut now) = sliding(30, true);
    state.grown.push((27, 10));
    state.focus.request(FocusKey(1028));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 1);
    assert!(gui.stats().builds >= 2, "{:?}", gui.stats());
    assert_eq!(state.focus.current(), Some(FocusKey(1028)));
    let y = row_at(&gui, 26).origin.y;
    assert!(y > 15, "{y}");
    frames(&mut gui, &mut state, &mut now, 30);
    assert_eq!(row_at(&gui, 26).origin.y, 10);
}

/// [`sliding_screen`] under a bar `state.pad.0` tall.
fn sliding_under_a_bar(state: &State, ui: &mut Ui<State>) {
    ui.column(|ui| {
        ui.rect().fill_width().height(state.pad.0);
        sliding_screen(state, ui);
    })
    .fill_width()
    .fill_height();
}

/// T-A12: a row grown as the scroll its list is in moves with what is
/// around it slides only by what the row grew: the scroll moving carries
/// its rows at once.
#[test]
fn rows_slide_by_a_row_grown_not_by_their_scroll_moving() {
    let mut state = State::list(sliding_under_a_bar, 30, NATURAL, 20);
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    state.focus.request(FocusKey(1000));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 30);
    assert_eq!(row_at(&gui, 3).origin.y, 60);
    state.pad.0 = 20;
    state.grown.push((2, 10));
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    let mut slid = false;
    loop {
        frames(&mut gui, &mut state, &mut now, 1);
        let elapsed = now - start;
        assert_eq!(row_at(&gui, 0).origin.y, 20);
        assert_eq!(row_at(&gui, 2).origin.y, 60);
        let y = row_at(&gui, 3).origin.y;
        let want = 90 - slide_curve(10, elapsed);
        assert!((y - want).abs() <= 1, "{elapsed:?}: {y}, not {want}");
        slid |= y < 90;
        if elapsed >= Duration::from_millis(400) {
            break;
        }
    }
    assert!(slid);
    assert!(at_rest(&mut gui, &mut state, &mut now));
}

// --- Fading on a change ---

const REFADE: Duration = Duration::from_millis(400);

/// White, 20 square, while `items` is not 0, in a stack that fades in
/// again as `items` changes.
fn refaded(state: &State, ui: &mut Ui<State>) -> FocusKey {
    let key = key(5);
    ui.stack(|ui| {
        if state.items != 0 {
            ui.rect().size(20, 20).fill(Rgb565::new(31, 63, 31));
        }
    })
    .size(20, 20)
    .key(key)
    .fade_on_change(state.items as u32, Animation::linear(REFADE));
    key
}

/// The fading stack under a sibling always built, whose border is there
/// while `flag`, and after `gap` rows of room that come and go before it.
fn fading(state: &State, ui: &mut Ui<State>) {
    ui.column(|ui| {
        ui.rect()
            .size(W, 10)
            .when(state.flag, |r| r.border(1, Rgb565::new(31, 0, 0)));
        if state.gap != 0 {
            ui.rect().size(W, state.gap);
        }
        refaded(state, ui);
    })
    .align_children(Align::Start)
    .fill_width()
    .fill_height();
}

/// How much of the fading stack shows, 0 to 255, read from the middle of
/// its white as painted whole.
fn shown(gui: &mut Gui<State>, state: &State) -> u32 {
    let at = gui.rect_of(key(5)).map(middle).expect("the stack is built");
    let mut pixels = vec![0u8; (W * H * 2) as usize];
    gui.damage_all();
    let _ = gui.paint(state, &mut Framebuffer::new(&mut pixels, W, H).unwrap());
    let i = ((at.y as u32 * W + at.x as u32) * 2) as usize;
    let pixel = u16::from_be_bytes([pixels[i], pixels[i + 1]]);
    u32::from((pixel >> 5) & 0x3f) * 255 / 63
}

/// A fading stack showing 1, settled.
fn fading_one() -> (Gui<State>, State, Duration) {
    let mut gui = Gui::new(config());
    let mut state = State::new(fading);
    state.items = 1;
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 2);
    (gui, state, now)
}

/// Settles at `at`, then how much shows.
fn shown_at(gui: &mut Gui<State>, state: &mut State, at: Duration) -> u32 {
    gui.settle(state, at);
    shown(gui, state)
}

fn near(level: u32, want: u32) -> bool {
    level.abs_diff(want) <= 5
}

/// T-B1: what a fading stack holds shows at once the first time it is
/// built.
#[test]
fn a_fade_on_change_shows_at_once_at_first() {
    let mut gui = Gui::new(config());
    let mut state = State::new(fading);
    state.items = 1;
    gui.settle(&mut state, Duration::ZERO);
    assert_eq!(shown(&mut gui, &state), 255);
    assert_eq!(gui.next_frame(), None);
}

/// T-B2: a change of value fades it in again from nothing, evenly.
#[test]
fn a_change_of_value_fades_in_again_from_nothing() {
    let (mut gui, mut state, now) = fading_one();
    state.items = 2;
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    assert_eq!(shown_at(&mut gui, &mut state, start), 0);
    let mid = shown_at(&mut gui, &mut state, start + REFADE / 2);
    assert!(near(mid, 128), "{mid}");
    assert_eq!(shown_at(&mut gui, &mut state, start + REFADE), 255);
    assert_eq!(gui.next_frame(), None);
}

/// T-B3: built again with the same value, it does not fade.
#[test]
fn the_same_value_built_again_does_not_fade() {
    let (mut gui, mut state, mut now) = fading_one();
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 1);
    assert_eq!(gui.stats().builds, 1);
    assert_eq!(shown(&mut gui, &state), 255);
    assert_eq!(gui.next_frame(), None);
}

/// A list of rows, each a button holding a fading stack, white while
/// `items` is not 0.
fn fading_rows(state: &State, ui: &mut Ui<State>) {
    ui.scroll(|ui| {
        ui.list(
            state.ids.len(),
            state.extent,
            |i| FocusKey(1000 + state.ids[i]),
            |ui, _, key| {
                ui.button(key, |ui, _| {
                    ui.stack(|ui| {
                        ui.rect().size(10, 10).fill(Rgb565::new(31, 63, 31));
                    })
                    .fade_on_change(state.items as u32, Animation::linear(REFADE));
                })
                .fill_width()
                .height(20);
            },
        );
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// T-B4: a row scrolled out of view, and so no longer built, comes back
/// showing its stack at once, though its value changed while it was away.
#[test]
fn a_row_scrolled_away_and_back_shows_at_once() {
    let mut state = State::list(fading_rows, 30, Extent::Fixed(20), 20);
    state.items = 1;
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    state.focus.request(FocusKey(1029));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 30);
    assert!(
        gui.rect_of(FocusKey(1000)).is_none(),
        "the first row is built"
    );
    state.items = 2;
    state.focus.request(FocusKey(1000));
    gui.state_changed();
    let mut seen = 0;
    for _ in 0..30 {
        frames(&mut gui, &mut state, &mut now, 1);
        let Some(row) = gui.rect_of(FocusKey(1000)) else {
            continue;
        };
        if row.origin.y < 0 || row.bottom() > H as i32 {
            continue;
        }
        let at = middle(row);
        let mut pixels = vec![0u8; (W * H * 2) as usize];
        gui.damage_all();
        let _ = gui.paint(&state, &mut Framebuffer::new(&mut pixels, W, H).unwrap());
        let i = ((at.y as u32 * W + at.x as u32) * 2) as usize;
        assert_eq!(
            u16::from_be_bytes([pixels[i], pixels[i + 1]]),
            0xffff,
            "row at {}",
            row.origin.y
        );
        seen += 1;
    }
    assert!(seen > 0, "the first row came back into view");
}

/// The fading stack, keyed, after `gap` rows of room that come and go
/// before it.
fn fading_keyed(state: &State, ui: &mut Ui<State>) {
    ui.column(|ui| {
        if state.gap != 0 {
            ui.rect().size(W, state.gap);
        }
        ui.row(|ui| {
            refaded(state, ui);
        });
    })
    .align_children(Align::Start)
    .fill_width()
    .fill_height();
}

/// T-B5: a keyed stack moved to another parent and place mid-fade fades on.
#[test]
fn a_keyed_stack_moved_mid_fade_fades_on() {
    let mut gui = Gui::new(config());
    let mut state = State::new(fading_keyed);
    state.items = 1;
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 2);
    state.items = 2;
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    assert_eq!(shown_at(&mut gui, &mut state, start), 0);
    state.gap = 30;
    gui.state_changed();
    let quarter = shown_at(&mut gui, &mut state, start + REFADE / 4);
    assert!(near(quarter, 64), "{quarter}");
    assert_eq!(gui.rect_of(key(5)).unwrap().origin.y, 30);
    let mid = shown_at(&mut gui, &mut state, start + REFADE / 2);
    assert!(near(mid, 128), "{mid}");
}

/// T-B6: a stack built empty at 0 that gains what it holds at 1 fades it
/// in.
#[test]
fn content_appearing_in_an_empty_stack_fades_in() {
    let mut gui = Gui::new(config());
    let mut state = State::new(fading);
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 2);
    state.items = 1;
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    assert_eq!(shown_at(&mut gui, &mut state, start), 0);
    let mid = shown_at(&mut gui, &mut state, start + REFADE / 2);
    assert!(near(mid, 128), "{mid}");
    assert_eq!(shown_at(&mut gui, &mut state, start + REFADE), 255);
}

/// T-B7: a sibling before it changing its look in the same build as the
/// value, and again mid-fade, neither restarts the fade nor stops it.
#[test]
fn a_sibling_changing_beside_it_leaves_the_fade_be() {
    let (mut gui, mut state, now) = fading_one();
    state.items = 2;
    state.flag = true;
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    assert_eq!(shown_at(&mut gui, &mut state, start), 0);
    state.flag = false;
    gui.state_changed();
    let quarter = shown_at(&mut gui, &mut state, start + REFADE / 4);
    assert!(near(quarter, 64), "{quarter}");
    let mid = shown_at(&mut gui, &mut state, start + REFADE / 2);
    assert!(near(mid, 128), "{mid}");
    assert_eq!(shown_at(&mut gui, &mut state, start + REFADE), 255);
}

/// T-B8: a fade keeps frames coming with nothing else moving, and stops
/// asking once it ends.
#[test]
fn a_fade_on_change_asks_for_frames_until_it_ends() {
    let (mut gui, mut state, mut now) = fading_one();
    assert_eq!(gui.next_frame(), None);
    state.items = 2;
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    let mut asked = 0;
    loop {
        frames(&mut gui, &mut state, &mut now, 1);
        match gui.next_frame() {
            Some(at) => {
                assert!(at <= now);
                assert!(now - start < REFADE, "{:?}", now - start);
                asked += 1;
            }
            None => break,
        }
    }
    assert!(asked >= 20, "{asked}");
    assert!(now - start >= REFADE);
    assert!(at_rest(&mut gui, &mut state, &mut now));
}

fn middle(r: Rect) -> Point {
    Point::new(
        r.origin.x + r.size.width as i32 / 2,
        r.origin.y + r.size.height as i32 / 2,
    )
}

/// Sixty rows 40 tall, estimated `estimate` tall until built, shown from
/// their start, then flung on toward their end: the topmost row shown
/// once they come to rest, and where it is.
fn flung_on(estimate: u32) -> (u32, i32) {
    let extent = Extent::Natural {
        estimate,
        remember: 64,
    };
    let mut state = State::list(list_screen, 60, extent, 40);
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 30);
    let (from, to) = (Point::new(60, 95), Point::new(60, 5));
    drag(&mut gui, &mut state, &mut now, from, to, 1);
    gui.touch(&mut state, Touch::new(0, Phase::Ended, to), now);
    frames(&mut gui, &mut state, &mut now, 200);
    assert!(at_rest(&mut gui, &mut state, &mut now));
    (0..60)
        .find_map(|id| {
            gui.rect_of(FocusKey(1000 + id))
                .filter(|r| r.bottom() > 0)
                .map(|r| (id, r.origin.y))
        })
        .expect("a row is shown")
}

/// T-F1: a fling coasts as far through rows not yet measured, estimated
/// far shorter than they are, as through rows whose heights are known:
/// the end it set out to stop at moves away as they are measured.
#[test]
fn a_fling_into_unmeasured_rows_coasts_as_far_as_into_measured_ones() {
    let measured = flung_on(40);
    // Past where rows estimated 10 tall would end it: the finger's 90 px
    // and a coast of 1300.
    assert_eq!(measured, (34, -30));
    assert_eq!(flung_on(10), measured);
}

/// T-F2: a finger coming down on content gliding to focus taps what it
/// touches; on content coasting from a fling it catches it, and that is
/// all it does.
#[test]
fn a_touch_taps_through_a_glide_but_catches_a_coast() {
    let mut state = State::list(list_screen, 100, Extent::Fixed(20), 20);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    state.focus.request(FocusKey(1030));
    gui.state_changed();
    frames(&mut gui, &mut state, &mut now, 2);
    assert_eq!(state.focus.current(), Some(FocusKey(1030)));
    assert!(gui.next_frame().is_some(), "gliding");
    // Gliding to focus: the touch taps the row under it.
    let at = Point::new(60, 50);
    let under = (1000..1100)
        .map(FocusKey)
        .find(|&key| gui.rect_of(key).is_some_and(|r| r.contains(at)))
        .unwrap();
    gui.touch(&mut state, Touch::new(0, Phase::Began, at), now);
    now += Duration::from_millis(50);
    gui.touch(&mut state, Touch::new(0, Phase::Ended, at), now);
    frames(&mut gui, &mut state, &mut now, 1);
    assert_eq!(state.focus.current(), Some(under));
    // The glide it was on turns back to show what it focused.
    frames(&mut gui, &mut state, &mut now, 60);
    assert_eq!(state.focus.current(), Some(under));
    let shown = gui.rect_of(under).unwrap();
    assert!(
        shown.origin.y >= 0 && shown.bottom() <= H as i32,
        "{shown:?}"
    );

    // Coasting from a fling: the touch stops it where it is.
    let (from, to) = (Point::new(60, 90), Point::new(60, 30));
    drag(&mut gui, &mut state, &mut now, from, to, 3);
    gui.touch(&mut state, Touch::new(0, Phase::Ended, to), now);
    frames(&mut gui, &mut state, &mut now, 3);
    let focused = state.focus.current();
    gui.touch(&mut state, Touch::new(0, Phase::Began, at), now);
    now += Duration::from_millis(50);
    gui.touch(&mut state, Touch::new(0, Phase::Ended, at), now);
    frames(&mut gui, &mut state, &mut now, 1);
    assert_eq!(state.focus.current(), focused);
    let shown = |gui: &Gui<State>| {
        (1000..1100)
            .map(FocusKey)
            .find_map(|key| gui.rect_of(key).map(|r| (key, r.origin.y)))
    };
    let caught = shown(&gui);
    frames(&mut gui, &mut state, &mut now, 30);
    assert_eq!(shown(&gui), caught);
}

/// A finger holding the content keeps it where it took it, though the
/// content shrinks under it; let go, it springs back in bounds.
#[test]
fn content_held_by_a_finger_stays_as_it_shrinks() {
    let mut state = State::list(list_screen, 100, Extent::Fixed(20), 20);
    let mut gui = Gui::new(config_for(256));
    let mut now = Duration::ZERO;
    gui.settle(&mut state, now);
    let (from, to) = (Point::new(60, 90), Point::new(60, 10));
    drag(&mut gui, &mut state, &mut now, from, to, 40);
    let held = row_at(&gui, 5).origin.y;
    assert_eq!(held, 20);
    // Seven rows reach 40 past the view: the finger has them 80 past.
    state.ids.truncate(7);
    gui.state_changed();
    for _ in 0..10 {
        frames(&mut gui, &mut state, &mut now, 1);
        assert_eq!(row_at(&gui, 5).origin.y, held);
    }
    gui.touch(&mut state, Touch::new(0, Phase::Ended, to), now);
    frames(&mut gui, &mut state, &mut now, 60);
    assert_eq!(row_at(&gui, 6).bottom(), H as i32);
}

/// The nodes kept from frame to frame are counted: a scroll and its list
/// are, and they go with the screen that had them.
#[test]
fn the_stats_count_what_is_kept() {
    let mut state = State::list(list_screen, 100, Extent::Fixed(20), 20);
    let mut gui = Gui::new(config_for(256));
    gui.settle(&mut state, Duration::ZERO);
    let listed = gui.stats().kept;
    assert!(listed >= 2, "{:?}", gui.stats());
    state.screen = three_buttons;
    gui.state_changed();
    gui.settle(&mut state, Duration::from_millis(16));
    assert!(gui.stats().kept < listed, "{:?}", gui.stats());
}

const SWITCH: Duration = Duration::from_millis(180);

/// A list of rows, each a button holding a switch: a stack that animates,
/// its knob at the right while `flag`, grouped with its row where
/// `grouped`.
fn switch_rows(state: &State, ui: &mut Ui<State>, grouped: bool) {
    ui.scroll(|ui| {
        ui.list(
            state.ids.len(),
            Extent::Fixed(20),
            |i| FocusKey(1000 + state.ids[i]),
            |ui, i, key| {
                let id = state.ids[i];
                ui.button(key, |ui, _| {
                    let switch = ui
                        .stack(|ui| {
                            ui.rect()
                                .size(8, 8)
                                .fill(Rgb565::new(31, 63, 31))
                                .margin_x(1)
                                .align(if state.flag {
                                    Alignment::RIGHT
                                } else {
                                    Alignment::LEFT
                                })
                                .key(FocusKey(3000 + id));
                        })
                        .size(30, 10)
                        .fill(Rgb565::new(0, 0, 31))
                        .key(FocusKey(2000 + id))
                        .animation(Animation::linear(SWITCH));
                    if grouped {
                        let _ = switch.geometry_group();
                    }
                })
                .fill_width()
                .height(20)
                .align_children(Alignment::RIGHT);
            },
        );
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

fn grouped_switches(state: &State, ui: &mut Ui<State>) {
    switch_rows(state, ui, true);
}

fn loose_switches(state: &State, ui: &mut Ui<State>) {
    switch_rows(state, ui, false);
}

/// The frame a fresh engine paints of `state`'s screen, once still.
fn fresh_paint(screen: fn(&State, &mut Ui<State>), ids: &[u32], flag: bool) -> Vec<u8> {
    let mut state = State::list(screen, 0, Extent::Fixed(20), 20);
    state.ids = ids.to_vec();
    state.flag = flag;
    let mut gui = Gui::new(config_for(512));
    gui.settle(&mut state, Duration::ZERO);
    gui.settle(&mut state, Duration::from_secs(1));
    let mut frame = vec![0u8; (W * H * 2) as usize];
    let _ = gui.paint(&state, &mut Framebuffer::new(&mut frame, W, H).unwrap());
    frame
}

/// A row inserted above the switch's, the list not scrolled: where the
/// switch is drawn 1 ms on, and whether that was painted by damage as in
/// full, and as a fresh engine paints it.
fn switch_after_insert(screen: fn(&State, &mut Ui<State>)) -> (Rect, Rect, bool) {
    let mut state = State::list(screen, 3, Extent::Fixed(20), 20);
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    let mut frame = vec![0u8; (W * H * 2) as usize];
    gui.settle(&mut state, now);
    assert!(damage_matches_full(&mut gui, &state, &mut frame));
    frames(&mut gui, &mut state, &mut now, 2);
    assert!(damage_matches_full(&mut gui, &state, &mut frame));
    let row = gui.rect_of(FocusKey(1001)).unwrap();
    state.ids.insert(0, 10);
    gui.state_changed();
    now += Duration::from_millis(1);
    gui.settle(&mut state, now);
    let moved = gui.rect_of(FocusKey(1001)).unwrap();
    assert_eq!(moved.origin.y, row.origin.y + 20, "the row did not move");
    let switch = gui.rect_of(FocusKey(2001)).unwrap();
    let matches = damage_matches_full(&mut gui, &state, &mut frame)
        && frame == fresh_paint(screen, &state.ids, false);
    (moved, switch, matches)
}

/// A grouped switch goes where its row goes at once, painted by damage as
/// a fresh engine paints it; one not grouped glides from where its row
/// was.
#[test]
fn a_grouped_switch_moves_with_its_row() {
    let (row, switch, matches) = switch_after_insert(grouped_switches);
    assert_eq!(row.union(&switch), row, "{switch:?} not in {row:?}");
    assert_eq!(switch.origin.x, row.right() - 30);
    assert!(matches, "not as a fresh engine paints it");
    let (row, switch, matches) = switch_after_insert(loose_switches);
    assert!(switch.origin.y < row.origin.y, "{switch:?} in {row:?}");
    assert!(!matches);
}

/// Turned, a grouped switch's knob still slides across, and its list
/// still glides to focus.
#[test]
fn a_grouped_switch_still_slides() {
    let mut state = State::list(grouped_switches, 8, Extent::Fixed(20), 20);
    let mut gui = Gui::new(config_for(512));
    let mut now = Duration::ZERO;
    let mut frame = vec![0u8; (W * H * 2) as usize];
    gui.settle(&mut state, now);
    frames(&mut gui, &mut state, &mut now, 2);
    let off = gui.rect_of(FocusKey(3001)).unwrap();
    state.flag = true;
    gui.state_changed();
    let start = now + Duration::from_millis(16);
    frames(&mut gui, &mut state, &mut now, 1);
    while now < start + SWITCH / 2 {
        frames(&mut gui, &mut state, &mut now, 1);
        assert!(damage_matches_full(&mut gui, &state, &mut frame));
    }
    let mid = gui.rect_of(FocusKey(3001)).unwrap();
    frames(&mut gui, &mut state, &mut now, 20);
    let on = gui.rect_of(FocusKey(3001)).unwrap();
    assert!(off.origin.x < mid.origin.x && mid.origin.x < on.origin.x);
    assert_eq!(on.origin.x - off.origin.x, 30 - 8 - 2);
    // The list glides to the last row, the switches with it.
    state.focus.request(FocusKey(1007));
    gui.state_changed();
    for _ in 0..40 {
        frames(&mut gui, &mut state, &mut now, 1);
        assert!(damage_matches_full(&mut gui, &state, &mut frame));
    }
    let row = gui.rect_of(FocusKey(1007)).unwrap();
    assert!(row.bottom() <= H as i32);
    assert_eq!(row.union(&gui.rect_of(FocusKey(2007)).unwrap()), row);
}

/// The rows in `state.ids` are buttons, the rest readings, each row its own
/// color; under the scroll, pinned to its end, a button of its own.
fn patchy_list_over_a_button(state: &State, ui: &mut Ui<State>) {
    let options = ScrollOptions {
        pin_to_end: Some(0),
        ..ScrollOptions::default()
    };
    ui.column(|ui| {
        ui.scroll_with(options, |ui| {
            ui.list(
                state.items,
                Extent::Natural {
                    estimate: 20,
                    remember: 8,
                },
                |i| FocusKey(1000 + i as u32),
                |ui, i, key| {
                    let color = Rgb565::new(0, 1 + i as u8, 0);
                    if state.ids.contains(&(i as u32)) {
                        ui.button(key, |_, _| {})
                            .fill_width()
                            .height(20)
                            .fill(color);
                    } else {
                        ui.rect().fill(color).fill_width().height(20);
                    }
                },
            );
        })
        .step(20)
        .fill_height();
        ui.button(key(0), |_, _| {}).fill_width().height(20);
    })
    .fill_width()
    .fill_height()
    .focus_scope(Boundary::Stop);
}

/// The first and last of the rows shown.
fn rows_shown(gui: &mut Gui<State>, state: &State) -> (u8, u8) {
    use embedded_graphics::prelude::RgbColor;
    let mut frame = vec![0u8; (W * H * 2) as usize];
    gui.damage_all();
    let _ = gui.paint(state, &mut Framebuffer::new(&mut frame, W, H).unwrap());
    let row = |y| pixel(&frame, 60, y).g() - 1;
    (row(1), row(H - 22))
}

/// Turning back from the button under a list to its first row and on to
/// the button again shows every row on the way, both ways, however many
/// in a row take no focus.
#[test]
fn turning_shows_long_runs_of_rows_that_take_no_focus() {
    for (what, ids) in [
        ("focus only first", vec![0]),
        ("readings last", (0..10).collect()),
        ("readings between", (0..5).chain(35..40).collect()),
        ("readings first", (30..40).collect()),
        ("none", vec![]),
    ] {
        let mut gui = Gui::new(config());
        let mut state = State {
            items: 40,
            ids,
            ..State::new(patchy_list_over_a_button)
        };
        state.focus.request(key(0));
        let mut now = Duration::ZERO;
        frames(&mut gui, &mut state, &mut now, 60);
        assert_eq!(state.focus.current(), Some(key(0)), "{what}");
        for (to, end) in [(Move::Previous, 0), (Move::Next, 39)] {
            let mut seen = [false; 40];
            let mut turns = 0;
            loop {
                let (first, last) = rows_shown(&mut gui, &state);
                (first..=last).for_each(|row| seen[usize::from(row)] = true);
                if gui.move_focus(&mut state, to) == KeyResponse::Ignored {
                    break;
                }
                frames(&mut gui, &mut state, &mut now, 30);
                turns += 1;
                assert!(turns < 60, "{what}, {to:?}: still turning");
            }
            let missed: Vec<usize> = (0..40).filter(|&row| !seen[row]).collect();
            assert!(missed.is_empty(), "{what}, {to:?}: missed {missed:?}");
            let (first, last) = rows_shown(&mut gui, &state);
            assert!((first..=last).contains(&end), "{what}, {to:?}");
        }
        assert_eq!(state.focus.current(), Some(key(0)), "{what}");
    }
}

/// Turned back partway through rows that take no focus, from the button
/// under them, the list scrolls back to its end.
#[test]
fn a_list_scrolled_from_under_it_scrolls_back() {
    let mut gui = Gui::new(config());
    let mut state = State {
        items: 40,
        ids: vec![0],
        ..State::new(patchy_list_over_a_button)
    };
    state.focus.request(key(0));
    let mut now = Duration::ZERO;
    frames(&mut gui, &mut state, &mut now, 30);
    for (to, shown) in [(Move::Previous, (31, 34)), (Move::Next, (36, 39))] {
        for _ in 0..5 {
            assert_eq!(gui.move_focus(&mut state, to), KeyResponse::Handled);
            frames(&mut gui, &mut state, &mut now, 30);
        }
        assert_eq!(rows_shown(&mut gui, &state), shown);
        assert_eq!(state.focus.current(), Some(key(0)));
    }
    assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Ignored);
}
