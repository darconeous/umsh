//! Settling a frame and routing input to it: building, laying out,
//! settling focus, scrolling, animating, and finding what changed; keys,
//! turns, and touches to the nodes they reach.
//!
//! Nothing here is generic over the app's state: the app is reached
//! through [`Host`].

use alloc::vec::Vec;
use core::time::Duration;

use embedded_graphics::pixelcolor::Rgb565;

use crate::anim::{Pose, Track};
use crate::engine::{Engine, ScreenName, Standing};
use crate::field;
use crate::focus::{FocusKey, FocusState, Role, RoleSet};
use crate::geometry::{Axis, Point, Rect, Size};
use crate::gesture::{self, Candidate, Event, Kind as GestureKind, Recognizer};
use crate::input::{Drag, KeyResponse, Move, Phase, Touch};
use crate::kept::{self, Entry, Known};
use crate::layout::{self, Layout, children, field_setting};
use crate::list::{MOST_REACH, Model};
use crate::navigate::{self, Moved, Tree};
use crate::node::{Content, Flags, Motion, NONE, keyed_id};
use crate::paint::Framebuffer;
use crate::render::{self, Drawn, Item, Shift};
use crate::text::Font;
use crate::ui::Extent;
use crate::{Key, Stats};

/// The most times a screen is built to settle one frame.
const MOST_BUILDS: u8 = 4;

/// The app, as the engine reaches it.
pub(crate) trait Host {
    /// Builds the screen into `engine`.
    fn build(&mut self, engine: &mut Engine);
    /// Where the app keeps focus, if the engine is to settle it now.
    fn focus(&mut self) -> Option<&mut FocusState>;
    /// The app's state, for handlers.
    fn state(&mut self) -> *mut ();
}

/// Where focus is, as the app keeps it; `None` while it keeps none for the
/// engine.
fn current(host: &mut dyn Host) -> Option<FocusKey> {
    host.focus().and_then(|focus| focus.current())
}

/// Records where focus is, where the app keeps it for the engine.
fn set_current(host: &mut dyn Host, key: Option<FocusKey>) {
    if let Some(focus) = host.focus()
        && focus.current() != key
    {
        focus.set_current(key);
    }
}

/// Whether a turn steps focus to `node`: it takes focus, and its role is
/// one of `roles`, never one for touch alone.
fn steps_to(node: &crate::node::Node, roles: RoleSet) -> bool {
    node.flags.has(Flags::FOCUSABLE) && node.role != Role::Pointer && roles.contains(node.role)
}

/// Drops the app's pending focus request, having met it or found it
/// cannot be.
fn take_request(host: &mut dyn Host) {
    if let Some(focus) = host.focus() {
        focus.take_request();
    }
}

/// A floating layer, as the last paint drew it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Layer {
    pub id: u32,
    /// All it and what it holds drew, on the screen: shadow, outline, and
    /// what spills, as clipped.
    pub bounds: Rect,
    /// How it fades out, if it does.
    pub fade: Option<Motion>,
    /// The app is fading it out itself (its own opacity none): it leaves
    /// nothing to fade, and nothing takes its place.
    pub leaving: bool,
}

/// What a faded layer that closed last showed, fading out over what is
/// painted since. It takes no input: nothing of it is built. Its pixels
/// go with the paint that shows it at none, or a build of another screen:
/// while nothing paints (a dark panel), they are held.
///
/// It lies over everything that was there as it closed, floating layers
/// included, and beneath every floating layer opened since: one painted
/// at its close keeps its place under the ghost, as its pixels hold it,
/// and one opened at its close or after, in the place it left or
/// anywhere, lies over it. In paint order it goes just beneath the first
/// item of a layer opened since, so what follows that item, in a layer
/// it lay over or not, is painted over it too; live layers keep their
/// order among themselves.
#[derive(Debug)]
pub(crate) struct Ghost {
    /// On the screen: all of every layer that closed into it.
    pub rect: Rect,
    /// From all of it to none.
    pub track: Track,
    /// The frame's bytes over `rect` as last painted, rows top to bottom;
    /// empty until the first paint after it closed reads them.
    pub pixels: Vec<u8>,
    /// The floating layers painted when it last closed that were still
    /// there, by id: those it lies over.
    pub over: Vec<u32>,
}

/// A pose that is only an opacity: a fade's.
fn faded(opacity: u8) -> Pose {
    Pose {
        rect: Rect::default(),
        fill: None,
        border: None,
        color: None,
        opacity,
    }
}

/// How [`Engine::reveal_focus`] reveals focus.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reveal {
    /// Focus moved: scrolls glide to show it.
    Moved,
    /// Before the build after focus moved: only where each scroll would
    /// head is kept, in [`Frame::headings`], for the build to choose rows
    /// by.
    Ahead,
    /// A list row stays revealed after rows measured around it moved it:
    /// only scrolls that follow focus move, and only where they would not
    /// come to rest showing it.
    Again,
}

/// What a frame is, past being built.
pub(crate) struct Frame {
    pub screen: Size,
    pub background: Rgb565,
    /// The font of text no node sets one for.
    pub font: (&'static dyn Font, u32),
    pub roles: RoleSet,
    pub touch_target: Option<u32>,
    pub layout: Layout,
    /// How far scrolls and offsets moved each node from where layout put it.
    pub moved: Vec<Point>,
    pub drawn: Vec<Drawn>,
    pub order: Vec<u32>,
    pub tree: Vec<Tree>,
    pub items: Vec<Item>,
    /// The items as last painted.
    pub painted: Vec<Item>,
    pub damage: Vec<Rect>,
    /// Pixels the next paint moves whole before it paints `damage`: what
    /// scrolls that only moved since the last paint hold.
    pub shifts: Vec<Shift>,
    /// The rectangles the last paint changed, which it returned: what it
    /// moved and what it painted.
    pub painted_damage: Vec<Rect>,
    /// The rectangles the last paint painted.
    pub repainted: Vec<Rect>,
    /// Each scroll's identity and offset as the last paint drew it.
    pub painted_scrolls: Vec<(u32, i32)>,
    /// Where moving pixels by `shifts` changes them.
    pub shifted: Vec<Rect>,
    pub shift_room: render::ShiftRoom,
    pub damage_all: bool,
    /// The frame was posed again since `items` and `damage` were worked
    /// out: they are, before they are read.
    pub diff_stale: bool,
    /// Each node's motion while the frame is posed, and its track's index
    /// in `tracks` ([`NONE`] for none): kept to be reused rather than
    /// allocated each time.
    pub motions: Vec<Option<Motion>>,
    pub tracked: Vec<u32>,
    pub tracks: Vec<Track>,
    /// The scroll nodes built, in build order.
    pub scrolls: Vec<u32>,
    /// Each of `scrolls`' offsets as the frame was last posed.
    pub posed_offsets: Vec<i32>,
    /// The frame was posed whole since it was built, and nothing animated
    /// then: until a build, it is posed again by moving what a scroll that
    /// moved holds, and nothing else.
    pub glides: bool,
    /// Times it was posed so.
    #[cfg(test)]
    pub glided: u32,
    /// A handler ran, or something else a build reads changed.
    pub needs_build: bool,
    pub now: Duration,
    pub screen_name: Option<ScreenName>,
    pub recognizer: Recognizer,
    /// The nodes the finger went down on: their identities and places, so
    /// they are found again after the screen is rebuilt.
    pub touched: Vec<(u32, u32)>,
    /// A drag handler said the finger down changed something.
    pub drag_changed: bool,
    pub pressed: Option<FocusKey>,
    pub editing: Option<FocusKey>,
    /// Where the finger last was.
    pub recognizer_at: Point,
    /// The focused node's place in build order last frame, to land near if
    /// it goes.
    pub focus_index: u32,
    /// Focus moved, or was taken: scroll it into view.
    pub reveal: bool,
    /// While the first build after focus moved chooses its rows: where
    /// each scroll revealing it would head from where it lies before the
    /// build, by the scroll's place. The scrolls themselves move only once
    /// it is laid out.
    pub headings: Vec<(u32, i32)>,
    pub stats: Stats,
    pub built: bool,
    /// The floating layers the last paint drew.
    pub painted_layers: Vec<Layer>,
    /// What is left of the faded layers that closed, while it fades.
    pub ghost: Option<Ghost>,
}

impl Frame {
    pub(crate) fn new(
        screen: Size,
        background: Rgb565,
        font: (&'static dyn Font, u32),
        roles: RoleSet,
        touch_target: Option<u32>,
    ) -> Self {
        Self {
            screen,
            background,
            font,
            roles,
            touch_target,
            layout: Layout::default(),
            moved: Vec::new(),
            drawn: Vec::new(),
            order: Vec::new(),
            tree: Vec::new(),
            items: Vec::new(),
            painted: Vec::new(),
            damage: Vec::new(),
            shifts: Vec::new(),
            shifted: Vec::new(),
            painted_damage: Vec::new(),
            repainted: Vec::new(),
            painted_scrolls: Vec::new(),
            shift_room: render::ShiftRoom::default(),
            damage_all: true,
            diff_stale: false,
            motions: Vec::new(),
            tracked: Vec::new(),
            tracks: Vec::new(),
            scrolls: Vec::new(),
            posed_offsets: Vec::new(),
            glides: false,
            #[cfg(test)]
            glided: 0,
            needs_build: true,
            now: Duration::ZERO,
            screen_name: None,
            recognizer: Recognizer::default(),
            touched: Vec::new(),
            drag_changed: false,
            pressed: None,
            editing: None,
            recognizer_at: Point::ZERO,
            focus_index: 0,
            reveal: false,
            headings: Vec::new(),
            stats: Stats::default(),
            built: false,
            painted_layers: Vec::new(),
            ghost: None,
        }
    }
}

impl Engine {
    // --- Settling ---

    /// Brings the frame up to `now`: builds where something changed, then
    /// moves what moves.
    pub(crate) fn settle(&mut self, host: &mut dyn Host, now: Duration) {
        self.frame.now = now;
        let mut events = Vec::new();
        self.frame.recognizer.tick(now, &mut |e| events.push(e));
        for event in events {
            self.gesture(host, event);
        }
        let mut built = self.rebuild(host);
        self.animate();
        // A scroll that moved on its own may have reached rows not built.
        if !built && self.lists_short() {
            self.frame.needs_build = true;
            built = self.rebuild(host);
            self.animate();
        }
        if built {
            self.kept.sweep();
            self.notice_closed();
        }
    }

    /// Each floating layer the last paint drew that is no longer built
    /// closes; one that faded closes into the ghost, which starts to fade
    /// out now. A layer built under its key again that fades if it did,
    /// and not if it did not, is the same layer. One that fades where the
    /// last did not, or not where it did, took its place: the old one
    /// closes into the ghost, over the new one's fade if it had none, and
    /// the new one lies over it. One that closed is forgotten, so a later
    /// settle before the paint does not close it again.
    #[inline(never)]
    fn notice_closed(&mut self) {
        let mut closed = false;
        let mut i = 0;
        while i < self.frame.painted_layers.len() {
            let layer = self.frame.painted_layers[i];
            // How the layer built under its id fades, if one is.
            let built = self
                .nodes
                .iter()
                .find(|n| n.id == layer.id)
                .map(|n| match n.content {
                    Content::Floating { fade, .. } => fade,
                    _ => None,
                });
            let same =
                |fade: Option<Motion>| layer.leaving || fade.is_some() == layer.fade.is_some();
            if built.is_some_and(same) {
                i += 1;
                continue;
            }
            if layer.leaving {
                self.frame.painted_layers.swap_remove(i);
                continue;
            }
            self.frame.painted_layers.swap_remove(i);
            let Some(fade) = layer.fade.or(built.flatten()) else {
                continue;
            };
            // A ghost fading already is read again with this one: the
            // frame holds it as last shown.
            let (rect, mut pixels, over) = match self.frame.ghost.take() {
                Some(ghost) => (ghost.rect.union(&layer.bounds), ghost.pixels, ghost.over),
                None => (layer.bounds, Vec::new(), Vec::new()),
            };
            pixels.clear();
            let now = self.frame.now;
            let mut track = Track::at_rest(faded(255), now, fade);
            track.retarget(faded(0), now, fade, None);
            self.frame.ghost = Some(Ghost {
                rect,
                track,
                pixels,
                over,
            });
            closed = true;
        }
        // It lies over the layers painted at its close that are left.
        if closed && let Some(ghost) = &mut self.frame.ghost {
            ghost.over.clear();
            ghost
                .over
                .extend(self.frame.painted_layers.iter().map(|l| l.id));
        }
    }

    /// Builds the screen again while anything a build reads changed, at
    /// most [`MOST_BUILDS`] times. Returns whether it built.
    fn rebuild(&mut self, host: &mut dyn Host) -> bool {
        // What the builds do not touch is dropped once they are done.
        if self.frame.needs_build {
            self.kept.unmark();
            // Focus moved to a node built: the build chooses rows from
            // where its scrolls would head for it from where it lies now,
            // so it builds the rows a glide comes to rest on with the rest,
            // not halfway. The scrolls move once it is laid out.
            if self.frame.reveal {
                self.place_now();
                self.reveal_focus(host, Reveal::Ahead);
            }
        }
        let mut builds = 0;
        while self.frame.needs_build && builds < MOST_BUILDS {
            builds += 1;
            self.frame.needs_build = false;
            self.build_once(host);
            self.frame.headings.clear();
            if self.settle_focus(host) {
                self.frame.needs_build = true;
            }
            // A turn from the focused row reaches the next it can step to.
            if self.reach_focusable_rows() {
                self.frame.needs_build = true;
            }
            // Rows measured since focus was revealed may have moved it.
            let reveal = if core::mem::take(&mut self.frame.reveal) {
                Reveal::Moved
            } else {
                Reveal::Again
            };
            self.reveal_focus(host, reveal);
            // A build that chose what the last one did would choose it
            // again.
            if self.lists_short() && self.chosen != self.chosen_before {
                self.frame.needs_build = true;
            }
        }
        // Rows that moved for one that changed height ease there.
        if builds > 0 {
            self.slide_rows();
        }
        // What is left waits for the next frame.
        self.frame.stats.builds = builds;
        self.frame.built |= builds > 0;
        builds > 0
    }

    fn build_once(&mut self, host: &mut dyn Host) {
        let (focused, request) = host
            .focus()
            .map_or((None, None), |focus| (focus.current(), focus.pending()));
        let standing = Standing {
            focused,
            pressed: self.frame.pressed,
            editing: self.frame.editing,
        };
        if request != self.request {
            self.request = request;
            self.request_scanned = false;
        }
        self.request_found_in_list = false;
        self.screen_length = self.frame.screen.height;
        self.begin(standing);
        host.build(self);
        self.finish();
        if request.is_some() {
            self.request_scanned = true;
        }
        self.enter_screen(self.named.map(|(name, _)| name));
        self.focus_scrolls();

        layout::layout(
            &self.nodes,
            &mut self.frame.layout,
            &mut self.kept,
            self.frame.screen,
            self.frame.font,
        );
        self.anchor_lists();
        self.update_scrolls();
        self.place_now();
        self.make_tree();
        // What only a build changes.
        render::order(&self.nodes, &mut self.frame.order);
        self.frame.scrolls.clear();
        self.frame.scrolls.extend(
            (0..self.nodes.len() as u32)
                .filter(|&i| matches!(self.nodes[i as usize].content, Content::Scroll { .. })),
        );
        self.frame.glides = false;
    }

    /// The build named the screen `name`. A new screen keeps nothing from
    /// the old one, lands focus from its start, and animates nothing from
    /// it.
    pub(crate) fn enter_screen(&mut self, name: Option<ScreenName>) {
        if name == self.frame.screen_name {
            return;
        }
        if self.frame.screen_name.is_some() {
            self.kept.clear();
            self.frame.focus_index = 0;
            self.frame.damage_all = true;
            // Nothing of the old screen fades over the new.
            self.frame.ghost = None;
            self.frame.painted_layers.clear();
        }
        self.frame.screen_name = name;
    }

    /// A scroll that takes focus itself does so under its key while nothing
    /// in it can.
    fn focus_scrolls(&mut self) {
        for i in 0..self.nodes.len() {
            let node = &self.nodes[i];
            let Content::Scroll {
                focus_self: Some(key),
                ..
            } = node.content
            else {
                continue;
            };
            let inside = i + 1..node.end as usize;
            if node.key.is_some()
                || self.nodes[inside]
                    .iter()
                    .any(|n| n.flags.has(Flags::FOCUSABLE))
            {
                continue;
            }
            let node = &mut self.nodes[i];
            node.key = Some(key);
            node.id = keyed_id(key);
            node.flags.set(Flags::FOCUSABLE, true);
        }
    }

    /// Keeps each scroll's view and reach, pins it to its end, and keeps
    /// its offset within its reach.
    fn update_scrolls(&mut self) {
        let now = self.frame.now;
        for i in 0..self.nodes.len() {
            let Content::Scroll { options, .. } = self.nodes[i].content else {
                continue;
            };
            let place = self.nodes[i].place;
            let max = self.frame.layout.scroll_max(&self.nodes, i as u32);
            let view = self.frame.layout.scroll_view(&self.nodes, i as u32);
            let entry = match self.kept.scroll(place) {
                Some(scroll) => {
                    let mut scroll = *scroll;
                    let at_end = scroll.motion.destination() >= scroll.max;
                    // A finger holding the content keeps it where it took
                    // it: its release springs it back in bounds, and a new
                    // end asked for meanwhile is gone to then.
                    let held = scroll.motion.is_held();
                    match options.pin_to_end {
                        _ if held => {}
                        Some(generation) if scroll.pinned != Some(generation) => {
                            scroll.motion.glide_to(max, max, now);
                            scroll.follows_focus = false;
                        }
                        Some(_) if at_end && scroll.motion.destination() != max => {
                            scroll.motion.glide_to(max, max, now);
                        }
                        // A fling's rest follows bounds that moved as rows
                        // were measured.
                        _ if scroll.motion.is_coasting(now) => {
                            scroll.motion.follow_coast(max, now);
                        }
                        _ if scroll.motion.destination() > max => {
                            scroll.motion.glide_to(max, max, now);
                        }
                        _ => {}
                    }
                    if !held {
                        scroll.pinned = options.pin_to_end;
                    }
                    scroll.max = max;
                    scroll.view = view;
                    scroll
                }
                None => kept::Scroll {
                    motion: gesture::Motion::at_rest(if options.pin_to_end.is_some() {
                        max
                    } else {
                        0
                    }),
                    max,
                    view,
                    pinned: options.pin_to_end,
                    follows_focus: true,
                },
            };
            self.kept
                .set(kept::Kind::Scroll, place, Entry::Scroll(entry));
        }
    }

    /// Places the nodes with scrolls where they are now.
    fn place_now(&mut self) {
        let now = self.frame.now;
        let kept = &self.kept;
        let scrolled = |place: u32| match kept.peek(kept::Kind::Scroll, place) {
            Some(Entry::Scroll(scroll)) => scroll.motion.at(now).0,
            _ => 0,
        };
        layout::place(
            &mut self.nodes,
            &self.frame.layout,
            &scrolled,
            &mut self.frame.moved,
        );
    }

    /// What focus moving needs of each node.
    fn make_tree(&mut self) {
        let roles = self.frame.roles;
        self.frame.tree.clear();
        for node in &self.nodes {
            let focusable = steps_to(node, roles);
            // Parents come first, so theirs is known.
            let passes = matches!(
                node.content,
                Content::Floating {
                    pass_through: true,
                    ..
                }
            ) || (node.parent != NONE && self.frame.tree[node.parent as usize].passes);
            let touchable = !passes
                && (node.flags.has(Flags::FOCUSABLE)
                    || matches!(node.content, Content::Button { .. } | Content::Field(_)));
            self.frame.tree.push(Tree {
                end: node.end,
                rect: node.rect,
                axis: node.axis(),
                focusable,
                touchable,
                scope: node.scope,
                scrolls: matches!(node.content, Content::Scroll { .. }),
                modal: matches!(node.content, Content::Floating { modal: true, .. }),
                passes,
            });
        }
    }

    /// The node built under `key`.
    pub(crate) fn find(&self, key: FocusKey) -> Option<u32> {
        self.nodes
            .iter()
            .position(|n| n.key == Some(key))
            .map(|i| i as u32)
    }

    fn within(&self, node: u32, ancestor: u32) -> bool {
        node >= ancestor && node < self.nodes[ancestor as usize].end
    }

    /// Takes a pending focus request, or keeps focus on something that is
    /// built. Returns whether focus moved from where the build saw it.
    /// While the app keeps no focus for the engine, it does nothing.
    fn settle_focus(&mut self, host: &mut dyn Host) -> bool {
        let Some(focus) = host.focus() else {
            return false;
        };
        let (current, pending) = (focus.current(), focus.pending());
        let modal = navigate::modal(&self.frame.tree);
        let allowed = |engine: &Self, n: u32| {
            engine.frame.tree[n as usize].focusable && modal.is_none_or(|m| engine.within(n, m))
        };
        let seen = self.standing.focused;
        let mut next = current;
        if let Some(wanted) = pending {
            match self.find(wanted) {
                Some(n) if allowed(self, n) => {
                    take_request(host);
                    next = Some(wanted);
                    self.frame.reveal = true;
                }
                // Its row is built next build.
                None if self.request_found_in_list => return true,
                _ => take_request(host),
            }
        }
        let valid = next
            .and_then(|k| self.find(k))
            .filter(|&n| allowed(self, n));
        let landed = match valid {
            Some(n) => Some(n),
            None => {
                // Gone, or behind a modal: the nearest after where it was,
                // else the last before; within a modal, its first. One
                // that shows comes first, so landing never scrolls a
                // pinned list away from its end to a row built beyond it.
                let tree = &self.frame.tree;
                let scope = modal.unwrap_or(0);
                let end = self.nodes[scope as usize].end;
                let from = self.frame.focus_index.clamp(scope, end);
                let nearest = |shown: Option<bool>| {
                    let takes = |&n: &u32| {
                        tree[n as usize].focusable && shown.is_none_or(|whole| self.shows(n, whole))
                    };
                    (from..end)
                        .find(takes)
                        .or_else(|| (scope..from).rev().find(takes))
                };
                let landed = nearest(Some(true))
                    .or_else(|| nearest(Some(false)))
                    .or_else(|| nearest(None));
                self.frame.reveal |= landed.is_some();
                landed
            }
        };
        let key = landed.and_then(|n| self.nodes[n as usize].key);
        if let Some(n) = landed {
            self.frame.focus_index = n;
        }
        set_current(host, key);
        // Editing ends when focus leaves the field, or its state was lost.
        if self.frame.editing.is_some() && (self.frame.editing != key || !self.still_editing()) {
            self.end_editing(host);
        }
        self.remember_focused_rows(landed);
        key != seen
    }

    /// Whether node `n` shows on the screen, within every scroll it is in:
    /// `whole`, or any of it.
    fn shows(&self, n: u32, whole: bool) -> bool {
        let rect = self.nodes[n as usize].rect;
        let screen = Rect::new(Point::ZERO, self.frame.screen);
        let mut seen = rect.intersection(&screen);
        let mut p = self.nodes[n as usize].parent;
        while p != NONE && seen.is_some() {
            if let Content::Scroll { .. } = self.nodes[p as usize].content {
                seen = seen.and_then(|r| r.intersection(&self.nodes[p as usize].rect));
            }
            p = self.nodes[p as usize].parent;
        }
        seen.is_some_and(|s| !whole || s == rect)
    }

    /// Lists keep the row focus is in built.
    fn remember_focused_rows(&mut self, focused: Option<u32>) {
        let row = focused.and_then(|n| self.row_of(n));
        for i in 0..self.nodes.len() {
            if let Content::List { .. } = self.nodes[i].content {
                let place = self.nodes[i].place;
                let focused = row
                    .filter(|&(list, ..)| list == i as u32)
                    .map(|(_, index, key)| (index, key));
                if let Some(list) = self.kept.list(place) {
                    list.focused = focused;
                }
            }
        }
    }

    /// Sets how many rows each list keeps built around its focused row:
    /// to a row past the nearest built row either side holding something
    /// focus can step to, or [`MOST_REACH`] where none built does and rows
    /// lie beyond, narrowed once the next build finds one. Where none does up
    /// to the list's end, as far as was built. A turn then steps over rows
    /// that take no focus (a label, a reading) as it would were every row
    /// built. Returns whether a list needs rows built that it has not.
    fn reach_focusable_rows(&mut self) -> bool {
        let mut more = false;
        for i in 0..self.nodes.len() {
            let Content::List { len, .. } = self.nodes[i].content else {
                continue;
            };
            let place = self.nodes[i].place;
            let Some((focused, _)) = self.kept.list(place).and_then(|list| list.focused) else {
                continue;
            };
            // The nearest rows either side that take focus, and the
            // farthest built.
            let (mut before, mut after) = (None::<u32>, None::<u32>);
            let (mut first, mut last) = (focused, focused);
            for c in children(&self.nodes, i as u32) {
                let Content::Row { index, .. } = self.nodes[c as usize].content else {
                    continue;
                };
                first = first.min(index);
                last = last.max(index);
                // A row for touch alone is passed over, as a turn passes
                // it: reaching no farther, the turn would stop at it.
                let takes = (c..self.nodes[c as usize].end)
                    .any(|n| steps_to(&self.nodes[n as usize], self.frame.roles));
                if !takes || index == focused {
                    continue;
                }
                if index > focused {
                    after = Some(after.map_or(index - focused, |d| d.min(index - focused)));
                } else {
                    before = Some(before.map_or(focused - index, |d| d.min(focused - index)));
                }
            }
            // The rows a turn needs built, and the rows kept: a row more
            // than the nearest, so that a turn to it finds the next a row
            // farther built too, and the reach need not widen.
            let reach = |found: Option<u32>, built: u32, beyond: bool| {
                let (needed, kept) = match found {
                    Some(distance) => (distance, distance + 1),
                    // In one build, rather than a build a row.
                    None if beyond && built < u32::from(MOST_REACH) => {
                        (u32::from(MOST_REACH), u32::from(MOST_REACH))
                    }
                    None if beyond => (built, built),
                    // Nothing to step to before the list's end: keep as
                    // far as was built, which reached it. Narrower, the
                    // next build would stop short of the end and widen
                    // again, a build more every frame.
                    None => (built, built),
                };
                let clamp = |rows: u32| rows.clamp(1, u32::from(MOST_REACH)) as u8;
                (clamp(needed), clamp(kept))
            };
            let before = reach(before, focused - first, first > 0);
            let after = reach(after, last - focused, last + 1 < len);
            let wanted = (before.1, after.1);
            if let Some(list) = self.kept.list(place)
                && list.reach != wanted
            {
                // Narrower waits for the next build, as does the row kept
                // past the nearest; one the turn needs, now.
                let (was_before, was_after) = (list.reach.0.max(1), list.reach.1.max(1));
                more |= before.0 > was_before || after.0 > was_after;
                list.reach = wanted;
            }
        }
        more
    }

    /// What focus keeps in view of node `n`, laid out: its box, less a
    /// button's [`focus_inset`](crate::Node::focus_inset).
    fn focus_rect(&self, n: u32) -> Rect {
        let node = &self.nodes[n as usize];
        match node.content {
            Content::Button { focus_inset, .. } => node.rect.inset(focus_inset),
            _ => node.rect,
        }
    }

    /// The list row `n` is in: its list, its index, and its key.
    fn row_of(&self, mut n: u32) -> Option<(u32, u32, FocusKey)> {
        while n != NONE {
            let node = &self.nodes[n as usize];
            if let Content::Row { index, key } = node.content {
                return Some((node.parent, index, key));
            }
            n = node.parent;
        }
        None
    }

    /// Scrolls each scroll the focused node is in to show it, with its
    /// focus margin around it, as `reveal` says.
    fn reveal_focus(&mut self, host: &mut dyn Host, reveal: Reveal) {
        let Some(mut n) = current(host).and_then(|k| self.find(k)) else {
            return;
        };
        let again = reveal == Reveal::Again;
        if again && self.row_of(n).is_none() {
            return;
        }
        let now = self.frame.now;
        let target = self.focus_rect(n);
        while self.nodes[n as usize].parent != NONE {
            n = self.nodes[n as usize].parent;
            let node = &self.nodes[n as usize];
            let Content::Scroll {
                options,
                focus_margin,
                ..
            } = node.content
            else {
                continue;
            };
            let (place, origin) = (node.place, node.rect.origin);
            let Some(scroll) = self.kept.scroll(place) else {
                continue;
            };
            if again && !scroll.follows_focus {
                continue;
            }
            let axis = if options.across { Axis::X } else { Axis::Y };
            let (start, len, view_start) = match axis {
                Axis::X => (target.origin.x, target.size.width, origin.x),
                Axis::Y => (target.origin.y, target.size.height, origin.y),
            };
            let margin = focus_margin as i32;
            let view = scroll.view as i32;
            let offset = scroll.motion.at(now).0;
            // Where the target lies in the content.
            let top = start - view_start + offset - margin;
            let bottom = top + len as i32 + 2 * margin;
            // Gliding to show an earlier focus, it is measured from where
            // that glide ends, not from where it is now: focus moving back
            // into what the glide will show leaves the glide alone.
            let offset = if scroll.follows_focus {
                scroll.motion.destination()
            } else {
                offset
            };
            if again {
                let rest = scroll.motion.destination();
                let dest = if bottom - top > view || (top >= rest && bottom <= rest + view) {
                    continue;
                } else if top < rest {
                    top
                } else {
                    bottom - view
                };
                if dest.clamp(0, scroll.max.max(0)) != rest {
                    scroll.motion.glide_to(dest, scroll.max, now);
                }
                continue;
            }
            let dest = if bottom - top > view {
                // Taller than the view: its bottom where it starts above
                // what shows, focus coming back up into it, else its top.
                // Where it starts is its own edge, not the margin's: one
                // first in the scroll shows its top.
                if top + margin < offset {
                    bottom - view
                } else {
                    top
                }
            } else if top < offset {
                top
            } else if bottom > offset + view {
                bottom - view
            } else {
                continue;
            };
            if reveal == Reveal::Ahead {
                let dest = dest.clamp(0, scroll.max.max(0));
                self.frame.headings.push((place, dest));
                continue;
            }
            scroll.motion.glide_to(dest, scroll.max, now);
            scroll.follows_focus = true;
        }
    }

    /// Whether a list's rows built do not cover what its scroll now shows,
    /// and a row beyond each end: what [`choose_rows`](Self::choose_rows)
    /// would build now.
    fn lists_short(&mut self) -> bool {
        for i in 0..self.nodes.len() {
            let Content::List { len, extent, .. } = self.nodes[i].content else {
                continue;
            };
            if len == 0 {
                continue;
            }
            let place = self.nodes[i].place;
            let Some(entry) = self.kept.list(place) else {
                continue;
            };
            // Lent out while the engine is read, and put back: no copy each
            // frame.
            let (gap, known) = (entry.gap, core::mem::take(&mut entry.known));
            let short = self.list_short(i as u32, len, extent, gap, &known);
            if let Some(entry) = self.kept.list(place) {
                entry.known = known;
            }
            if short {
                return true;
            }
        }
        false
    }

    /// Whether the list at `i` lacks a row [`choose_rows`](Self::choose_rows)
    /// would build now.
    fn list_short(&mut self, i: u32, len: u32, extent: Extent, gap: u32, known: &[Known]) -> bool {
        let (estimate, known): (u32, &[Known]) = match extent {
            Extent::Fixed(height) => (height, &[]),
            Extent::Natural { estimate, .. } => (estimate, known),
        };
        let model = Model {
            len,
            estimate,
            gap,
            known,
        };
        let Some(window) = self.list_window(i, model.total()) else {
            return false;
        };
        let (first, end) = model.run(window.from, window.view);
        let mut built =
            children(&self.nodes, i).filter_map(|c| match self.nodes[c as usize].content {
                Content::Row { index, .. } => Some(index),
                _ => None,
            });
        // Rows are built in order, the focused row's apart from the
        // run.
        let mut next = first;
        for index in built.by_ref() {
            if index == next {
                next += 1;
                if next == end {
                    break;
                }
            }
        }
        next < end
    }

    // --- Moving and painting ---

    /// Places, animates, clips, and diffs the frame as it is at `now`.
    ///
    /// A node in an animated subtree moves relative to its parent, so what
    /// appears within a moving node moves with it, on its parent's time; an
    /// animated node whose parent is not moves on the screen, unless it is
    /// a [group](crate::ui::Node::geometry_group), which moves within its
    /// parent all the same. A node that does not animate stays where its
    /// parent is drawn.
    ///
    /// Where nothing was built and nothing animates since it was last
    /// posed, only what scrolls hold can have moved: it moves that alone,
    /// by [`glide`](Self::glide).
    ///
    /// What changed against the last paint is worked out later, once, by
    /// [`diff`](Self::diff): a frame may be settled several times before
    /// it is painted.
    fn animate(&mut self) {
        if self.glide() {
            #[cfg(test)]
            {
                self.frame.glided += 1;
            }
            #[cfg(any(test, feature = "glide-check"))]
            self.check_glide();
        } else {
            self.pose();
        }
        self.frame.diff_stale = true;
    }

    /// Poses the frame as [`pose`](Self::pose) would, where nothing was
    /// built and nothing animates since it was last posed: moves what each
    /// scroll that moved holds by how far it moved, and clips it again.
    /// Everything else is where it was. Returns whether it could.
    fn glide(&mut self) -> bool {
        if !self.frame.glides {
            return false;
        }
        let now = self.frame.now;
        for k in 0..self.frame.scrolls.len() {
            let s = self.frame.scrolls[k];
            let node = &self.nodes[s as usize];
            let Content::Scroll { options, .. } = node.content else {
                continue;
            };
            let at = match self.kept.peek(kept::Kind::Scroll, node.place) {
                Some(Entry::Scroll(scroll)) => scroll.motion.at(now).0,
                _ => 0,
            };
            let by = at - self.frame.posed_offsets[k];
            if by == 0 {
                continue;
            }
            self.frame.posed_offsets[k] = at;
            let delta = if options.across {
                Point::new(-by, 0)
            } else {
                Point::new(0, -by)
            };
            let (from, end) = (s + 1, node.end);
            // A floating layer within lies where it would anyway, and what
            // it holds with it.
            let mut j = from;
            while j < end {
                let node = &mut self.nodes[j as usize];
                if node.is_floating() {
                    j = node.end;
                    continue;
                }
                node.rect = node.rect.offset(delta);
                let i = j as usize;
                self.frame.moved[i] += delta;
                let drawn = &mut self.frame.drawn[i];
                drawn.rect = drawn.rect.offset(delta);
                j += 1;
            }
            render::clip_within(&self.nodes, &mut self.frame.drawn, from, end);
            let tree = &mut self.frame.tree[from as usize..end as usize];
            for (tree, drawn) in tree.iter_mut().zip(&self.frame.drawn[from as usize..]) {
                tree.rect = drawn.rect;
            }
        }
        true
    }

    /// Checks a glide posed the frame as posing it whole does.
    #[cfg(any(test, feature = "glide-check"))]
    fn check_glide(&mut self) {
        let rects: Vec<Rect> = self.nodes.iter().map(|n| n.rect).collect();
        let moved = self.frame.moved.clone();
        let drawn = self.frame.drawn.clone();
        let tree: Vec<Rect> = self.frame.tree.iter().map(|t| t.rect).collect();
        let offsets = self.frame.posed_offsets.clone();
        self.pose();
        assert!(self.frame.glides, "a glide posed what animates");
        assert_eq!(rects.len(), self.nodes.len());
        for (i, rect) in rects.iter().enumerate() {
            assert_eq!(
                *rect, self.nodes[i].rect,
                "node {i} placed apart by a glide"
            );
        }
        assert_eq!(moved, self.frame.moved, "moved apart by a glide");
        assert_eq!(drawn, self.frame.drawn, "drawn apart by a glide");
        for (i, rect) in tree.iter().enumerate() {
            assert_eq!(
                *rect, self.frame.tree[i].rect,
                "node {i} hit apart by a glide"
            );
        }
        assert_eq!(offsets, self.frame.posed_offsets);
    }

    /// Places, animates, and clips every node, as at `now`.
    fn pose(&mut self) {
        let now = self.frame.now;
        self.place_now();
        let count = self.nodes.len();
        self.frame.drawn.clear();
        self.frame.drawn.reserve(count);
        let mut motions = core::mem::take(&mut self.frame.motions);
        let mut tracked = core::mem::take(&mut self.frame.tracked);
        let mut tracks = core::mem::take(&mut self.frame.tracks);
        motions.clear();
        tracked.clear();
        tracks.clear();
        for i in 0..count {
            let node = &self.nodes[i];
            let parent =
                (node.parent != NONE && !node.is_floating()).then_some(node.parent as usize);
            let inherited = parent.and_then(|p| motions[p]);
            let motion = if node.flags.has(Flags::STILL) {
                None
            } else {
                node.animation.or(inherited)
            };
            motions.push(motion);
            // How far the parent is drawn from where it lies.
            let shift = parent.map_or(Point::ZERO, |p| {
                self.frame.drawn[p].rect.origin - self.nodes[p].rect.origin
            });
            let laid = &self.frame.layout.laid[i];
            let mut drawn = Drawn {
                rect: node.rect.offset(shift),
                fill: node.look.fill,
                border: node.look.border.map(|(_, c)| c),
                color: laid.color,
                opacity: node.look.opacity,
                clip: Rect::default(),
            };
            let mut track = NONE;
            if let Some(motion) = motion {
                // Scrolls move at once: where the node lies without them,
                // from its moving parent, or its parent in a group, or on
                // the screen.
                let moving = parent.filter(|&p| tracked[p] != NONE);
                let group = moving.or(parent.filter(|_| node.flags.has(Flags::GROUP)));
                let (from, scrolled) = match group {
                    Some(p) => (
                        self.nodes[p].rect.origin - self.frame.moved[p],
                        self.frame.moved[i] - self.frame.moved[p],
                    ),
                    None => (Point::ZERO, self.frame.moved[i]),
                };
                let unscrolled = node.rect.origin - self.frame.moved[i];
                let pose = Pose {
                    rect: Rect::new(unscrolled - from, node.rect.size),
                    fill: drawn.fill,
                    border: drawn.border,
                    color: Some(drawn.color),
                    opacity: drawn.opacity,
                };
                // Only a track in an animated subtree is copied to be read.
                let along = moving.map(|p| tracks[tracked[p] as usize]);
                tracks.push(match self.kept.get(kept::Kind::Track, node.id) {
                    Some(Entry::Track(track)) => {
                        track.retarget(pose, now, motion, along.as_ref());
                        *track
                    }
                    _ => {
                        let track = Track::at_rest(pose, now, motion);
                        self.kept
                            .set(kept::Kind::Track, node.id, Entry::Track(track));
                        track
                    }
                });
                track = (tracks.len() - 1) as u32;
                let (at, _) = tracks[track as usize].at(now);
                let base = match group {
                    Some(p) => self.frame.drawn[p].rect.origin,
                    None => shift,
                };
                drawn.rect = at.rect.offset(base + scrolled);
                drawn.fill = at.fill;
                drawn.border = at.border;
                drawn.color = at.color.unwrap_or(drawn.color);
                drawn.opacity = at.opacity;
            }
            // A row easing to where a row that changed height moved it; what
            // it holds follows.
            if let Content::Row { .. } = node.content
                && let Some(Entry::Track(slide)) = self.kept.get(kept::Kind::Slide, node.id)
            {
                let (at, moving) = slide.at(now);
                drawn.rect = drawn.rect.offset(Point::new(0, at.rect.origin.y));
                if !moving {
                    self.kept.remove(kept::Kind::Slide, node.id);
                }
            }
            if let Content::Floating {
                fade: Some(fade), ..
            } = node.content
            {
                let faded = fade_in(&mut self.kept, now, node.id, fade);
                drawn.opacity = (u32::from(drawn.opacity) * u32::from(faded) / 255) as u8;
            }
            if let Content::Stack {
                refade: Some((value, fade)),
                ..
            } = node.content
            {
                let faded = refade(&mut self.kept, now, node.id, value, fade);
                drawn.opacity = (u32::from(drawn.opacity) * u32::from(faded) / 255) as u8;
            }
            if let Content::Canvas { .. } = node.content {
                // Keeps how often it was invalidated.
                let _ = self.kept.get(kept::Kind::Canvas, node.id);
            }
            tracked.push(track);
            self.frame.drawn.push(drawn);
        }
        self.frame.motions = motions;
        self.frame.tracked = tracked;
        self.frame.tracks = tracks;
        let screen = Rect::new(Point::ZERO, self.frame.screen);
        render::clips(&self.nodes, &mut self.frame.drawn, screen);
        // Hit tests follow what is drawn.
        for (tree, drawn) in self.frame.tree.iter_mut().zip(&self.frame.drawn) {
            tree.rect = drawn.rect;
        }
        // Where each scroll was, for a glide to move what it holds from.
        self.frame.posed_offsets.clear();
        for &s in &self.frame.scrolls {
            let at = match self
                .kept
                .peek(kept::Kind::Scroll, self.nodes[s as usize].place)
            {
                Some(Entry::Scroll(scroll)) => scroll.motion.at(now).0,
                _ => 0,
            };
            self.frame.posed_offsets.push(at);
        }
        self.frame.glides = !self.kept.tracks().any(|(_, track)| track.at(now).1);
    }

    /// Works out what the frame paints, and what changed since the last
    /// paint, if the frame was posed again since.
    fn diff(&mut self) {
        if !core::mem::take(&mut self.frame.diff_stale) {
            return;
        }
        let screen = Rect::new(Point::ZERO, self.frame.screen);
        let kept = &self.kept;
        let invalidated = |id: u32| match kept.peek(kept::Kind::Canvas, id) {
            Some(&Entry::Canvas(count)) => count,
            _ => 0,
        };
        render::items(
            &self.nodes,
            &self.frame.layout,
            &self.frame.drawn,
            &self.frame.order,
            &invalidated,
            &mut self.frame.items,
        );
        self.frame.shifts.clear();
        if self.frame.damage_all {
            self.frame.damage.clear();
            self.frame.damage.push(screen);
        } else {
            self.find_shifts();
            if self.frame.shifts.is_empty() {
                render::damage(
                    &self.frame.painted,
                    &self.frame.items,
                    &mut self.frame.damage,
                );
            } else {
                render::damage_shifted(
                    &self.frame.painted,
                    &self.frame.items,
                    &self.frame.shifts,
                    &mut self.frame.shift_room,
                    &mut self.frame.damage,
                    &mut self.frame.shifted,
                );
            }
            // A ghost changes every frame, and no item carries it.
            if let Some(ghost) = &self.frame.ghost {
                self.frame.damage.push(ghost.rect);
                render::merge(&mut self.frame.damage);
            }
        }
    }

    /// The scrolls that moved since the last paint, as pixels to move
    /// whole: each one's view, as it is now, and how far what it holds
    /// moved. Views that overlap one taken already are left to paint, as
    /// is everything while a ghost fades, its pixels lying over them.
    #[inline(never)]
    fn find_shifts(&mut self) {
        if self.frame.ghost.is_some() {
            return;
        }
        for (k, &s) in self.frame.scrolls.iter().enumerate() {
            let node = &self.nodes[s as usize];
            let Content::Scroll { options, .. } = node.content else {
                continue;
            };
            let Some(&(_, was)) = self
                .frame
                .painted_scrolls
                .iter()
                .find(|&&(id, _)| id == node.id)
            else {
                continue;
            };
            let Some(&at) = self.frame.posed_offsets.get(k) else {
                continue;
            };
            let by = at - was;
            let d = &self.frame.drawn[s as usize];
            if by == 0 || d.opacity == 0 {
                continue;
            }
            let Some(view) = d.rect.intersection(&d.clip) else {
                continue;
            };
            let by = if options.across {
                Point::new(-by, 0)
            } else {
                Point::new(0, -by)
            };
            let shift = Shift { view, by };
            if shift.kept().is_none()
                || self
                    .frame
                    .shifts
                    .iter()
                    .any(|other| other.view.intersection(&view).is_some())
            {
                continue;
            }
            self.frame.shifts.push(shift);
        }
    }

    /// Whether anything changed since the last paint: what it would paint,
    /// or pixels it would move that differ where they land.
    pub(crate) fn needs_paint(&mut self) -> bool {
        self.diff();
        !self.frame.damage.is_empty() || !self.frame.shifted.is_empty()
    }

    /// When something next needs the frame settled.
    pub(crate) fn next_frame(&self) -> Option<Duration> {
        let now = self.frame.now;
        if self.frame.needs_build {
            return Some(now);
        }
        let moving = self.kept.tracks().any(|(_, t)| t.at(now).1)
            || self.frame.scrolls.iter().any(|&i| {
                match self
                    .kept
                    .peek(kept::Kind::Scroll, self.nodes[i as usize].place)
                {
                    Some(Entry::Scroll(s)) => s.motion.at(now).1,
                    _ => false,
                }
            });
        // A ghost is painted once more as it ends, showing nothing.
        let soonest = (moving || self.frame.ghost.is_some()).then_some(now);
        match (soonest, self.frame.recognizer.deadline()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Paints what changed into `frame`; returns the rectangles painted.
    pub(crate) fn paint(&mut self, state: *const (), frame: &mut Framebuffer<'_>) -> &[Rect] {
        self.diff();
        let size = frame.size();
        if size != self.frame.screen {
            self.frame.damage.clear();
            self.frame.damage.push(Rect::new(Point::ZERO, size));
        }
        if self.frame.damage_all || size != self.frame.screen {
            self.frame.shifts.clear();
        }
        let alpha = self.ghost_alpha(frame);
        #[cfg(any(test, feature = "glide-check"))]
        let before = (!self.frame.shifts.is_empty()).then(|| frame.pixels().to_vec());
        // Moved first: what is painted then lies over them.
        for shift in &self.frame.shifts {
            if let Some(kept) = shift.kept() {
                let from = kept.offset(Point::ZERO - shift.by);
                frame.painter().copy(from, kept.origin);
            }
        }
        let at = self.ghost_depth();
        let ghost = self
            .frame
            .ghost
            .as_ref()
            .filter(|_| alpha != 0)
            .map(|ghost| render::Fading {
                pixels: &ghost.pixels,
                rect: ghost.rect,
                alpha,
                at,
            });
        render::paint(
            &self.nodes,
            &self.frame.layout,
            &self.frame.drawn,
            &self.frame.items,
            &self.frame.damage,
            Some(self.frame.background),
            ghost,
            state,
            frame,
        );
        #[cfg(any(test, feature = "glide-check"))]
        self.check_shifts(state, frame);
        // Painted showing nothing, it is done.
        if self
            .frame
            .ghost
            .as_ref()
            .is_some_and(|ghost| !ghost.track.at(self.frame.now).1)
        {
            self.frame.ghost = None;
        }
        self.record_layers();
        #[cfg(any(test, feature = "glide-check"))]
        if let Some(before) = before {
            let _ = self.painted();
            check_sent(&before, frame, &self.frame.painted_damage);
            return &self.frame.painted_damage;
        }
        self.painted()
    }

    /// Checks a paint that moved pixels left what painting everything
    /// does.
    #[cfg(any(test, feature = "glide-check"))]
    fn check_shifts(&self, state: *const (), frame: &Framebuffer<'_>) {
        if self.frame.shifts.is_empty() {
            return;
        }
        let size = frame.size();
        let mut whole = alloc::vec![0u8; frame.pixels().len()];
        let mut fresh = Framebuffer::new(&mut whole, size.width, size.height).unwrap();
        render::paint(
            &self.nodes,
            &self.frame.layout,
            &self.frame.drawn,
            &self.frame.items,
            &[Rect::new(Point::ZERO, size)],
            Some(self.frame.background),
            None,
            state,
            &mut fresh,
        );
        if let Some(i) = (0..whole.len()).find(|&i| whole[i] != frame.pixels()[i]) {
            let at = i / 2;
            panic!(
                "moving pixels by {:?} painted apart from painting whole, first at {},{} \
                 (painted {:?})",
                self.frame.shifts,
                at % size.width as usize,
                at / size.width as usize,
                self.frame.damage,
            );
        }
    }

    /// How much of the ghost shows now, having read its pixels from
    /// `frame` if it closed since the last paint. A ghost whose pixels
    /// cannot be read is dropped: `frame` may not hold the last paint, it
    /// has already faded out, or there is no room for them.
    #[inline(never)]
    fn ghost_alpha(&mut self, frame: &Framebuffer<'_>) -> u8 {
        let now = self.frame.now;
        let readable = !self.frame.damage_all && frame.size() == self.frame.screen;
        let Some(ghost) = &mut self.frame.ghost else {
            return 0;
        };
        let (pose, moving) = ghost.track.at(now);
        if ghost.pixels.is_empty() {
            let screen = Rect::new(Point::ZERO, self.frame.screen);
            let rect = ghost.rect.intersection(&screen).unwrap_or_default();
            let len = 2 * rect.size.width as usize * rect.size.height as usize;
            if !readable || !moving || len == 0 {
                self.frame.ghost = None;
                return 0;
            }
            if ghost.pixels.try_reserve_exact(len).is_err() {
                self.frame.ghost = None;
                self.dropped += 1;
                return 0;
            }
            ghost.rect = rect;
            frame.read(rect, &mut ghost.pixels);
        }
        pose.opacity
    }

    /// Where the ghost lies among the items, in paint order: beneath the
    /// first of a floating layer it does not lie over, opened since it
    /// closed; with none, over them all. See [`Ghost`].
    #[inline(never)]
    fn ghost_depth(&self) -> usize {
        let items = &self.frame.items;
        let Some(ghost) = &self.frame.ghost else {
            return items.len();
        };
        let nodes = &self.nodes;
        // The id of the floating layer `i` lies in, if any.
        let layer_of = |mut i: u32| loop {
            if i == NONE || i == 0 {
                return None;
            }
            let node = &nodes[i as usize];
            if node.is_floating() {
                return Some(node.id);
            }
            i = node.parent;
        };
        items
            .iter()
            .position(|item| layer_of(item.node).is_some_and(|id| !ghost.over.contains(&id)))
            .unwrap_or(items.len())
    }

    /// Records the floating layers this paint drew, faded or not, for the
    /// next build to find which closed, and which took another's place,
    /// and a ghost which it lies over.
    #[inline(never)]
    fn record_layers(&mut self) {
        self.frame.painted_layers.clear();
        for i in 0..self.nodes.len() {
            let node = &self.nodes[i];
            let Content::Floating { fade, .. } = node.content else {
                continue;
            };
            let (from, end) = (i as u32, node.end);
            let mut bounds: Option<Rect> = None;
            for item in &self.frame.items {
                if item.node >= from && item.node < end && !item.bounds.is_empty() {
                    bounds = Some(bounds.map_or(item.bounds, |b| b.union(&item.bounds)));
                }
            }
            if let Some(bounds) = bounds {
                self.frame.painted_layers.push(Layer {
                    id: node.id,
                    bounds,
                    fade,
                    leaving: node.look.opacity == 0,
                });
            }
        }
    }

    /// Records the items as painted, so the next paint diffs from them,
    /// and returns the damage painted.
    fn painted(&mut self) -> &[Rect] {
        core::mem::swap(&mut self.frame.painted, &mut self.frame.items);
        self.frame.items.clear();
        self.frame.items.extend_from_slice(&self.frame.painted);
        self.frame.damage_all = false;
        // Where each scroll is drawn, for the next paint to move from.
        self.frame.painted_scrolls.clear();
        for (&s, &at) in self.frame.scrolls.iter().zip(&self.frame.posed_offsets) {
            self.frame
                .painted_scrolls
                .push((self.nodes[s as usize].id, at));
        }
        // What changed: what was painted, and what moving pixels changed.
        let sent = &mut self.frame.painted_damage;
        sent.clear();
        sent.extend_from_slice(&self.frame.damage);
        if !self.frame.shifts.is_empty() {
            sent.append(&mut self.frame.shifted);
            render::merge(sent);
        }
        self.frame.shifts.clear();
        self.frame.shifted.clear();
        core::mem::swap(&mut self.frame.repainted, &mut self.frame.damage);
        self.frame.damage.clear();
        &self.frame.painted_damage
    }

    // --- Keys ---

    /// Settles first if a handler ran since the frame was settled.
    fn ready(&mut self, host: &mut dyn Host) {
        if self.frame.needs_build {
            let now = self.frame.now;
            self.settle(host, now);
        }
    }

    /// The focused node, if one is built.
    fn focused(&self, host: &mut dyn Host) -> Option<u32> {
        current(host).and_then(|k| self.find(k))
    }

    /// Where a key with no focus starts: the topmost modal, or the screen.
    fn key_root(&self) -> u32 {
        navigate::modal(&self.frame.tree).unwrap_or(0)
    }

    /// The chain a key travels: the node and each it is in, stopping after
    /// a modal layer.
    fn chain(&self, from: u32) -> Vec<u32> {
        let mut chain = Vec::new();
        let mut n = from;
        while n != NONE {
            chain.push(n);
            let node = &self.nodes[n as usize];
            if matches!(node.content, Content::Floating { modal: true, .. }) {
                break;
            }
            n = node.parent;
        }
        chain
    }

    pub(crate) fn key(&mut self, host: &mut dyn Host, key: Key) -> KeyResponse {
        self.ready(host);
        self.deliver(host, key, true)
    }

    /// A press of the wheel: ends the editing of the focused field without
    /// submitting it; anywhere else, Enter.
    pub(crate) fn select(&mut self, host: &mut dyn Host) -> KeyResponse {
        self.ready(host);
        if let Some(n) = self.focused(host)
            && let Content::Field(_) = self.nodes[n as usize].content
            && self.frame.editing.is_some()
            && self.frame.editing == self.nodes[n as usize].key
        {
            self.end_editing(host);
            return KeyResponse::Handled;
        }
        self.deliver(host, Key::Enter, true)
    }

    fn deliver(&mut self, host: &mut dyn Host, key: Key, redirect: bool) -> KeyResponse {
        let from = self.focused(host).unwrap_or_else(|| self.key_root());
        let chain = self.chain(from);
        // A focused field takes keys first.
        if let Some(&first) = chain.first()
            && let Content::Field(_) = self.nodes[first as usize].content
        {
            match self.field_key(host, first, key) {
                field::Keyed::Ignored => {}
                _ => return KeyResponse::Handled,
            }
        }
        for &n in &chain {
            let node = &self.nodes[n as usize];
            let presses = matches!(node.content, Content::Button { press: Some(_), .. });
            if let Some(handler) = node.handlers.key {
                let state = host.state();
                // SAFETY: `state` is the app's state; the frame is alive.
                let response = unsafe { handler.call(state, key) };
                self.frame.needs_build = true;
                match response {
                    // Enter still presses a button whose handler let it by.
                    KeyResponse::Ignored => {}
                    KeyResponse::Handled => return KeyResponse::Handled,
                    KeyResponse::Press => {
                        self.press(host, n);
                        return KeyResponse::Handled;
                    }
                    KeyResponse::Redirect => {
                        return if self.redirected(host, redirect) {
                            self.deliver(host, key, false)
                        } else {
                            KeyResponse::Ignored
                        };
                    }
                }
            }
            if key == Key::Enter && presses {
                self.press(host, n);
                return KeyResponse::Handled;
            }
        }
        if key == Key::Backspace {
            for &n in &chain {
                if let Some(back) = self.nodes[n as usize].handlers.back {
                    let state = host.state();
                    // SAFETY: as above.
                    unsafe { back.call(state) };
                    self.frame.needs_build = true;
                    return KeyResponse::Handled;
                }
            }
        }
        KeyResponse::Ignored
    }

    /// Settles after a handler asked for a [`KeyResponse::Redirect`]: whether
    /// focus went where it was asked, so the input is to be given again.
    /// An input already given again (`may` false) is not given a third time.
    fn redirected(&mut self, host: &mut dyn Host, may: bool) -> bool {
        let wanted = host.focus().and_then(|focus| focus.pending());
        let now = self.frame.now;
        self.settle(host, now);
        may && wanted.is_some() && current(host) == wanted
    }

    /// A key for the field at `n`.
    fn field_key(&mut self, host: &mut dyn Host, n: u32, key: Key) -> field::Keyed {
        let node = self.nodes[n as usize];
        let Content::Field(f) = node.content else {
            return field::Keyed::Ignored;
        };
        let laid = self.frame.layout.laid[n as usize];
        let (font, size) = laid.font;
        let width = node.rect.inset(node.padding).size.width;
        let setting = field_setting(&f, font, size, width);
        let mut state = self.kept.field(node.id).copied().unwrap_or_default();
        let was = state.editing;
        let app = host.state();
        // SAFETY: the lens and state are the frame's and the app's.
        let keyed = unsafe { (f.ops.key)(f.lens, app, &mut state, key, setting) };
        if keyed == field::Keyed::Submit
            && let Some(submit) = f.submit
        {
            // SAFETY: as above.
            unsafe { submit.call(host.state()) };
        }
        self.kept
            .set(kept::Kind::Field, node.id, Entry::Field(state));
        if state.editing != was {
            self.frame.editing = state.editing.then_some(node.key).flatten();
            if let Some(active) = f.active {
                // SAFETY: as above.
                unsafe { active.call(host.state(), state.editing) };
            }
        }
        if keyed != field::Keyed::Ignored || state.editing != was {
            self.frame.needs_build = true;
        }
        keyed
    }

    /// Whether the field being edited still keeps that it is.
    fn still_editing(&mut self) -> bool {
        let Some(n) = self.frame.editing.and_then(|k| self.find(k)) else {
            return false;
        };
        let id = self.nodes[n as usize].id;
        self.kept.field(id).is_some_and(|state| state.editing)
    }

    /// Ends the editing of whatever field is being edited.
    fn end_editing(&mut self, host: &mut dyn Host) {
        let Some(key) = self.frame.editing.take() else {
            return;
        };
        if let Some(n) = self.find(key) {
            let node = self.nodes[n as usize];
            if let Some(state) = self.kept.field(node.id) {
                state.editing = false;
            }
            if let Content::Field(f) = node.content
                && let Some(active) = f.active
            {
                // SAFETY: as above.
                unsafe { active.call(host.state(), false) };
            }
        }
        self.frame.needs_build = true;
    }

    /// Presses the button at `n`.
    fn press(&mut self, host: &mut dyn Host, n: u32) {
        if let Content::Button {
            press: Some(press), ..
        } = self.nodes[n as usize].content
        {
            let state = host.state();
            // SAFETY: as above.
            unsafe { press.call(state) };
            self.frame.needs_build = true;
        }
    }

    pub(crate) fn move_focus(&mut self, host: &mut dyn Host, to: Move) -> KeyResponse {
        self.ready(host);
        self.turn(host, to, true)
    }

    fn turn(&mut self, host: &mut dyn Host, to: Move, redirect: bool) -> KeyResponse {
        let focused = self.focused(host);
        // A turn reaches the focused node and what it is in first.
        if let Some(from) = focused {
            // A field being edited moves its caret.
            if self.frame.editing.is_some()
                && let Content::Field(_) = self.nodes[from as usize].content
            {
                let key = match to {
                    Move::Next | Move::Right => Key::RightArrow,
                    Move::Previous | Move::Left => Key::LeftArrow,
                    Move::Up => Key::UpArrow,
                    Move::Down => Key::DownArrow,
                };
                if self.field_key(host, from, key) != field::Keyed::Ignored {
                    return KeyResponse::Handled;
                }
            }
            for n in self.chain(from) {
                if let Some(turn) = self.nodes[n as usize].handlers.turn {
                    let state = host.state();
                    // SAFETY: as above.
                    let response = unsafe { turn.call(state, to) };
                    self.frame.needs_build = true;
                    match response {
                        KeyResponse::Ignored => {}
                        KeyResponse::Handled => return KeyResponse::Handled,
                        KeyResponse::Press => {
                            self.press(host, n);
                            return KeyResponse::Handled;
                        }
                        KeyResponse::Redirect => {
                            return if self.redirected(host, redirect) {
                                self.turn(host, to, false)
                            } else {
                                KeyResponse::Ignored
                            };
                        }
                    }
                }
            }
            if self.step_through(from, to) {
                return KeyResponse::Handled;
            }
        }
        let moved = navigate::step(&self.frame.tree, focused, to);
        if let Some(from) = focused
            && self.scroll_before(from, moved, to)
        {
            return KeyResponse::Handled;
        }
        match moved {
            Moved::To(n) => {
                let key = self.nodes[n as usize].key;
                set_current(host, key);
                self.frame.focus_index = n;
                self.frame.reveal = true;
                self.frame.needs_build = true;
                KeyResponse::Handled
            }
            Moved::Stopped => KeyResponse::Ignored,
        }
    }

    /// Next or Previous scroll by a step first while the focused node's
    /// far edge, and the scroll's focus margin past it, is hidden. Where the
    /// scroll can go no further, focus moves on.
    fn step_through(&mut self, from: u32, to: Move) -> bool {
        let forward = match to {
            Move::Next | Move::Down => true,
            Move::Previous | Move::Up => false,
            _ => return false,
        };
        let target = self.focus_rect(from);
        let Some((scroll, step)) = self.scroll_of(from) else {
            return false;
        };
        // A scroll focused itself steps through all it holds.
        if scroll == from {
            return self.scroll_past(from, to);
        }
        if step == 0 {
            return false;
        }
        let node = self.nodes[scroll as usize];
        let view = node.rect;
        let margin = match node.content {
            Content::Scroll { focus_margin, .. } => focus_margin as i32,
            _ => 0,
        };
        // Nodes lie where the scroll is now; a glide still under way takes
        // the content `ahead` further before it rests.
        let ahead = match self.kept.peek(kept::Kind::Scroll, node.place) {
            Some(Entry::Scroll(s)) => s.motion.destination() - s.motion.at(self.frame.now).0,
            _ => 0,
        };
        let hidden = if forward {
            target.bottom() + margin - ahead - view.bottom()
        } else {
            view.origin.y - (target.origin.y - margin) + ahead
        };
        if hidden <= 0 {
            return false;
        }
        let by = hidden.min(step as i32) * if forward { 1 } else { -1 };
        self.scroll_by(scroll, by)
    }

    /// Scrolls a step instead of moving focus from `from` as `moved` says,
    /// where the move would pass by what a scroll has left to show that
    /// way: rows that take no focus, and those past them, which are not
    /// built until they are near what shows. In order:
    ///
    /// - The scroll `from` is in, where focus would leave it, or stay.
    /// - A scroll the move would cross, with nothing built in it to focus.
    /// - Where focus would stay, the nearest scroll behind it: one a turn
    ///   the other way scrolled as it was crossed scrolls back.
    fn scroll_before(&mut self, from: u32, moved: Moved, to: Move) -> bool {
        let forward = match to {
            Move::Next | Move::Down => true,
            Move::Previous | Move::Up => false,
            _ => return false,
        };
        let target = match moved {
            // Wrapped around, it crosses nothing.
            Moved::To(n) if (n > from) != forward => return false,
            Moved::To(n) => Some(n),
            Moved::Stopped => None,
        };
        if let Some((scroll, _)) = self.scroll_of(from)
            && target.is_none_or(|n| !self.within(n, scroll))
            && self.scroll_past(from, to)
        {
            return true;
        }
        let (start, stop) = navigate::scope(&self.frame.tree, from);
        let after = (self.nodes[from as usize].end, target.unwrap_or(stop));
        let before = (target.map_or(start, |n| n + 1), from);
        let (ahead, behind) = if forward {
            (after, before)
        } else {
            (before, after)
        };
        // Whole within `lo..hi`, and so holding neither end of the move.
        let lies = |engine: &Self, n: u32, (lo, hi): (u32, u32)| {
            let node = &engine.nodes[n as usize];
            lo <= n
                && node.end <= hi
                && matches!(node.content, Content::Scroll { options, .. } if !options.across)
        };
        for n in ahead.0..ahead.1 {
            if lies(self, n, ahead)
                && !(n..self.nodes[n as usize].end).any(|i| self.frame.tree[i as usize].focusable)
                && self.scroll_past(n, to)
            {
                return true;
            }
        }
        if target.is_some() {
            return false;
        }
        let count = behind.1.saturating_sub(behind.0);
        (0..count).any(|d| {
            let n = if forward {
                behind.1 - 1 - d
            } else {
                behind.0 + d
            };
            lies(self, n, behind) && self.scroll_past(n, to)
        })
    }

    /// Scrolls the scroll `from` is in, or is, on by a step through what is
    /// left of it. Says whether anything was.
    fn scroll_past(&mut self, from: u32, to: Move) -> bool {
        let forward = match to {
            Move::Next | Move::Down => true,
            Move::Previous | Move::Up => false,
            _ => return false,
        };
        let Some((scroll, step)) = self.scroll_of(from) else {
            return false;
        };
        let place = self.nodes[scroll as usize].place;
        let now = self.frame.now;
        let Some(s) = self.kept.scroll(place) else {
            return false;
        };
        let offset = s.motion.destination();
        let left = if forward { s.max - offset } else { offset };
        if left <= 0 {
            return false;
        }
        let by = if step == 0 {
            left
        } else {
            left.min(step as i32)
        };
        let dest = offset + if forward { by } else { -by };
        s.motion.glide_to(dest, s.max, now);
        s.follows_focus = false;
        true
    }

    /// The innermost scroll `node` is in, or is, and its step.
    fn scroll_of(&self, node: u32) -> Option<(u32, u32)> {
        let mut n = node;
        while n != NONE {
            if let Content::Scroll { step, .. } = self.nodes[n as usize].content {
                return Some((n, step));
            }
            n = self.nodes[n as usize].parent;
        }
        None
    }

    /// Glides `scroll` on by `by` from where it is heading, within its
    /// content. Says whether that moved where it is heading.
    fn scroll_by(&mut self, scroll: u32, by: i32) -> bool {
        let place = self.nodes[scroll as usize].place;
        let now = self.frame.now;
        let Some(s) = self.kept.scroll(place) else {
            return false;
        };
        let from = s.motion.destination();
        let dest = (from + by).clamp(0, s.max.max(0));
        if dest == from {
            return false;
        }
        s.motion.glide_to(dest, s.max, now);
        s.follows_focus = false;
        true
    }

    // --- Touch ---

    pub(crate) fn touch(&mut self, host: &mut dyn Host, touch: Touch, now: Duration) {
        self.ready(host);
        self.frame.now = now;
        self.frame.recognizer_at = touch.at;
        let mut under = Vec::new();
        if touch.phase == Phase::Began {
            self.frame.touched.clear();
            self.frame.drag_changed = false;
            // Outside a modal layer, and near nothing in it, a touch is
            // going back.
            if let Some(modal) = navigate::modal(&self.frame.tree)
                && !self.frame.drawn[modal as usize].rect.contains(touch.at)
                && navigate::at(&self.frame.tree, touch.at, self.frame.touch_target).is_none()
            {
                if let Some(back) = self.nodes[modal as usize].handlers.back {
                    // SAFETY: as above.
                    unsafe { back.call(host.state()) };
                    self.frame.needs_build = true;
                }
                return;
            }
            under = self.candidates(touch.at);
        }
        let mut events = Vec::new();
        self.frame
            .recognizer
            .touch(touch, now, &under, &mut |e| events.push(e));
        for event in events {
            self.gesture(host, event);
        }
    }

    /// What lies under `at`, innermost first, as the recognizer takes it.
    fn candidates(&mut self, at: Point) -> Vec<Candidate> {
        let mut under = Vec::new();
        let deepest = self.frame.order.iter().rev().copied().find(|&n| {
            let d = &self.frame.drawn[n as usize];
            !self.frame.tree[n as usize].passes && d.rect.contains(at) && d.clip.contains(at)
        });
        // A small target near the finger takes it, where nothing does
        // directly.
        let near = navigate::at(&self.frame.tree, at, self.frame.touch_target);
        let now = self.frame.now;
        let mut n = deepest.unwrap_or(NONE);
        let mut chain = Vec::new();
        while n != NONE {
            chain.push(n);
            n = self.nodes[n as usize].parent;
        }
        if let Some(near) = near
            && !chain.contains(&near)
        {
            chain.insert(0, near);
        }
        for n in chain {
            let node = &self.nodes[n as usize];
            let kind = match node.content {
                Content::Button { hold_only, .. } => Some(GestureKind::Button { hold_only }),
                Content::Field(_) => Some(GestureKind::Focus),
                Content::Scroll { options, .. } => {
                    // Only a fling is caught: a touch on content gliding
                    // to focus or to its end goes on to what it touched.
                    let coasting = match self.kept.peek(kept::Kind::Scroll, node.place) {
                        Some(Entry::Scroll(s)) => s.motion.is_coasting(now),
                        _ => false,
                    };
                    Some(GestureKind::Scroll {
                        axis: if options.across { Axis::X } else { Axis::Y },
                        coasting,
                    })
                }
                _ if node.flags.has(Flags::FOCUSABLE) => Some(GestureKind::Focus),
                _ => None,
            };
            if let Some((drags, _)) = node.handlers.drag {
                under.push(Candidate {
                    node: self.frame.touched.len() as u32,
                    kind: GestureKind::Drag(drags),
                });
                self.frame.touched.push((node.id, node.place));
            }
            if let Some(kind) = kind {
                under.push(Candidate {
                    node: self.frame.touched.len() as u32,
                    kind,
                });
                self.frame.touched.push((node.id, node.place));
            }
        }
        under
    }

    /// The node a gesture names, found again by identity.
    fn touched(&self, which: u32) -> Option<u32> {
        let &(id, place) = self.frame.touched.get(which as usize)?;
        self.nodes
            .iter()
            .position(|n| n.id == id && n.place == place)
            .map(|i| i as u32)
    }

    fn gesture(&mut self, host: &mut dyn Host, event: Event) {
        match event {
            Event::Pressed { node, down } => {
                let key = self.touched(node).and_then(|n| self.nodes[n as usize].key);
                let pressed = if down { key } else { None };
                if pressed != self.frame.pressed {
                    self.frame.pressed = pressed;
                    self.frame.needs_build = true;
                }
            }
            Event::Tap { node } => {
                let Some(n) = self.touched(node) else { return };
                self.take_focus(host, n);
                match self.nodes[n as usize].content {
                    Content::Button {
                        hold_only: false, ..
                    } => self.press(host, n),
                    Content::Field(f) => self.field_tap(host, n, f),
                    _ => {}
                }
            }
            Event::Hold { node } => {
                let Some(n) = self.touched(node) else { return };
                self.take_focus(host, n);
                if let Content::Button {
                    hold: Some(hold), ..
                } = self.nodes[n as usize].content
                {
                    // SAFETY: as above.
                    unsafe { hold.call(host.state()) };
                    self.frame.needs_build = true;
                } else {
                    self.press(host, n);
                }
            }
            Event::Drag {
                node,
                phase,
                start,
                at,
                velocity,
            } => {
                let Some(n) = self.touched(node) else { return };
                let built = &self.nodes[n as usize];
                let Some((_, handler)) = built.handlers.drag else {
                    return;
                };
                let origin = built.rect.origin - built.offset;
                let drag = Drag {
                    phase,
                    start: start - origin,
                    at: at - origin,
                    velocity,
                    size: built.rect.size,
                    changed: self.frame.drag_changed,
                };
                // SAFETY: as above.
                if unsafe { handler.call(host.state(), &drag) } {
                    self.frame.drag_changed = true;
                    self.frame.needs_build = true;
                }
            }
            Event::Scroll { node, by } => {
                let Some(&(_, place)) = self.frame.touched.get(node as usize) else {
                    return;
                };
                let now = self.frame.now;
                if let Some(s) = self.kept.scroll(place) {
                    if by == Point::ZERO {
                        s.motion.catch(now);
                    } else {
                        // The content follows the finger.
                        let along = if by.x != 0 { by.x } else { by.y };
                        s.motion.drag(along, s.max, now);
                    }
                    s.follows_focus = false;
                }
            }
            Event::Release { node, velocity } => {
                let Some(&(_, place)) = self.frame.touched.get(node as usize) else {
                    return;
                };
                let now = self.frame.now;
                if let Some(s) = self.kept.scroll(place) {
                    let v = velocity.map(|[x, y]| if x != 0.0 { x } else { y });
                    s.motion.release(v, s.max, now);
                }
            }
        }
    }

    /// A touch gives focus to what it pressed, if it takes focus.
    fn take_focus(&mut self, host: &mut dyn Host, n: u32) {
        if !self.frame.tree[n as usize].focusable {
            return;
        }
        let key = self.nodes[n as usize].key;
        if host.focus().is_some() && current(host) != key {
            set_current(host, key);
            self.frame.focus_index = n;
            // Its row stays built, though the content glides on past it.
            self.remember_focused_rows(Some(n));
            self.frame.needs_build = true;
        }
    }

    /// A tap on a field: editing starts, and the caret goes where it was
    /// tapped.
    fn field_tap(&mut self, host: &mut dyn Host, n: u32, f: crate::node::Field) {
        let node = self.nodes[n as usize];
        let laid = self.frame.layout.laid[n as usize];
        let (font, size) = laid.font;
        let area = node.rect.inset(node.padding);
        let setting = field_setting(&f, font, size, area.size.width);
        let mut state = self.kept.field(node.id).copied().unwrap_or_default();
        let at = self.frame.recognizer_at - area.origin;
        let app = host.state();
        // SAFETY: as above.
        unsafe { (f.ops.tap)(f.lens, app, &mut state, at, setting) };
        let was = state.editing;
        state.editing = true;
        self.kept
            .set(kept::Kind::Field, node.id, Entry::Field(state));
        if !was {
            self.frame.editing = node.key;
            if let Some(active) = f.active {
                // SAFETY: as above.
                unsafe { active.call(host.state(), true) };
            }
        }
        self.frame.needs_build = true;
    }

    // --- Reading ---

    pub(crate) fn rect_of(&self, key: FocusKey) -> Option<Rect> {
        self.find(key).map(|n| self.frame.drawn[n as usize].rect)
    }

    pub(crate) fn focus_rect_of(&self, key: FocusKey) -> Option<Rect> {
        let n = self.find(key)?;
        let rect = self.frame.drawn[n as usize].rect;
        Some(match self.nodes[n as usize].content {
            Content::Button { focus_inset, .. } => rect.inset(focus_inset),
            _ => rect,
        })
    }

    /// Counts one more invalidation of the canvas under `key`, which its
    /// item's hash covers: it differs from what was last painted until the
    /// canvas is painted again.
    pub(crate) fn invalidate(&mut self, key: FocusKey) {
        let Some(n) = self.find(key) else {
            return;
        };
        let id = self.nodes[n as usize].id;
        let count = match self.kept.peek(kept::Kind::Canvas, id) {
            Some(&Entry::Canvas(count)) => count.wrapping_add(1),
            _ => 1,
        };
        if !self.kept.set(kept::Kind::Canvas, id, Entry::Canvas(count)) {
            // Not counted: everything is painted again instead.
            self.frame.damage_all = true;
        }
        self.animate();
    }

    pub(crate) fn stats(&self) -> Stats {
        Stats {
            nodes: self.nodes.len(),
            bytes: self.bump.footprint(),
            builds: self.frame.stats.builds,
            kept: self.kept.len(),
            dropped: self.dropped + self.kept.dropped,
        }
    }
}

/// Checks every pixel that changed from `before` lies in what is `sent`.
#[cfg(any(test, feature = "glide-check"))]
fn check_sent(before: &[u8], frame: &Framebuffer<'_>, sent: &[Rect]) {
    let width = frame.size().width as usize;
    let after = frame.pixels();
    for i in (0..before.len()).step_by(2) {
        if before[i..i + 2] == after[i..i + 2] {
            continue;
        }
        let at = Point::new((i / 2 % width) as i32, (i / 2 / width) as i32);
        assert!(
            sent.iter().any(|r| r.contains(at)),
            "{at:?} changed by moving pixels, and is not sent in {sent:?}"
        );
    }
}

/// How far the floating layer `id` has faded in at `now`, 0 to 255: from
/// nothing, over `fade`, from the frame it first appears in, though it
/// takes the place of a layer that did not fade.
fn fade_in(store: &mut kept::Kept, now: Duration, id: u32, fade: Motion) -> u8 {
    let track = match store.get(kept::Kind::Fade, id) {
        Some(Entry::Track(track)) => *track,
        _ => {
            let mut track = Track::at_rest(faded(0), now, fade);
            track.retarget(faded(255), now, fade, None);
            // Without room to keep it, it is shown at once.
            if !store.set(kept::Kind::Fade, id, Entry::Track(track)) {
                return 255;
            }
            track
        }
    };
    track.at(now).0.opacity
}

/// How far the stack `id`, built with `value`, has faded in at `now`, 0 to
/// 255: at once where it is new, and from nothing, over `fade`, from the
/// frame its value last changed.
#[inline(never)]
fn refade(store: &mut kept::Kept, now: Duration, id: u32, value: u32, fade: Motion) -> u8 {
    let track = match store.get(kept::Kind::Fade, id) {
        Some(Entry::Faded { value: was, track }) if *was == value => *track,
        Some(Entry::Faded { value: was, track }) => {
            let mut fresh = Track::at_rest(faded(0), now, fade);
            fresh.retarget(faded(255), now, fade, None);
            *was = value;
            *track = fresh;
            fresh
        }
        _ => {
            // Without room to keep it, it is still shown.
            let track = Track::at_rest(faded(255), now, fade);
            store.set(kept::Kind::Fade, id, Entry::Faded { value, track });
            track
        }
    };
    track.at(now).0.opacity
}

/// A glide poses the frame as posing it whole does: every frame a glide
/// poses is posed whole again and compared in a test build
/// (`check_glide`, under `glide-check`), and painted by damage against
/// painting in full here.
#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::time::Duration;

    use crate::prelude::*;
    use crate::{
        Capacity, Config, FocusState, Font, Framebuffer, Gui, LineMetrics, Painter, ScrollOptions,
        Size, Touch,
    };

    /// Every cluster 6 wide, lines 10 tall, each drawn as a block.
    struct Blocks;

    impl Font for Blocks {
        fn line(&self, _size: u32) -> LineMetrics {
            LineMetrics {
                ascent: 8,
                descent: 2,
                gap: 0,
            }
        }

        fn advance(&self, _cluster: &str, _size: u32) -> u32 {
            6
        }

        fn draw(&self, _: &str, _: u32, at: Point, color: Rgb565, painter: &mut Painter<'_>) {
            let row = [255u8; 5];
            for y in 1..9 {
                painter.coverage_span(Point::new(at.x, at.y + y), &row, color);
            }
        }
    }

    static FONT: Blocks = Blocks;
    const W: u32 = 120;
    const H: u32 = 100;
    const WHITE: Rgb565 = Rgb565::new(31, 63, 31);
    const MOTION: Animation = Animation::linear(Duration::from_millis(200));

    struct State {
        focus: FocusState,
        /// How much the animated node is grown, and which row is.
        grown: u32,
        screen: fn(&State, &mut Ui<State>),
    }

    fn gui(screen: fn(&State, &mut Ui<State>)) -> (Gui<State>, State) {
        let gui = Gui::new(Config::<State> {
            size: Size::new(W, H),
            background: Rgb565::new(0, 0, 0),
            font: (&FONT, 10),
            build: |state, ui| (state.screen)(state, ui),
            focus: |state| Some(&mut state.focus),
            roles: Role::Button.into(),
            touch_target: None,
            capacity: Capacity {
                nodes: 256,
                bytes: 4096,
                kept: 128,
            },
        });
        let state = State {
            focus: FocusState::new(),
            grown: 0,
            screen,
        };
        (gui, state)
    }

    fn red(n: u32) -> Rgb565 {
        Rgb565::new((n % 31) as u8 + 1, 0, 0)
    }

    fn button(ui: &mut Ui<State>, key: u32) {
        ui.button(FocusKey(key), |ui, _| {
            ui.text("Row").color(WHITE);
        })
        .fill_width()
        .height(24)
        .fill(red(key));
    }

    /// A scroll holding a clipped node whose text spills, a scroll across
    /// it, an animated node, and a floating layer, among buttons; and a
    /// heading outside it.
    fn nested(state: &State, ui: &mut Ui<State>) {
        ui.column(|ui| {
            ui.text("Head").color(WHITE);
            ui.scroll(|ui| {
                ui.column(|ui| {
                    for key in 0..4 {
                        button(ui, key);
                    }
                    ui.stack(|ui| {
                        ui.text("WWWWWWWWWWWWWW").color(WHITE);
                    })
                    .size(40, 10)
                    .clip();
                    let across = ScrollOptions {
                        across: true,
                        ..ScrollOptions::default()
                    };
                    ui.scroll_with(across, |ui| {
                        ui.row(|ui| {
                            for key in 100..108 {
                                ui.button(FocusKey(key), |ui, _| {
                                    ui.text("B").color(WHITE);
                                })
                                .size(40, 20)
                                .fill(red(key));
                            }
                        });
                    })
                    .fill_width()
                    .height(24)
                    .focus_margin(4);
                    ui.rect()
                        .size(20 + state.grown, 10)
                        .fill(WHITE)
                        .animation(MOTION)
                        .key(FocusKey(500));
                    ui.floating(|ui| {
                        ui.text("Pop").color(WHITE);
                    })
                    .align(Alignment::TOP_RIGHT);
                    for key in 4..12 {
                        button(ui, key);
                    }
                });
            })
            .fill_width()
            .fill_height()
            .focus_margin(4)
            .focus_scope(Boundary::Stop);
        });
    }

    /// Rows of a list of natural heights that ease where one changes
    /// height.
    fn sliding(state: &State, ui: &mut Ui<State>) {
        ui.scroll(|ui| {
            ui.list(
                40,
                Extent::Natural {
                    estimate: 20,
                    remember: 8,
                },
                |i| FocusKey(1000 + i as u32),
                |ui, i, key| {
                    let height = if i as u32 == state.grown { 50 } else { 20 };
                    ui.button(key, |ui, _| {
                        ui.text("L").color(WHITE);
                    })
                    .fill_width()
                    .height(height)
                    .fill(red(i as u32));
                },
            )
            .gap(2)
            .row_motion(Animation::ease_out(Duration::from_millis(300)));
        })
        .fill_width()
        .fill_height()
        .focus_margin(4)
        .focus_scope(Boundary::Stop);
    }

    /// Paints by damage, then in full; whether they agree.
    fn damage_matches_full(gui: &mut Gui<State>, state: &State, partial: &mut [u8]) -> bool {
        let _ = gui.paint(state, &mut Framebuffer::new(partial, W, H).unwrap());
        let mut full = vec![0u8; partial.len()];
        gui.damage_all();
        let _ = gui.paint(state, &mut Framebuffer::new(&mut full, W, H).unwrap());
        partial == full.as_slice()
    }

    /// Frames 16 ms apart until nothing moves, each painted by damage
    /// against in full.
    fn until_rest(gui: &mut Gui<State>, state: &mut State, now: &mut Duration, buf: &mut [u8]) {
        let mut frames = 0;
        loop {
            *now += Duration::from_millis(16);
            gui.settle(state, *now);
            assert!(damage_matches_full(gui, state, buf), "frame {frames}");
            frames += 1;
            if gui.next_frame().is_none() {
                return;
            }
            assert!(frames < 200, "never rests");
        }
    }

    #[test]
    fn a_glide_poses_nested_scrolls_clips_and_layers_as_posing_whole() {
        let (mut gui, mut state) = gui(nested);
        let mut buf = vec![0u8; (W * H * 2) as usize];
        let mut now = Duration::ZERO;
        gui.settle(&mut state, now);
        until_rest(&mut gui, &mut state, &mut now, &mut buf);
        let mut turns = 0;
        // Down through the buttons and across the scroll across, and back.
        for to in [Move::Next, Move::Previous] {
            for _ in 0..20 {
                if gui.move_focus(&mut state, to) != KeyResponse::Handled {
                    break;
                }
                turns += 1;
                until_rest(&mut gui, &mut state, &mut now, &mut buf);
            }
        }
        assert!(turns > 20, "{turns} turns");
        let glided = gui.glided();
        assert!(glided > 30, "{glided} frames glided");
        // While the animated node moves, nothing glides.
        state.grown = 30;
        gui.state_changed();
        now += Duration::from_millis(16);
        gui.settle(&mut state, now);
        assert!(gui.move_focus(&mut state, Move::Next) == KeyResponse::Handled);
        let glided = gui.glided();
        for _ in 0..5 {
            now += Duration::from_millis(16);
            gui.settle(&mut state, now);
            assert!(damage_matches_full(&mut gui, &state, &mut buf));
        }
        assert_eq!(gui.glided(), glided, "glided while a node animated");
        until_rest(&mut gui, &mut state, &mut now, &mut buf);
        // A finger dragging the scroll, and its fling.
        let glided = gui.glided();
        gui.touch(
            &mut state,
            Touch::new(0, Phase::Began, Point::new(60, 80)),
            now,
        );
        for step in 1..=8 {
            now += Duration::from_millis(16);
            let at = Point::new(60, 80 - step * 6);
            gui.touch(&mut state, Touch::new(0, Phase::Moved, at), now);
            gui.settle(&mut state, now);
            assert!(damage_matches_full(&mut gui, &state, &mut buf));
        }
        gui.touch(
            &mut state,
            Touch::new(0, Phase::Ended, Point::new(60, 32)),
            now,
        );
        until_rest(&mut gui, &mut state, &mut now, &mut buf);
        assert!(gui.glided() > glided + 5, "a drag's frames glided");
    }

    #[test]
    fn a_glide_waits_for_rows_easing_to_rest() {
        let (mut gui, mut state) = gui(sliding);
        state.grown = u32::MAX;
        let mut buf = vec![0u8; (W * H * 2) as usize];
        let mut now = Duration::ZERO;
        gui.settle(&mut state, now);
        until_rest(&mut gui, &mut state, &mut now, &mut buf);
        for turn in 0..30u32 {
            assert_eq!(gui.move_focus(&mut state, Move::Next), KeyResponse::Handled);
            // Now and then the row before the focused one grows as the
            // glide starts, and the rows ease.
            if turn % 4 == 1 {
                state.grown = turn.saturating_sub(1);
                gui.state_changed();
            }
            until_rest(&mut gui, &mut state, &mut now, &mut buf);
        }
        assert!(gui.glided() > 30, "{} frames glided", gui.glided());
    }
}
