//! Building a screen: [`Ui`] adds nodes, and the [`Node`] each call returns
//! sets how it is sized, how it looks, and what it does.
//!
//! Children are added inside a closure, and the node is styled after, in
//! the order the screen reads:
//!
//! ```ignore
//! ui.row(|ui| {
//!     ui.text(name).font(&font::SEMIBOLD, m.body);
//!     ui.spacer();
//!     ui.text(about).color(theme::TEXT_TERTIARY);
//! })
//! .gap(8)
//! .pad_x(10)
//! .height(ROW);
//! ```
//!
//! A [`Node`] is a handle to the node just added: dropping it leaves the
//! node as it is. What a node can be told depends on its [`kind`]: only a
//! [`button`](Ui::button) takes [`on_press`](Node::on_press), only a row or
//! column has a [`gap`](Node::gap).
//!
//! # Cost
//!
//! A container's closure runs where it is written: [`Ui::row`] and the
//! like are inlined to an open, the closure's body, and a close. Each setter
//! on a [`Node`] is an inlined call to one out-of-line function, whatever
//! its kind. Only [`Ui::list`] passes its closures on, as `dyn`, because the
//! engine chooses which rows to build between the call and the closure.

use core::fmt;
use core::marker::PhantomData;
use core::ptr::NonNull;

use embedded_graphics::pixelcolor::Rgb565;

use crate::edit::{EditBuffer, EditText};
use crate::engine::Engine;
use crate::focus::{FocusKey, Role};
use crate::geometry::{Align, Alignment, Axis, Insets, Point, Rect};
use crate::handler;
use crate::image::{Bitmap, Mask};
use crate::input::{Drag, Drags, KeyResponse, Move};
use crate::node::{Content, Field, Flags, Ink, Motion, Node as Built, Shape};
use crate::paint::Painter;
use crate::style::{Corners, Shadow, Sizing};
use crate::text::{Font, TextAlign};
use crate::{Animation, Boundary, Key, field};

/// Adds nodes to the frame being built, for an app whose state is `S`.
///
/// The engine keeps one and lends it to the screen's build function
/// ([`Config::build`](crate::Config::build)) and to each container's
/// closure.
#[repr(transparent)]
pub struct Ui<S> {
    pub(crate) engine: Engine,
    _state: PhantomData<fn(&mut S)>,
}

/// How a node that takes focus stands, read while it is built, so it can
/// look the part.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Interaction {
    /// Focus is on it.
    pub focused: bool,
    /// A finger or a press is holding it down.
    pub pressed: bool,
    /// A text field is being edited.
    pub active: bool,
}

/// How tall a list's rows are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Extent {
    /// Every row is this tall, whatever it holds, even nothing: rows out of
    /// view are never built.
    Fixed(u32),
    /// Each row is as tall as it lays out to. Rows not yet built are taken
    /// to be `estimate` tall. Besides the rows built, the heights of
    /// `remember` more measured before are kept, nearest the rows built
    /// first, so they keep their places when they go out of view.
    Natural { estimate: u32, remember: u16 },
}

/// How a [`Ui::scroll_with`] scrolls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScrollOptions {
    /// Across rather than down.
    pub across: bool,
    /// Starts at its end, and goes back to its end whenever this changes,
    /// leaving focus where it is: a conversation, brought to its newest
    /// message when one is sent.
    pub pin_to_end: Option<u32>,
}

/// How the screen changes, when the build names a new one
/// ([`Ui::screen`]).
///
/// `Push` and `Pop` cut, for now: a slide needs the whole old screen's
/// pixels kept apart from the frame, which the engine does not yet do for
/// a screen, as it does for a faded layer as it closes
/// ([`fade`](Node::fade)). A change of screen also cuts a layer fading
/// out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Transition {
    /// At once.
    #[default]
    Cut,
    /// The new screen slides in from the right over the old one.
    Push,
    /// The old screen slides away to the right, uncovering the new one.
    Pop,
}

/// A text field's buffer, reached through functions monomorphized for its
/// text and the app's lens where it is built.
pub(crate) struct FieldOps {
    pub key:
        unsafe fn(NonNull<u8>, *mut (), &mut field::State, Key, field::Setting<'_>) -> field::Keyed,
    pub tap: unsafe fn(NonNull<u8>, *mut (), &mut field::State, Point, field::Setting<'_>),
}

struct Ops<S, T, F>(PhantomData<fn(S, T, F)>);

impl<S, T, F> Ops<S, T, F>
where
    T: EditText + 'static,
    F: Fn(&mut S) -> Option<&mut EditBuffer<T>> + Copy + 'static,
{
    const OPS: FieldOps = FieldOps {
        key: Self::key,
        tap: Self::tap,
    };

    /// # Safety
    ///
    /// `lens` holds an `F`, and `state` is the `S` the frame was built for.
    unsafe fn key(
        lens: NonNull<u8>,
        state: *mut (),
        field: &mut field::State,
        key: Key,
        setting: field::Setting<'_>,
    ) -> field::Keyed {
        let lens = unsafe { lens.cast::<F>().as_ref() };
        let state = unsafe { &mut *state.cast::<S>() };
        field::key(lens(state), field, key, setting)
    }

    /// # Safety
    ///
    /// As [`key`](Self::key).
    unsafe fn tap(
        lens: NonNull<u8>,
        state: *mut (),
        field: &mut field::State,
        at: Point,
        setting: field::Setting<'_>,
    ) {
        let lens = unsafe { lens.cast::<F>().as_ref() };
        let state = unsafe { &mut *state.cast::<S>() };
        if let Some(buffer) = lens(state) {
            field::tap(buffer, field, at, setting);
        }
    }
}

impl<S> Ui<S> {
    pub(crate) fn new(engine: Engine) -> Self {
        Self {
            engine,
            _state: PhantomData,
        }
    }

    /// The engine, seen as building for an `S`.
    pub(crate) fn from_engine(engine: &mut Engine) -> &mut Self {
        // SAFETY: `Ui<S>` is `repr(transparent)` over `Engine`; the marker
        // is zero-sized.
        unsafe { &mut *core::ptr::from_mut(engine).cast::<Self>() }
    }

    #[inline]
    fn node<K>(&mut self) -> Node<'_, S, K> {
        Node {
            ui: self,
            _kind: PhantomData,
        }
    }

    // --- The screen ---

    /// Names the screen being built: a kind of screen, and which one of
    /// that kind (a chat's id), or 0. When the name differs from the last
    /// build's, the screen changed: what was kept for the old one (scroll
    /// offsets, animations, remembered heights) is dropped, nothing
    /// animates from it, and the old screen's last frame goes away as
    /// `transition` says. Called once, first; a build that never calls it
    /// is one screen.
    ///
    /// The build adds into a stack the size of the screen: each node it
    /// adds at the top is one of the stack's children.
    pub fn screen(&mut self, kind: u16, instance: u32, transition: Transition) {
        self.engine.name_screen(kind, instance, transition);
    }

    // --- Containers ---

    /// A row: children left to right, centered down it unless
    /// [`align_children`](Node::align_children) or their own
    /// [`align`](Node::align) says otherwise.
    ///
    /// Along each axis on which a row or column is [`Sizing::Fit`], it grows
    /// if any child does, a [`spacer`](Self::spacer) included.
    #[inline]
    pub fn row(&mut self, children: impl FnOnce(&mut Self)) -> Node<'_, S, kind::Linear> {
        self.linear(Axis::X, children)
    }

    /// A column: children top to bottom, centered across it unless
    /// [`align_children`](Node::align_children) or their own
    /// [`align`](Node::align) says otherwise.
    #[inline]
    pub fn column(&mut self, children: impl FnOnce(&mut Self)) -> Node<'_, S, kind::Linear> {
        self.linear(Axis::Y, children)
    }

    #[inline]
    fn linear(
        &mut self,
        axis: Axis,
        children: impl FnOnce(&mut Self),
    ) -> Node<'_, S, kind::Linear> {
        let index = self.engine.open(
            Content::Linear {
                axis,
                gap: 0,
                cross: None,
            },
            None,
        );
        children(self);
        self.engine.close(index);
        self.node()
    }

    /// A stack: children over one another, later ones on top.
    ///
    /// Along each axis on which the stack is [`Sizing::Fit`], it is as large
    /// as its first child plus its padding; a [`Sizing::Grow`] first child
    /// makes the stack grow on that axis. Every child is placed at its own
    /// [`align`](Node::align), or else the stack's
    /// [`align_children`](Node::align_children), and along an axis on which
    /// it is `Grow` it takes all the room it is placed in. The first child
    /// is placed inside the stack's padding. Those after it are overlays
    /// and backgrounds: they take no room, and are placed within the
    /// stack's edge, its padding included, so a rule can run to the edge.
    /// An empty stack is its padding.
    #[inline]
    pub fn stack(&mut self, children: impl FnOnce(&mut Self)) -> Node<'_, S, kind::Stack> {
        let index = self.engine.open(
            Content::Stack {
                align: None,
                row_inset: 0,
                refade: None,
            },
            None,
        );
        children(self);
        self.engine.close(index);
        self.node()
    }

    /// A box with no children: a filled or outlined shape, or room.
    #[inline]
    pub fn rect(&mut self) -> Node<'_, S, kind::Shape> {
        self.engine.add(Content::Shape(Shape::Rect), None);
        self.node()
    }

    /// A circle, as large as its node lets it be.
    #[inline]
    pub fn circle(&mut self) -> Node<'_, S, kind::Shape> {
        self.engine.add(Content::Shape(Shape::Circle), None);
        self.node()
    }

    /// Room that grows to take what its parent has left along the parent's
    /// axis, pushing what follows to the end.
    #[inline]
    pub fn spacer(&mut self) -> Node<'_, S, kind::Shape> {
        self.engine.add(Content::Shape(Shape::Spacer), None);
        self.node()
    }

    /// A stack that takes focus under `key` and acts when pressed
    /// ([`on_press`](Node::on_press)). Its children are added knowing how
    /// it stands; the returned node tells the same with
    /// [`interaction`](Node::interaction).
    #[inline]
    pub fn button(
        &mut self,
        key: FocusKey,
        children: impl FnOnce(&mut Self, Interaction),
    ) -> Node<'_, S, kind::Button> {
        let standing = self.engine.standing.of(key);
        let index = self.engine.open(
            Content::Button {
                align: None,
                press: None,
                hold: None,
                hold_only: false,
                focus_inset: Insets::ZERO,
            },
            Some(key),
        );
        children(self, standing);
        self.engine.close(index);
        self.node()
    }

    // --- Content ---

    /// Text, formatted straight into the frame: a string, a number, or
    /// `format_args!("Clear {n} messages")`, with no buffer in between. It
    /// wraps at word boundaries unless [`lines`](Node::lines) limits it;
    /// its font and color are its parent's unless it sets them. In a node
    /// taller than its lines, they are centered down it.
    #[inline]
    pub fn text(&mut self, text: impl fmt::Display) -> Node<'_, S, kind::Text> {
        self.text_args(format_args!("{text}"))
    }

    /// Text that lives forever, as [`text`](Self::text) sets it, but kept
    /// where it lies rather than copied into the frame: a label, a name
    /// from a table, a page of credits. `text` copies even a
    /// `&'static str`, since it formats what it is given.
    #[inline]
    pub fn text_static(&mut self, text: &'static str) -> Node<'_, S, kind::Text> {
        self.engine.add_static_text(text);
        self.node()
    }

    fn text_args(&mut self, text: fmt::Arguments<'_>) -> Node<'_, S, kind::Text> {
        self.engine.add_text(text);
        self.node()
    }

    /// `mask` in the node's [`color`](Node::color), centered in a node
    /// larger than it; so, too, a bitmap.
    #[inline]
    pub fn mask(&mut self, mask: &'static Mask) -> Node<'_, S, kind::Image> {
        self.engine.add(Content::Mask(mask, None), None);
        self.node()
    }

    /// `bitmap` as it is.
    #[inline]
    pub fn bitmap(&mut self, bitmap: &'static Bitmap) -> Node<'_, S, kind::Image> {
        self.engine.add(Content::Bitmap(bitmap, None), None);
        self.node()
    }

    /// A node the app draws itself: `draw` is given the state as it is when
    /// painted, a painter clipped to the part that needs painting, and the
    /// node's rectangle. The engine paints it again when `revision`
    /// changes, or when [`Gui::invalidate`](crate::Gui::invalidate) names
    /// its [`key`](Node::key). Anything that must match the frame as built
    /// is captured, or covered by `revision`.
    ///
    /// Planned with maps: invalidating one rectangle of it, and telling it
    /// its content moved, so a pan copies what it can and draws only the
    /// strip that came into view.
    #[inline]
    pub fn canvas(
        &mut self,
        revision: u32,
        draw: impl Fn(&S, &mut Painter<'_>, Rect) + Copy + 'static,
    ) -> Node<'_, S, kind::Canvas> {
        match handler::draw(&mut self.engine.bump, draw) {
            Some(draw) => {
                self.engine.add(Content::Canvas { revision, draw }, None);
            }
            None => self.engine.drop_node(),
        }
        self.node()
    }

    // --- Scrolling and lists ---

    /// A view onto `children` that scrolls down to keep focus in view, and
    /// as a finger drags it. What it keeps (its offset) is kept under its
    /// place in the screen.
    #[inline]
    pub fn scroll(&mut self, children: impl FnOnce(&mut Self)) -> Node<'_, S, kind::Scroll> {
        self.scroll_with(ScrollOptions::default(), children)
    }

    /// A [`scroll`](Self::scroll) as `options` say: what a list inside it
    /// needs to know before it chooses its rows.
    #[inline]
    pub fn scroll_with(
        &mut self,
        options: ScrollOptions,
        children: impl FnOnce(&mut Self),
    ) -> Node<'_, S, kind::Scroll> {
        let index = self.engine.open(
            Content::Scroll {
                options,
                step: 0,
                focus_margin: 0,
                short: Align::Start,
                focus_self: None,
            },
            None,
        );
        children(self);
        self.engine.close(index);
        self.node()
    }

    /// `len` rows, top to bottom, in the nearest [`scroll`](Self::scroll)
    /// around it, anywhere in what it holds; in none, on the screen. Only
    /// the rows in or near view are built.
    ///
    /// A list runs down only: in a scroll that runs
    /// [`across`](ScrollOptions::across), it builds no rows and counts as
    /// dropped ([`Stats::dropped`](crate::Stats)).
    ///
    /// The engine adds each row's own node and calls `row` with the row's
    /// index and `key(index)` to fill it: with nothing (a row gone since
    /// `len` was read), one node, or several. An empty row keeps a
    /// [`Fixed`](Extent::Fixed) height, and under
    /// [`Natural`](Extent::Natural) takes no room. A row's node is matched
    /// from frame to frame by `key(i)` within the list, so its motion and
    /// remembered height follow the row, not its index. `key(i)` is also
    /// the focus key of what in row `i` takes focus: when a request names a
    /// key no built row holds, the engine asks `key` of the others, once
    /// per request.
    ///
    /// Rows are chosen from where the list lay in the last frame, and from
    /// the start (or the end, when pinned: [`ScrollOptions::pin_to_end`])
    /// on the first; when the layout shows other rows were needed, the
    /// screen is built again ([`Stats::builds`](crate::Stats)). The focused
    /// row stays built, found by its key where rows come or go before it,
    /// with the rows each side up to the nearest that holds something focus
    /// can take (a few at most), so a turn steps over rows that take none,
    /// such as a label, as though every row were built.
    pub fn list(
        &mut self,
        len: usize,
        extent: Extent,
        key: impl Fn(usize) -> FocusKey,
        mut row: impl FnMut(&mut Self, usize, FocusKey),
    ) -> Node<'_, S, kind::List> {
        let key: &dyn Fn(usize) -> FocusKey = &key;
        let row: &mut dyn FnMut(&mut Self, usize, FocusKey) = &mut row;
        self.list_dyn(len, extent, key, row)
    }

    fn list_dyn(
        &mut self,
        len: usize,
        extent: Extent,
        key: &dyn Fn(usize) -> FocusKey,
        row: &mut dyn FnMut(&mut Self, usize, FocusKey),
    ) -> Node<'_, S, kind::List> {
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        let index = self.engine.open(
            Content::List {
                extent,
                gap: 0,
                len,
                run: (0, 0),
                row_motion: None,
            },
            None,
        );
        self.engine.set_sizing(Axis::X, Sizing::GROW);
        let rows = self
            .engine
            .choose_rows(index, len, extent, &|i| key(i as usize));
        for i in rows.iter() {
            let row_key = key(i as usize);
            let row_index = self.engine.open(
                Content::Row {
                    index: i,
                    key: row_key,
                },
                None,
            );
            self.engine.size_row(row_index, extent);
            row(self, i as usize, row_key);
            self.engine.close(row_index);
        }
        self.engine.close(index);
        self.node()
    }

    // --- Editing ---

    /// A text field under `key`, showing `buffer`, which `edit` reaches in
    /// the state to change it: `edit` is called once for each key the
    /// field takes, and where it gives `None` the key goes on to the
    /// field's parents. Focused and not being edited, it starts editing on
    /// Enter, a press, or a printable key, which it then takes. Being
    /// edited, Backspace in an empty field ends the editing, and Enter
    /// does what [`on_submit`](Node::on_submit) says, or goes on to its
    /// parents where it has none. Whether it is being edited, and where its
    /// caret is, the engine keeps; editing ends when focus leaves it.
    ///
    /// Its look (fill, border, radius, padding) is set as any node's is,
    /// from its [`interaction`](Ui::interaction) read before it is added.
    pub fn text_field<T: EditText + 'static, F>(
        &mut self,
        key: FocusKey,
        buffer: &EditBuffer<T>,
        edit: F,
    ) -> Node<'_, S, kind::Field>
    where
        F: Fn(&mut S) -> Option<&mut EditBuffer<T>> + Copy + 'static,
    {
        let text = self.engine.copy_str(buffer.text());
        match self.engine.bump.put(edit) {
            Some(lens) => {
                self.engine.add(
                    Content::Field(Field {
                        text,
                        cursor: buffer.cursor(),
                        ops: &Ops::<S, T, F>::OPS,
                        lens: lens.cast(),
                        max_lines: 1,
                        placeholder: None,
                        placeholder_inset: 0,
                        caret: None,
                        scroll_bar: None,
                        caret_width: field::CARET as u8,
                        align: TextAlign::Left,
                        submit: None,
                        active: None,
                    }),
                    Some(key),
                );
            }
            None => self.engine.drop_node(),
        }
        self.node()
    }

    // --- Layers ---

    /// A column of `children` floating over the screen: placed on the whole
    /// screen at its [`align`](Node::align), inset by its margin, taking no
    /// room where it is built. Later ones float over earlier ones. Its
    /// children are centered across it, as a column's are.
    ///
    /// Keys from inside it go to its own handlers and then on to where it
    /// was built, unless it is [`modal`](Node::modal).
    #[inline]
    pub fn floating(&mut self, children: impl FnOnce(&mut Self)) -> Node<'_, S, kind::Floating> {
        let index = self.engine.open(
            Content::Floating {
                gap: 0,
                cross: None,
                modal: false,
                fade: None,
                pass_through: false,
            },
            None,
        );
        children(self);
        self.engine.close(index);
        self.node()
    }

    // --- Reading ---

    /// How the node under `key` stands: as focus was when this frame began,
    /// or as a request settled since makes it.
    #[must_use]
    pub fn interaction(&self, key: FocusKey) -> Interaction {
        self.engine.standing.of(key)
    }
}

/// What a [`Node`] is, which says what it can be told.
pub mod kind {
    /// A row, column: children along an axis.
    #[derive(Debug)]
    pub enum Linear {}
    /// Children over one another.
    #[derive(Debug)]
    pub enum Stack {}
    /// A stack that takes focus and acts when pressed.
    #[derive(Debug)]
    pub enum Button {}
    /// A box, circle, or spacer: no children.
    #[derive(Debug)]
    pub enum Shape {}
    #[derive(Debug)]
    pub enum Text {}
    /// A mask or bitmap.
    #[derive(Debug)]
    pub enum Image {}
    /// A node the app draws.
    #[derive(Debug)]
    pub enum Canvas {}
    #[derive(Debug)]
    pub enum Scroll {}
    #[derive(Debug)]
    pub enum List {}
    /// A text field.
    #[derive(Debug)]
    pub enum Field {}
    /// A floating layer.
    #[derive(Debug)]
    pub enum Floating {}
}

/// The node just added, of kind `K`: its methods set what it is and does,
/// and return it to set more.
pub struct Node<'a, S, K> {
    ui: &'a mut Ui<S>,
    _kind: PhantomData<fn() -> K>,
}

impl<S, K> Node<'_, S, K> {
    /// Changes the node through `f`, if it could be had.
    #[inline]
    fn with(self, f: fn(&mut Built, u32), value: u32) -> Self {
        self.ui.engine.set(f, value);
        self
    }

    #[inline]
    fn engine(&mut self) -> &mut Engine {
        &mut self.ui.engine
    }
}

/// What every kind can be told.
impl<S, K> Node<'_, S, K> {
    /// `then` applied where `condition` holds, and nothing where it does
    /// not: `.when(focused, |n| n.fill(FOCUS))`.
    #[inline]
    pub fn when(self, condition: bool, then: impl FnOnce(Self) -> Self) -> Self {
        if condition { then(self) } else { self }
    }

    // --- Identity ---

    /// Identifies the node, in place of its place in the screen, for focus
    /// and for animation: a node that moves between parents keeps its
    /// motion. What a scroll keeps stays under its place.
    #[inline]
    pub fn key(mut self, key: FocusKey) -> Self {
        self.engine().set_key(key);
        self
    }

    /// How the node stands, as [`Ui::interaction`] tells it for its key;
    /// the default for a node with none.
    #[must_use]
    pub fn interaction(&self) -> Interaction {
        self.ui.engine.target_interaction()
    }

    // --- Size and place ---

    /// How wide it is: a length is fixed, or [`Sizing::FIT`] (the default)
    /// or [`Sizing::GROW`].
    #[inline]
    pub fn width(mut self, width: impl Into<Sizing>) -> Self {
        self.engine().set_sizing(Axis::X, width.into());
        self
    }

    /// How tall it is, as [`width`](Self::width).
    #[inline]
    pub fn height(mut self, height: impl Into<Sizing>) -> Self {
        self.engine().set_sizing(Axis::Y, height.into());
        self
    }

    /// A fixed width and height.
    #[inline]
    pub fn size(self, width: u32, height: u32) -> Self {
        self.width(width).height(height)
    }

    /// Grows to as wide as its parent has room for.
    #[inline]
    pub fn fill_width(self) -> Self {
        self.width(Sizing::GROW)
    }

    /// Grows to as tall as its parent has room for.
    #[inline]
    pub fn fill_height(self) -> Self {
        self.height(Sizing::GROW)
    }

    /// Between its edge and its content, on each side.
    #[inline]
    pub fn padding(mut self, padding: Insets) -> Self {
        self.engine().set_insets(false, padding);
        self
    }

    /// Padding on the left, leaving the other sides as they are; and so on
    /// for each side.
    #[inline]
    pub fn pad_left(self, n: u32) -> Self {
        self.with(|node, n| node.padding.left = n, n)
    }

    #[inline]
    pub fn pad_right(self, n: u32) -> Self {
        self.with(|node, n| node.padding.right = n, n)
    }

    #[inline]
    pub fn pad_top(self, n: u32) -> Self {
        self.with(|node, n| node.padding.top = n, n)
    }

    #[inline]
    pub fn pad_bottom(self, n: u32) -> Self {
        self.with(|node, n| node.padding.bottom = n, n)
    }

    /// Padding on the left and right.
    #[inline]
    pub fn pad_x(self, n: u32) -> Self {
        self.pad_left(n).pad_right(n)
    }

    /// Padding above and below.
    #[inline]
    pub fn pad_y(self, n: u32) -> Self {
        self.pad_top(n).pad_bottom(n)
    }

    /// Room around its edge, outside its fill and border, that it takes
    /// from its parent.
    #[inline]
    pub fn margin(mut self, margin: Insets) -> Self {
        self.engine().set_insets(true, margin);
        self
    }

    /// Margin on the left, leaving the other sides as they are; and so on
    /// for each side.
    #[inline]
    pub fn margin_left(self, n: u32) -> Self {
        self.with(|node, n| node.margin.left = n, n)
    }

    #[inline]
    pub fn margin_right(self, n: u32) -> Self {
        self.with(|node, n| node.margin.right = n, n)
    }

    #[inline]
    pub fn margin_top(self, n: u32) -> Self {
        self.with(|node, n| node.margin.top = n, n)
    }

    #[inline]
    pub fn margin_bottom(self, n: u32) -> Self {
        self.with(|node, n| node.margin.bottom = n, n)
    }

    /// Margin on the left and right.
    #[inline]
    pub fn margin_x(self, n: u32) -> Self {
        self.margin_left(n).margin_right(n)
    }

    /// Margin above and below.
    #[inline]
    pub fn margin_y(self, n: u32) -> Self {
        self.margin_top(n).margin_bottom(n)
    }

    /// Where it sits in the room its parent gives it beyond its own size:
    /// across a row or column, and anywhere in a stack or on the screen.
    #[inline]
    pub fn align(mut self, alignment: Alignment) -> Self {
        self.engine().set_align(alignment);
        self
    }

    /// Moved by `by` as it is drawn, after layout: nothing else moves. A
    /// touch finds it where it is drawn; a drag on it is told in its place
    /// before the move, so a row that follows the finger does not move the
    /// ground under it.
    #[inline]
    pub fn offset(mut self, by: Point) -> Self {
        self.engine().set_offset(by);
        self
    }

    // --- Look ---

    /// Filled in `color`, within its corners.
    #[inline]
    pub fn fill(self, color: Rgb565) -> Self {
        self.with(
            |node, c| node.look.fill = Some(crate::engine::color(c)),
            crate::engine::raw(color),
        )
    }

    /// Its corners' radii, for its fill and border; its
    /// [`clip`](Self::clip) is rectangular.
    #[inline]
    pub fn radius(mut self, corners: impl Into<Corners>) -> Self {
        self.engine().set_corners(corners.into());
        self
    }

    /// A line `width` wide inside its edge.
    #[inline]
    pub fn border(mut self, width: u32, color: Rgb565) -> Self {
        self.engine().set_border(width, color);
        self
    }

    /// A line `width` wide outside its edge, `gap` away from it, its
    /// corners rounded to follow: a focus ring.
    #[inline]
    pub fn outline(mut self, width: u32, gap: u32, color: Rgb565) -> Self {
        self.engine().set_outline(width, gap, color);
        self
    }

    #[inline]
    pub fn shadow(mut self, shadow: Shadow) -> Self {
        self.engine().set_shadow(shadow);
        self
    }

    /// Drawn with this much of it showing, 0 (none) to 255 (all), with its
    /// children.
    #[inline]
    pub fn opacity(self, opacity: u8) -> Self {
        self.with(|node, o| node.look.opacity = o as u8, u32::from(opacity))
    }

    /// Children are drawn only within it.
    #[inline]
    pub fn clip(self) -> Self {
        self.with(|node, _| node.flags.set(Flags::CLIP, true), 0)
    }

    /// The font its text is set in, its own and its descendants'. Text
    /// nothing sets one for is in [`Config::font`](crate::Config::font).
    #[inline]
    pub fn font(mut self, font: &'static dyn Font, size: u32) -> Self {
        self.engine().set_font(font, size);
        self
    }

    /// The color of its text and masks, its own and its descendants'.
    #[inline]
    pub fn color(self, color: Rgb565) -> Self {
        self.with(
            |node, c| node.color = Some(crate::engine::color(c)),
            crate::engine::raw(color),
        )
    }

    // --- Motion ---

    /// It and its descendants move to new places, sizes, colors, and
    /// opacities over `animation`, rather than at once. Nodes are matched
    /// from frame to frame by key, and by place where they have none: give
    /// keys to what can change places. A node that appears or goes, and a
    /// fill or border that appears or goes, change at once.
    #[inline]
    pub fn animation(mut self, animation: Animation) -> Self {
        self.engine().set_animation(Some(Motion::from(animation)));
        self
    }

    /// Within an animated node, it and its descendants change at once.
    #[inline]
    pub fn no_animation(self) -> Self {
        self.with(|node, _| node.flags.set(Flags::STILL, true), 0)
    }

    /// Animated, it moves with its parent at once, wherever the parent
    /// goes, and animates only what changes within it: a control's look,
    /// in a row that may move. Without it, an animated node whose parent
    /// is not animated moves on the screen, so a node given a key moves
    /// smoothly from one parent to another.
    #[inline]
    pub fn geometry_group(self) -> Self {
        self.with(|node, _| node.flags.set(Flags::GROUP, true), 0)
    }

    // --- Focus and input ---

    /// It takes focus under `key`, though pressing it does nothing: a map
    /// that takes the wheel.
    #[inline]
    pub fn focusable(mut self, key: FocusKey) -> Self {
        self.engine().set_focusable(key);
        self
    }

    /// What kind of control it is, which says which inputs reach it: a
    /// [`Role::Pointer`] is for touch alone. Nodes that take focus are
    /// [`Role::Button`] unless they say otherwise.
    #[inline]
    pub fn role(mut self, role: Role) -> Self {
        self.engine().set_role(role);
        self
    }

    /// A key that reaches it, from the focused node or one inside it, is
    /// given to `handle` before its parent sees it.
    #[inline]
    pub fn on_key(mut self, handle: impl Fn(&mut S, Key) -> KeyResponse + Copy + 'static) -> Self {
        let handler = handler::on_key(&mut self.engine().bump, handle);
        self.engine().set_on_key(handler);
        self
    }

    /// Going back reaches it, as a key does: Backspace that nothing in it
    /// took (a field being edited takes it), and a touch outside it when it
    /// is a [`modal`](Node::modal) floating. `act` does it, and what it
    /// returns is dropped.
    #[inline]
    pub fn on_back<R>(mut self, act: impl Fn(&mut S) -> R + Copy + 'static) -> Self {
        let handler = handler::act(&mut self.engine().bump, act);
        self.engine().set_on_back(handler);
        self
    }

    /// A turn of the wheel or trackball reaches it, while focus is in it,
    /// before focus moves: a map zooms, a level steps.
    #[inline]
    pub fn on_turn(
        mut self,
        handle: impl Fn(&mut S, Move) -> KeyResponse + Copy + 'static,
    ) -> Self {
        let handler = handler::on_turn(&mut self.engine().bump, handle);
        self.engine().set_on_turn(handler);
        self
    }

    /// A finger dragging it along `drags`' axes is told to `handle`, which
    /// returns whether that changed anything: the screen is built again
    /// only then, and the rest of the drag is told so
    /// ([`Drag::changed`]). A scroll view it is in takes drags along its
    /// own axis, so a row of a list that scrolls down can take drags
    /// across. `DragAxes::X.with_taps()` takes taps as well
    /// ([`Drags::taps`]).
    #[inline]
    pub fn on_drag(
        mut self,
        drags: impl Into<Drags>,
        handle: impl Fn(&mut S, &Drag) -> bool + Copy + 'static,
    ) -> Self {
        let handler = handler::on_drag(&mut self.engine().bump, handle);
        self.engine().set_on_drag(drags.into(), handler);
        self
    }

    /// Focus moving out of it in a direction stops at its edge
    /// ([`Boundary::Stop`]) or wraps around ([`Boundary::Wrap`]).
    #[inline]
    pub fn focus_scope(mut self, boundary: Boundary) -> Self {
        self.engine().set_scope(boundary);
        self
    }
}

impl<S> Node<'_, S, kind::Linear> {
    /// Between each child and the next.
    #[inline]
    pub fn gap(self, gap: u32) -> Self {
        self.with(
            |node, g| {
                if let Content::Linear { gap, .. } = &mut node.content {
                    *gap = g;
                }
            },
            gap,
        )
    }

    /// Where its children sit across its axis, unless they say otherwise:
    /// [`Align::Center`] by default. Along it, they are packed from the
    /// start; a [`spacer`](Ui::spacer)
    /// pushes what follows it to the end.
    #[inline]
    pub fn align_children(mut self, align: Align) -> Self {
        self.engine()
            .set_align_children(Alignment::new(align, align));
        self
    }
}

impl<S> Node<'_, S, kind::Stack> {
    /// Where its children sit, unless they say otherwise:
    /// [`Alignment::CENTER`] by default.
    #[inline]
    pub fn align_children(mut self, alignment: Alignment) -> Self {
        self.engine().set_align_children(alignment);
        self
    }

    /// As all a list's row holds, the top `inset` of it is room above what
    /// it shows (its padding, say, kept for something hung over it): room
    /// that opens or closes there moves what the row shows, which eases
    /// there with the list's [`row_motion`](Node::row_motion), as a row
    /// above it changing height would. Elsewhere it does nothing.
    #[inline]
    pub fn row_inset(self, inset: u32) -> Self {
        self.with(
            |node, n| {
                if let Content::Stack { row_inset, .. } = &mut node.content {
                    *row_inset = n;
                }
            },
            inset,
        )
    }

    /// Fades in from nothing over `animation` each time `value` differs
    /// from what the last frame built it with, starting again from nothing
    /// on a change mid-fade; what it holds fades with it. The first frame
    /// that builds it shows it at once, and so does one that builds it
    /// again after a frame without it. Children it gains or loses with no
    /// change of `value` come and go at once.
    ///
    /// Built empty, it keeps its value, so content that appears where there
    /// was none (a value of 0 becoming 1) fades in.
    #[inline]
    pub fn fade_on_change(mut self, value: u32, animation: Animation) -> Self {
        self.engine()
            .set_fade_on_change(value, Motion::from(animation));
        self
    }
}

impl<S> Node<'_, S, kind::Button> {
    /// Where its children sit, unless they say otherwise:
    /// [`Alignment::CENTER`] by default.
    #[inline]
    pub fn align_children(mut self, alignment: Alignment) -> Self {
        self.engine().set_align_children(alignment);
        self
    }

    /// Pressing it does `act`, and what `act` returns is dropped, so
    /// `State::back` is passed as it is. A tap presses it as the finger
    /// lifts; a finger held on it presses it once, at the hold time, and
    /// its lifting then does nothing. A drag that a node in it takes
    /// cancels the press.
    #[inline]
    pub fn on_press<R>(mut self, act: impl Fn(&mut S) -> R + Copy + 'static) -> Self {
        let handler = handler::act(&mut self.engine().bump, act);
        self.engine().set_on_press(handler);
        self
    }

    /// A finger held on it does `act` in place of pressing it, after
    /// focusing it, and its lifting then does nothing; a tap still presses
    /// it. What `act` returns is dropped. Touch alone: Enter and the wheel
    /// still press it. A chat's row, which a tap opens and a hold opens
    /// choices for.
    ///
    /// With [`hold_to_press`](Self::hold_to_press) as well, a tap only
    /// focuses it, and a hold does `act`.
    #[inline]
    pub fn on_touch_hold<R>(mut self, act: impl Fn(&mut S) -> R + Copy + 'static) -> Self {
        let handler = handler::act(&mut self.engine().bump, act);
        self.engine().set_on_touch_hold(handler);
        self
    }

    /// A tap only focuses it; only a held finger presses it (or does what
    /// [`on_touch_hold`](Self::on_touch_hold) says). A message, which a tap
    /// selects to read and a hold opens.
    #[inline]
    pub fn hold_to_press(self) -> Self {
        self.with(
            |node, _| {
                if let Content::Button { hold_only, .. } = &mut node.content {
                    *hold_only = true;
                }
            },
            0,
        )
    }

    /// Focus keeps its box less `inset` in view, and its scroll steps
    /// through that: a button whose padding keeps room for a ring drawn
    /// past what focus should reveal. Its layout, drawing and touch are its
    /// whole box still.
    #[inline]
    pub fn focus_inset(mut self, inset: Insets) -> Self {
        self.engine().set_focus_inset(inset);
        self
    }
}

impl<S> Node<'_, S, kind::Image> {
    /// Only the image's `width` columns from `left` count as its width:
    /// they are centered in the node, and its columns either side, faint
    /// or blank, spill over the node's neighbors. For icons packed by what
    /// they ink rather than by their cells.
    #[inline]
    pub fn ink(self, left: u32, width: u32) -> Self {
        let half = |v: u32| u32::from(u16::try_from(v).unwrap_or(u16::MAX));
        self.with(
            |node, packed| {
                let ink = Some(Ink {
                    left: (packed >> 16) as u16,
                    width: packed as u16,
                });
                match &mut node.content {
                    Content::Mask(_, i) | Content::Bitmap(_, i) => *i = ink,
                    _ => {}
                }
            },
            half(left) << 16 | half(width),
        )
    }
}

impl<S> Node<'_, S, kind::Text> {
    /// At most `lines` lines, the last cut short with an ellipsis. One line
    /// never wraps.
    #[inline]
    pub fn lines(self, lines: u16) -> Self {
        self.with(
            |node, n| {
                if let Content::Text { lines, .. } = &mut node.content {
                    *lines = Some(n as u16);
                }
            },
            u32::from(lines),
        )
    }

    /// Where each line sits across the node.
    #[inline]
    pub fn text_align(self, align: TextAlign) -> Self {
        self.with(
            |node, a| {
                if let Content::Text { align, .. } = &mut node.content {
                    *align = match a {
                        0 => TextAlign::Left,
                        1 => TextAlign::Center,
                        _ => TextAlign::Right,
                    };
                }
            },
            align as u32,
        )
    }

    /// Wraps between any two clusters rather than at word boundaries: an
    /// address, which has no words.
    #[inline]
    pub fn wrap_anywhere(self) -> Self {
        self.with(
            |node, _| {
                if let Content::Text { anywhere, .. } = &mut node.content {
                    *anywhere = true;
                }
            },
            0,
        )
    }

    /// Never cut short to make room: a sibling that can be gives way first.
    /// A name beside what is said about it.
    #[inline]
    pub fn no_shrink(self) -> Self {
        self.with(
            |node, _| {
                if let Content::Text { no_shrink, .. } = &mut node.content {
                    *no_shrink = true;
                }
            },
            0,
        )
    }
}

impl<S> Node<'_, S, kind::Scroll> {
    /// How far a step of the wheel or an arrow moves it, where nothing in
    /// it takes focus.
    #[inline]
    pub fn step(self, step: u32) -> Self {
        self.with(
            |node, s| {
                if let Content::Scroll { step, .. } = &mut node.content {
                    *step = s;
                }
            },
            step,
        )
    }

    /// How much past the focused node it keeps in view.
    #[inline]
    pub fn focus_margin(self, margin: u32) -> Self {
        self.with(
            |node, m| {
                if let Content::Scroll { focus_margin, .. } = &mut node.content {
                    *focus_margin = m;
                }
            },
            margin,
        )
    }

    /// Where content shorter than the view sits in it.
    #[inline]
    pub fn short_content(self, align: Align) -> Self {
        self.with(
            |node, a| {
                if let Content::Scroll { short, .. } = &mut node.content {
                    *short = match a {
                        0 => Align::Start,
                        1 => Align::Center,
                        _ => Align::End,
                    };
                }
            },
            align as u32,
        )
    }

    /// Takes focus under `key` itself while nothing in it can, so turning
    /// scrolls it. What it keeps stays under its place. A scroll given a
    /// [`key`](Self::key) of its own keeps that, and this does nothing.
    #[inline]
    pub fn focus_self(self, key: FocusKey) -> Self {
        self.with(
            |node, k| {
                if let Content::Scroll { focus_self, .. } = &mut node.content {
                    *focus_self = Some(FocusKey(k));
                }
            },
            key.0,
        )
    }
}

impl<S> Node<'_, S, kind::List> {
    /// A gap between each row and the next.
    #[inline]
    pub fn gap(self, gap: u32) -> Self {
        self.with(
            |node, g| {
                if let Content::List { gap, .. } = &mut node.content {
                    *gap = g;
                }
            },
            gap,
        )
    }

    /// Where a row it drew changes height, the rows that moved for it ease
    /// to their places over `animation` from where they were drawn: those
    /// before it under a list shown to
    /// its end, whose last row stays put, else those after it. The row
    /// itself stays at that edge, and what it shows moves only with room
    /// opening at its top ([`row_inset`](Node::row_inset)). Scrolling,
    /// gliding, rows measured for the first time, and rows built anew
    /// move at once. Only for rows of [`Natural`](Extent::Natural)
    /// height.
    #[inline]
    pub fn row_motion(mut self, animation: Animation) -> Self {
        self.engine().set_row_motion(Motion::from(animation));
        self
    }
}

impl<S> Node<'_, S, kind::Field> {
    /// At most `lines` lines tall; longer text scrolls within it.
    #[inline]
    pub fn max_lines(self, lines: u16) -> Self {
        self.with(
            |node, n| {
                if let Content::Field(field) = &mut node.content {
                    field.max_lines = (n as u16).clamp(1, field::MAX_LINES);
                }
            },
            u32::from(lines),
        )
    }

    /// Shown in `color`, in place of the text, while it is empty and not
    /// being edited.
    #[inline]
    pub fn placeholder(mut self, text: impl fmt::Display, color: Rgb565) -> Self {
        self.engine().set_placeholder(format_args!("{text}"), color);
        self
    }

    /// The [`placeholder`](Self::placeholder), always drawn from the left
    /// edge of the text's area whatever the text's alignment, starts
    /// `inset` pixels in from that edge, at most 255; 0 unless set.
    #[inline]
    pub fn placeholder_inset(self, inset: u32) -> Self {
        self.with(
            |node, i| {
                if let Content::Field(field) = &mut node.content {
                    field.placeholder_inset = i.min(u32::from(u8::MAX)) as u8;
                }
            },
            inset,
        )
    }

    /// The scroll bar, shown once the text outgrows
    /// [`max_lines`](Self::max_lines), in `track` with its thumb in
    /// `thumb`. Unless set, the track takes the border's color (else the
    /// text's) and the thumb the text's.
    #[inline]
    pub fn scroll_bar(self, track: Rgb565, thumb: Rgb565) -> Self {
        self.with(
            |node, colors| {
                if let Content::Field(field) = &mut node.content {
                    field.scroll_bar = Some((
                        crate::engine::color(colors >> 16),
                        crate::engine::color(colors & 0xffff),
                    ));
                }
            },
            crate::engine::raw(track) << 16 | crate::engine::raw(thumb),
        )
    }

    /// The caret's color.
    #[inline]
    pub fn caret(self, color: Rgb565) -> Self {
        self.with(
            |node, c| {
                if let Content::Field(field) = &mut node.content {
                    field.caret = Some(crate::engine::color(c));
                }
            },
            crate::engine::raw(color),
        )
    }

    /// The caret `width` pixels wide, at most 16; 2 unless set.
    #[inline]
    pub fn caret_width(self, width: u32) -> Self {
        self.with(
            |node, w| {
                if let Content::Field(field) = &mut node.content {
                    field.caret_width = w.clamp(1, field::MAX_CARET) as u8;
                }
            },
            width,
        )
    }

    /// Where each line, with the caret's room after it, sits across the
    /// field: a one-line field aligned [`Right`](TextAlign::Right) keeps
    /// its text against its end as it grows, and a tap is taken from where
    /// the text starts. Moving up and down lines keeps the caret's place
    /// along the line, not across the field. [`Left`](TextAlign::Left)
    /// unless set.
    #[inline]
    pub fn text_align(self, align: TextAlign) -> Self {
        self.with(
            |node, a| {
                if let Content::Field(field) = &mut node.content {
                    field.align = match a {
                        0 => TextAlign::Left,
                        1 => TextAlign::Center,
                        _ => TextAlign::Right,
                    };
                }
            },
            align as u32,
        )
    }

    /// Enter, while it is being edited, does `act`, and editing ends.
    #[inline]
    pub fn on_submit<R>(mut self, act: impl Fn(&mut S) -> R + Copy + 'static) -> Self {
        let handler = handler::act(&mut self.engine().bump, act);
        self.engine().set_on_submit(handler);
        self
    }

    /// Told when editing starts (`true`) and ends (`false`).
    #[inline]
    pub fn on_active(mut self, act: impl Fn(&mut S, bool) + Copy + 'static) -> Self {
        let handler = handler::on_flag(&mut self.engine().bump, act);
        self.engine().set_on_active(handler);
        self
    }
}

impl<S> Node<'_, S, kind::Floating> {
    /// Between each child and the next.
    #[inline]
    pub fn gap(self, gap: u32) -> Self {
        self.with(
            |node, g| {
                if let Content::Floating { gap, .. } = &mut node.content {
                    *gap = g;
                }
            },
            gap,
        )
    }

    /// Where its children sit across it: [`Align::Center`] by default.
    #[inline]
    pub fn align_children(mut self, align: Align) -> Self {
        self.engine()
            .set_align_children(Alignment::new(align, align));
        self
    }

    /// Focus is kept within it, keys stop at it, and touches outside it
    /// reach nothing under it but its [`on_back`](Node::on_back). Opening,
    /// it takes focus to where focus is requested, if that is in it, or to
    /// the first thing in it that takes focus. Closing, focus goes where
    /// the state requests it, or with no request to the nearest node that
    /// takes focus: the app, which closed it, says where. Only the topmost
    /// modal floating takes focus.
    #[inline]
    pub fn modal(self) -> Self {
        self.with(
            |node, _| {
                if let Content::Floating { modal, .. } = &mut node.content {
                    *modal = true;
                }
            },
            0,
        )
    }

    /// Touches pass through it, and through all it holds, to what lies
    /// under it, as though it were not there: for a layer that only shows
    /// something (a notice over the screen) and takes no touch.
    #[inline]
    pub fn pass_through(self) -> Self {
        self.with(
            |node, _| {
                if let Content::Floating { pass_through, .. } = &mut node.content {
                    *pass_through = true;
                }
            },
            0,
        )
    }

    /// Fades in over `animation` as it opens, and out over the same as it
    /// closes: once it is no longer built, what it last showed fades over
    /// everything painted since, taking no input, and beneath any floating
    /// layer opened since, which shows over it as it would without it. A
    /// change of screen, or a paint after
    /// [`damage_all`](crate::Gui::damage_all) before what it showed was
    /// read back, cuts that. A layer whose own opacity is none when it goes
    /// (the app faded it out itself) leaves nothing to fade.
    ///
    /// Layers built under one key are one place. One that fades taking the
    /// place of one that does not, or the other way about, cross-fades: the
    /// old one fades out beneath, over the faded one's `animation`, as the
    /// new one fades in over it, or, not faded, shows over it at once. One
    /// faded layer built in another's place is the same layer, and does not
    /// fade again.
    #[inline]
    pub fn fade(mut self, animation: Animation) -> Self {
        self.engine().set_fade(Motion::from(animation));
        self
    }
}
