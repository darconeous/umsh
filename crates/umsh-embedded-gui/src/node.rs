//! The nodes a frame is built of, as the engine keeps them.
//!
//! A frame's nodes are one array in build order (preorder): a node's
//! subtree is the nodes after it up to its `end`, so every pass over the
//! tree is a loop, never a recursion.

use core::time::Duration;

use embedded_graphics::pixelcolor::Rgb565;

use crate::animation::{Animation, Curve};
use crate::bump::Str;
use crate::focus::{Boundary, FocusKey, Role};
use crate::geometry::{Align, Alignment, Axis, Insets, Point, Rect};
use crate::handler::{Act, Draw, OnDrag, OnFlag, OnKey, OnTurn};
use crate::image::{Bitmap, Mask};
use crate::input::Drags;
use crate::style::{Corners, Shadow, Sizing};
use crate::text::{Font, TextAlign};
use crate::ui::{Extent, ScrollOptions};

/// No node: a parent of the root, or a handle to a node that could not be
/// had.
pub(crate) const NONE: u32 = u32::MAX;

/// What a node is, and what only its kind has.
#[derive(Clone, Copy)]
pub(crate) enum Content {
    /// The screen: a stack the size of the screen.
    Root,
    /// A row (`X`) or column (`Y`).
    Linear {
        axis: Axis,
        gap: u32,
        cross: Option<Align>,
    },
    Stack {
        align: Option<Alignment>,
        /// As a list's row, the room at its top above what it shows: see
        /// [`Node::row_inset`](crate::Node::row_inset).
        row_inset: u32,
        /// The value it fades in again on a change of, and over what: see
        /// [`Node::fade_on_change`](crate::Node::fade_on_change).
        refade: Option<(u32, Motion)>,
    },
    Button {
        align: Option<Alignment>,
        press: Option<Act>,
        /// What a held finger does in place of the press.
        hold: Option<Act>,
        hold_only: bool,
        /// What focus keeps in view of it is its box less this: see
        /// [`Node::focus_inset`](crate::Node::focus_inset).
        focus_inset: Insets,
    },
    Shape(Shape),
    Text {
        text: Str,
        lines: Option<u16>,
        align: TextAlign,
        anywhere: bool,
        no_shrink: bool,
    },
    Mask(&'static Mask, Option<Ink>),
    Bitmap(&'static Bitmap, Option<Ink>),
    Canvas {
        revision: u32,
        draw: Draw,
    },
    Scroll {
        options: ScrollOptions,
        step: u32,
        focus_margin: u32,
        short: Align,
        focus_self: Option<FocusKey>,
    },
    /// A list: its rows are its children, each a [`Content::Row`].
    List {
        extent: Extent,
        gap: u32,
        len: u32,
        /// The rows it built for what its scroll shows, `(first, end)`:
        /// all but the focused row's, where that lies apart.
        run: (u32, u32),
        /// How its rows ease to where a row that changed height moved them:
        /// see [`Node::row_motion`](crate::Node::row_motion).
        row_motion: Option<Motion>,
    },
    /// One row of a list: a column holding what the row's closure built.
    Row {
        index: u32,
        key: FocusKey,
    },
    Field(Field),
    Floating {
        gap: u32,
        cross: Option<Align>,
        modal: bool,
        fade: Option<Motion>,
        /// Touches pass through it to what lies under it.
        pass_through: bool,
    },
}

/// The columns of an image that count as its width, set by
/// [`Node::ink`](crate::Node::ink): the rest may spill over its
/// neighbors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ink {
    /// The first column that counts.
    pub left: u16,
    /// How many count.
    pub width: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    Rect,
    Circle,
    Spacer,
}

/// A text field: its buffer reached through functions monomorphized for
/// its text type where it was built.
#[derive(Clone, Copy)]
pub(crate) struct Field {
    /// The text and cursor as the build saw them.
    pub text: Str,
    pub cursor: usize,
    pub ops: &'static crate::ui::FieldOps,
    /// The app's lens, stored like a handler.
    pub lens: core::ptr::NonNull<u8>,
    pub max_lines: u16,
    pub placeholder: Option<(Str, Rgb565)>,
    /// How far right of the text's start the placeholder begins.
    pub placeholder_inset: u8,
    pub caret: Option<Rgb565>,
    /// The scroll bar's track and thumb, else the border's and the text's.
    pub scroll_bar: Option<(Rgb565, Rgb565)>,
    /// The caret's width.
    pub caret_width: u8,
    /// Where each line sits across.
    pub align: crate::text::TextAlign,
    pub submit: Option<Act>,
    pub active: Option<OnFlag>,
}

/// An animation, kept `Copy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Motion {
    pub duration: Duration,
    pub curve: Curve,
}

impl From<Animation> for Motion {
    fn from(animation: Animation) -> Self {
        Self {
            duration: animation.duration,
            curve: animation.curve,
        }
    }
}

/// How a node looks, apart from its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Look {
    pub fill: Option<Rgb565>,
    pub corners: Corners,
    pub border: Option<(u32, Rgb565)>,
    /// Width, gap, color.
    pub outline: Option<(u32, u32, Rgb565)>,
    pub shadow: Option<Shadow>,
    pub opacity: u8,
}

impl Look {
    pub(crate) const PLAIN: Self = Self {
        fill: None,
        corners: Corners::NONE,
        border: None,
        outline: None,
        shadow: None,
        opacity: 255,
    };

    pub(crate) const fn is_plain(&self) -> bool {
        self.fill.is_none()
            && self.border.is_none()
            && self.outline.is_none()
            && self.shadow.is_none()
            && self.opacity == 255
    }
}

/// Flags a node carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Flags(u16);

impl Flags {
    pub(crate) const FOCUSABLE: u16 = 1 << 0;
    pub(crate) const CLIP: u16 = 1 << 1;
    /// Changes within it are at once, inside an animated node.
    pub(crate) const STILL: u16 = 1 << 2;
    /// Its key was given by the build, not taken from its place.
    pub(crate) const KEYED: u16 = 1 << 3;
    /// Animated, it moves from its parent's place, animated or not, not
    /// from the screen's: it goes where its parent goes at once.
    pub(crate) const GROUP: u16 = 1 << 4;

    pub(crate) const fn has(self, flag: u16) -> bool {
        self.0 & flag != 0
    }

    pub(crate) fn set(&mut self, flag: u16, on: bool) {
        if on {
            self.0 |= flag;
        } else {
            self.0 &= !flag;
        }
    }
}

/// The handlers a node of any kind can have.
#[derive(Clone, Copy, Default)]
pub(crate) struct Handlers {
    pub key: Option<OnKey>,
    pub back: Option<Act>,
    pub turn: Option<OnTurn>,
    pub drag: Option<(Drags, OnDrag)>,
}

/// A node as built, and as laid out.
#[derive(Clone, Copy)]
pub(crate) struct Node {
    pub content: Content,
    pub parent: u32,
    /// One past its last descendant.
    pub end: u32,
    /// Its place in the screen: its ordinal under its parent hashed with
    /// its parent's place (a list's row: its key, with the list's place).
    /// What a scroll or list keeps is kept under it.
    pub place: u32,
    /// Matches it from frame to frame for focus and animation: its key
    /// where it has one, else its place.
    pub id: u32,
    /// The focus key it is reached by, if any.
    pub key: Option<FocusKey>,
    pub flags: Flags,
    pub role: Role,
    pub scope: Option<Boundary>,
    pub sizing: [Sizing; 2],
    pub padding: Insets,
    pub margin: Insets,
    pub align: Option<Alignment>,
    pub offset: Point,
    pub look: Look,
    pub font: Option<(&'static dyn Font, u32)>,
    pub color: Option<Rgb565>,
    pub animation: Option<Motion>,
    pub handlers: Handlers,

    // Laid out.
    /// Its border box on the screen, before any scroll moves it.
    pub rect: Rect,
}

impl Node {
    pub(crate) fn new(content: Content, parent: u32, place: u32) -> Self {
        Self {
            content,
            parent,
            end: 0,
            place,
            id: place,
            key: None,
            flags: Flags::default(),
            role: Role::Button,
            scope: None,
            sizing: [Sizing::FIT; 2],
            padding: Insets::ZERO,
            margin: Insets::ZERO,
            align: None,
            offset: Point::ZERO,
            look: Look::PLAIN,
            font: None,
            color: None,
            animation: None,
            handlers: Handlers::default(),
            rect: Rect::default(),
        }
    }

    /// Whether it has children of its own kind: a container.
    pub(crate) const fn is_container(&self) -> bool {
        matches!(
            self.content,
            Content::Root
                | Content::Linear { .. }
                | Content::Stack { .. }
                | Content::Button { .. }
                | Content::Scroll { .. }
                | Content::List { .. }
                | Content::Row { .. }
                | Content::Floating { .. }
        )
    }

    /// The axis its children run along, where they run along one.
    pub(crate) fn axis(&self) -> Option<Axis> {
        match self.content {
            Content::Linear { axis, .. } => Some(axis),
            Content::Scroll { options, .. } => Some(if options.across { Axis::X } else { Axis::Y }),
            Content::List { .. } | Content::Floating { .. } | Content::Row { .. } => Some(Axis::Y),
            _ => None,
        }
    }

    pub(crate) const fn is_floating(&self) -> bool {
        matches!(self.content, Content::Floating { .. })
    }
}

/// Mixes `value` into `seed`: identities of nodes from their parents' and
/// their keys or places. FNV-1a over the bytes, then a final avalanche so
/// that nearby inputs land far apart.
pub(crate) const fn mix(seed: u32, value: u32) -> u32 {
    let mut hash = seed ^ 0x811c_9dc5;
    let bytes = value.to_le_bytes();
    let mut i = 0;
    while i < 4 {
        hash ^= bytes[i] as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        i += 1;
    }
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(0x7feb_352d);
    hash ^= hash >> 15;
    hash
}

/// The identity of a node with a key of its own: the same wherever it is
/// built.
pub(crate) const fn keyed_id(key: FocusKey) -> u32 {
    mix(0x6b65_7900, key.0)
}

/// The identity of the `ordinal`th child of the node identified by
/// `parent`.
pub(crate) const fn child_id(parent: u32, ordinal: u32) -> u32 {
    mix(parent, ordinal)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every node the frame arrays hold is this large: a field added to a
    /// node or its content grows them all, so it is raised here on purpose.
    /// On a 64-bit host; a board's are smaller.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn nodes_stay_their_size() {
        assert_eq!(size_of::<Content>(), 112);
        assert_eq!(size_of::<Node>(), 408);
    }
}
