//! Keys and what a node makes of them, turns of the wheel, touches, and
//! the drags a node is told of.
//!
//! Keys are Buoyant's [`Key`](crate::Key), shared while both engines are
//! linked.

use crate::geometry::{Point, Size};

/// What a node's key handler ([`Node::on_key`](crate::Node::on_key)) made
/// of a key, or its turn handler of a turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[must_use = "a key or move nothing took is the app's to act on"]
pub enum KeyResponse {
    /// Not for it: the key goes on to its parent.
    Ignored,
    /// Done with: the key goes no further.
    Handled,
    /// Taken as a press of the node whose handler said so: what it does
    /// when pressed ([`Node::on_press`](crate::Node::on_press)) is done, or
    /// nothing, if it is not a button. A switch takes the arrow toward its
    /// other side this way.
    Press,
    /// Focus was requested elsewhere: the screen settles, built again, and
    /// if focus went where it was asked, the key or turn is given once
    /// more, to what then has focus, and what that gives back is the answer;
    /// otherwise the answer is `Ignored`. Typing while reading goes on to
    /// the composer, and starts editing it.
    Redirect,
}

/// `true` is [`Handled`](KeyResponse::Handled), `false`
/// [`Ignored`](KeyResponse::Ignored): `KeyResponse::from(s.drop_reply())`.
impl From<bool> for KeyResponse {
    fn from(handled: bool) -> Self {
        if handled {
            Self::Handled
        } else {
            Self::Ignored
        }
    }
}

/// A turn of the wheel or trackball, or a move of focus the app asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Move {
    /// The next focusable node, in the order they were built.
    Next,
    /// The previous one.
    Previous,
    /// Toward a direction, by the screen's structure: on along the nearest
    /// row or column running that way, into the next of its children, and
    /// within that child to the node nearest across from the one left. A
    /// scroll view scrolls first while what is focused runs past its edge.
    /// It never wraps.
    Up,
    Down,
    Left,
    Right,
}

/// Where a touch or a drag is in its course.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Phase {
    Began,
    Moved,
    Ended,
    /// Taken away: by a scroll that claimed the drag, or by the node going
    /// away. Nothing it did should stand.
    Canceled,
}

/// A finger on the screen, as a board reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Touch {
    /// Which finger, where the panel tells them apart; 0 otherwise.
    pub id: u8,
    pub phase: Phase,
    /// In the screen's coordinates.
    pub at: Point,
}

impl Touch {
    #[must_use]
    pub const fn new(id: u8, phase: Phase, at: Point) -> Self {
        Self { id, phase, at }
    }
}

/// Which ways a node takes drags ([`Node::on_drag`](crate::Node::on_drag)).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DragAxes {
    /// Across: a row swiped aside.
    X,
    /// Down.
    Y,
    /// Any way: a map panned.
    Both,
}

impl DragAxes {
    /// Drags along these axes, and taps too: see [`Drags::taps`].
    #[must_use]
    pub const fn with_taps(self) -> Drags {
        Drags {
            axes: self,
            taps: true,
        }
    }
}

/// Which drags a node takes ([`Node::on_drag`](crate::Node::on_drag)): a
/// [`DragAxes`] alone takes no taps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Drags {
    /// The ways a finger moving drags it.
    pub axes: DragAxes,
    /// A finger that goes down on it is its own, short of a drag, as well:
    /// a button it lies in is never pressed or held by that finger, and
    /// nothing is tapped. Lifted before it moves far enough to drag the
    /// node, or to scroll what it is in, the finger is told to the node as
    /// one drag that [`Ended`](Phase::Ended) where it lifted, with no
    /// [`Began`](Phase::Began) before it: a level's step tapped sets it.
    pub taps: bool,
}

impl From<DragAxes> for Drags {
    fn from(axes: DragAxes) -> Self {
        Self { axes, taps: false }
    }
}

/// A drag a node takes, in the node's own coordinates as laid out: its top
/// left is the origin, whatever [`offset`](crate::Node::offset) moves it
/// by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Drag {
    pub phase: Phase,
    /// Where the finger went down.
    pub start: Point,
    /// Where it is now.
    pub at: Point,
    /// How fast it is moving, in pixels a second, as it lifts.
    pub velocity: Point,
    /// The node's size, as laid out.
    pub size: Size,
    /// Whether the handler said it changed something
    /// ([`Node::on_drag`](crate::Node::on_drag)) for an earlier part of
    /// this finger's drag: what follows a change through once, as it ends,
    /// asks this.
    pub changed: bool,
}

impl Drag {
    /// How far the finger has moved since it went down.
    #[must_use]
    pub fn moved(&self) -> Point {
        self.at - self.start
    }
}
