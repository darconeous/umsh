//! How a node is sized, and the parts of its look.

use embedded_graphics::pixelcolor::Rgb565;

use crate::geometry::Point;

/// How a node is sized along one axis.
///
/// Along the axis its parent row or column runs in, the children are
/// offered room in order of flexibility, least first, as Buoyant's stacks
/// do: `Fixed`, then `Fit` by how far below its natural size it can go
/// (text that wraps, down to its widest character), then `Grow`, and
/// spacers last. Each is offered an even share of what is left and takes
/// what its sizing makes of that, so a `Fit` child that can wrap may get
/// less than its natural size beside a `Grow` one;
/// [`no_shrink`](crate::Node::no_shrink) or a `Fixed` size keeps it.
/// Across the axis, a `Grow` node takes the parent's whole breadth. Only
/// text that is limited in lines shrinks below its widest character.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Sizing {
    /// Exactly this.
    Fixed(u32),
    /// As much as the content takes, within `min..=max`.
    Fit { min: u32, max: u32 },
    /// As much as the parent has to give, within `min..=max`.
    Grow { min: u32, max: u32 },
}

impl Sizing {
    /// As much as the content takes. The default.
    pub const FIT: Self = Self::Fit {
        min: 0,
        max: u32::MAX,
    };
    /// As much as the parent has to give.
    pub const GROW: Self = Self::Grow {
        min: 0,
        max: u32::MAX,
    };

    /// The same, at least `min`. `Fixed` is left as it is.
    #[must_use]
    pub const fn at_least(self, min: u32) -> Self {
        match self {
            Self::Fixed(n) => Self::Fixed(n),
            Self::Fit { max, .. } => Self::Fit { min, max },
            Self::Grow { max, .. } => Self::Grow { min, max },
        }
    }

    /// The same, at most `max`. `Fixed` is left as it is.
    #[must_use]
    pub const fn at_most(self, max: u32) -> Self {
        match self {
            Self::Fixed(n) => Self::Fixed(n),
            Self::Fit { min, .. } => Self::Fit { min, max },
            Self::Grow { min, .. } => Self::Grow { min, max },
        }
    }
}

impl Default for Sizing {
    fn default() -> Self {
        Self::FIT
    }
}

/// A length is a fixed size. The only integer conversion, so that a literal
/// such as `.height(1)` needs no suffix: keep it so.
impl From<u32> for Sizing {
    fn from(n: u32) -> Self {
        Self::Fixed(n)
    }
}

/// The radius of each of a shape's corners.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Corners {
    pub top_left: u16,
    pub top_right: u16,
    pub bottom_right: u16,
    pub bottom_left: u16,
}

impl Corners {
    /// Square corners.
    pub const NONE: Self = Self::all(0);

    /// `radius` at every corner, as lengths are given; kept as `u16`, which
    /// holds any radius a screen has room for.
    #[must_use]
    pub const fn all(radius: u32) -> Self {
        let radius = if radius > u16::MAX as u32 {
            u16::MAX
        } else {
            radius as u16
        };
        Self {
            top_left: radius,
            top_right: radius,
            bottom_right: radius,
            bottom_left: radius,
        }
    }
}

/// A radius is the same at every corner. The only integer conversion, so
/// that a literal such as `.radius(8)` needs no suffix: keep it so.
impl From<u32> for Corners {
    fn from(radius: u32) -> Self {
        Self::all(radius)
    }
}

/// A shadow: the node's shape, filled in `color` and drawn under it,
/// moved by `offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Shadow {
    pub offset: Point,
    pub color: Rgb565,
}
