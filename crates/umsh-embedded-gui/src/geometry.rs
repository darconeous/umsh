//! Points, sizes, rectangles, insets, and alignment.
//!
//! Positions are `i32`, so content can lie above or left of the screen;
//! lengths are `u32`, as the app's metrics and `embedded-graphics` have
//! them.

/// A position, in pixels from the screen's top left.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

impl Point {
    pub const ZERO: Self = Self::new(0, 0);

    #[must_use]
    pub const fn new(x: i32, y: i32) -> Self {
        Self { x, y }
    }
}

impl core::ops::Add for Point {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self::new(self.x + other.x, self.y + other.y)
    }
}

impl core::ops::AddAssign for Point {
    fn add_assign(&mut self, other: Self) {
        self.x += other.x;
        self.y += other.y;
    }
}

impl core::ops::Sub for Point {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        Self::new(self.x - other.x, self.y - other.y)
    }
}

/// A width and height, in pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Size {
    pub width: u32,
    pub height: u32,
}

impl Size {
    pub const ZERO: Self = Self::new(0, 0);

    #[must_use]
    pub const fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }

    /// The length along `axis`.
    #[must_use]
    pub const fn along(self, axis: Axis) -> u32 {
        match axis {
            Axis::X => self.width,
            Axis::Y => self.height,
        }
    }
}

/// A rectangle: its top left, and its size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rect {
    pub origin: Point,
    pub size: Size,
}

impl Rect {
    #[must_use]
    pub const fn new(origin: Point, size: Size) -> Self {
        Self { origin, size }
    }

    /// One past the right edge.
    #[must_use]
    pub const fn right(&self) -> i32 {
        self.origin.x + self.size.width as i32
    }

    /// One past the bottom edge.
    #[must_use]
    pub const fn bottom(&self) -> i32 {
        self.origin.y + self.size.height as i32
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.size.width == 0 || self.size.height == 0
    }

    #[must_use]
    pub const fn contains(&self, point: Point) -> bool {
        point.x >= self.origin.x
            && point.y >= self.origin.y
            && point.x < self.right()
            && point.y < self.bottom()
    }

    /// What lies in both, or `None` where they do not meet.
    #[must_use]
    pub fn intersection(&self, other: &Self) -> Option<Self> {
        let left = self.origin.x.max(other.origin.x);
        let top = self.origin.y.max(other.origin.y);
        let right = self.right().min(other.right());
        let bottom = self.bottom().min(other.bottom());
        (left < right && top < bottom).then(|| Self::from_edges(left, top, right, bottom))
    }

    /// The smallest rectangle holding both. An empty one adds nothing.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        if other.is_empty() {
            return *self;
        }
        if self.is_empty() {
            return *other;
        }
        Self::from_edges(
            self.origin.x.min(other.origin.x),
            self.origin.y.min(other.origin.y),
            self.right().max(other.right()),
            self.bottom().max(other.bottom()),
        )
    }

    /// The rectangle from `left`, `top` to one short of `right`, `bottom`;
    /// empty where they cross.
    #[must_use]
    pub const fn from_edges(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        let width = if right > left {
            right.abs_diff(left)
        } else {
            0
        };
        let height = if bottom > top {
            bottom.abs_diff(top)
        } else {
            0
        };
        Self::new(Point::new(left, top), Size::new(width, height))
    }

    /// Moved by `by`.
    #[must_use]
    pub const fn offset(self, by: Point) -> Self {
        Self::new(
            Point::new(self.origin.x + by.x, self.origin.y + by.y),
            self.size,
        )
    }

    /// Grown outward by `insets` on each side.
    #[must_use]
    pub fn outset(self, insets: Insets) -> Self {
        Self::new(
            Point::new(
                self.origin.x.saturating_sub_unsigned(insets.left),
                self.origin.y.saturating_sub_unsigned(insets.top),
            ),
            Size::new(
                self.size
                    .width
                    .saturating_add(insets.horizontal_saturating()),
                self.size
                    .height
                    .saturating_add(insets.vertical_saturating()),
            ),
        )
    }

    /// Shrunk inward by `insets` on each side, to nothing at the least.
    #[must_use]
    pub fn inset(self, insets: Insets) -> Self {
        let left = insets.left.min(self.size.width);
        let top = insets.top.min(self.size.height);
        Self::new(
            Point::new(
                self.origin.x.saturating_add_unsigned(left),
                self.origin.y.saturating_add_unsigned(top),
            ),
            Size::new(
                self.size
                    .width
                    .saturating_sub(insets.horizontal_saturating()),
                self.size
                    .height
                    .saturating_sub(insets.vertical_saturating()),
            ),
        )
    }
}

/// Room on each side of something: a node's padding or margin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Insets {
    pub left: u32,
    pub right: u32,
    pub top: u32,
    pub bottom: u32,
}

impl Insets {
    pub const ZERO: Self = Self::all(0);

    /// `n` on every side.
    #[must_use]
    pub const fn all(n: u32) -> Self {
        Self {
            left: n,
            right: n,
            top: n,
            bottom: n,
        }
    }

    /// `x` left and right, and `y` above and below.
    #[must_use]
    pub const fn symmetric(x: u32, y: u32) -> Self {
        Self {
            left: x,
            right: x,
            top: y,
            bottom: y,
        }
    }

    /// Left and right together.
    #[must_use]
    pub const fn horizontal(&self) -> u32 {
        self.left + self.right
    }

    /// Top and bottom together.
    #[must_use]
    pub const fn vertical(&self) -> u32 {
        self.top + self.bottom
    }

    pub(crate) const fn horizontal_saturating(&self) -> u32 {
        self.left.saturating_add(self.right)
    }

    pub(crate) const fn vertical_saturating(&self) -> u32 {
        self.top.saturating_add(self.bottom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(x: i32, y: i32, w: u32, h: u32) -> Rect {
        Rect::new(Point::new(x, y), Size::new(w, h))
    }

    #[test]
    fn intersection_and_union() {
        assert_eq!(
            r(0, 0, 10, 10).intersection(&r(5, 5, 10, 10)),
            Some(r(5, 5, 5, 5))
        );
        assert_eq!(r(0, 0, 10, 10).intersection(&r(10, 0, 5, 5)), None);
        assert_eq!(r(-5, 0, 10, 10).union(&r(5, 5, 10, 10)), r(-5, 0, 20, 15));
        assert_eq!(r(3, 3, 0, 0).union(&r(5, 5, 1, 1)), r(5, 5, 1, 1));
    }

    #[test]
    fn insets() {
        let pad = Insets {
            left: 1,
            right: 2,
            top: 3,
            bottom: 4,
        };
        assert_eq!(r(10, 10, 20, 20).inset(pad), r(11, 13, 17, 13));
        assert_eq!(r(10, 10, 2, 2).inset(pad), r(11, 12, 0, 0));
        assert_eq!(r(10, 10, 20, 20).outset(pad), r(9, 7, 23, 27));
    }
}

/// One of the two directions content runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Axis {
    /// Across, left to right.
    X,
    /// Down, top to bottom.
    Y,
}

/// Where along one axis something sits in the room it has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Align {
    /// Left, or top.
    #[default]
    Start,
    Center,
    /// Right, or bottom.
    End,
}

/// Where something sits in the room it has, along both axes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Alignment {
    pub x: Align,
    pub y: Align,
}

impl Alignment {
    pub const TOP_LEFT: Self = Self::new(Align::Start, Align::Start);
    pub const TOP: Self = Self::new(Align::Center, Align::Start);
    pub const TOP_RIGHT: Self = Self::new(Align::End, Align::Start);
    pub const LEFT: Self = Self::new(Align::Start, Align::Center);
    pub const CENTER: Self = Self::new(Align::Center, Align::Center);
    pub const RIGHT: Self = Self::new(Align::End, Align::Center);
    pub const BOTTOM_LEFT: Self = Self::new(Align::Start, Align::End);
    pub const BOTTOM: Self = Self::new(Align::Center, Align::End);
    pub const BOTTOM_RIGHT: Self = Self::new(Align::End, Align::End);

    #[must_use]
    pub const fn new(x: Align, y: Align) -> Self {
        Self { x, y }
    }
}
