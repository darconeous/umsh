// Derived from Buoyant (https://github.com/riley-williams/buoyant),
// Copyright (c) 2024 Riley Williams and Buoyant contributors, MIT OR
// Apache-2.0; see LICENSE-BUOYANT.

//! Breaking text into lines: at the last space that fits ([`WordWrap`]),
//! or anywhere ([`CharacterWrap`]).

mod character_wrap;
mod word_wrap;

pub use character_wrap::CharacterWrap;
pub use word_wrap::WordWrap;

/// One line of wrapped text.
#[derive(Debug, PartialEq, Eq)]
pub struct WrappedLine<'a> {
    /// The line's text, a slice of what was wrapped.
    pub content: &'a str,
    /// Its advance width.
    pub width: u32,
}

/// The width lines are wrapped to.
///
/// The wraps compare a line's width against it as `Exact(width) >
/// available`, so the derived order, `Exact` below `Compact` below
/// `Infinite`, is what keeps the last two from wrapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProposedDimension {
    /// An exactly sized offer
    Exact(u32),
    /// A request for the most compact size a view can manage
    Compact,
    /// An offer of infinite size
    Infinite,
}

impl From<u32> for ProposedDimension {
    fn from(value: u32) -> Self {
        Self::Exact(value)
    }
}
