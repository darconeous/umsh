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
    /// Its drawn width, where precise bounds were asked for.
    pub precise_width: u32,
    /// Where its drawn pixels start, where precise bounds were asked for.
    pub min_x: i32,
    /// Where its drawn pixels end, where precise bounds were asked for.
    pub max_x: i32,
}
