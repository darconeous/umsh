// Derived from Buoyant (https://github.com/riley-williams/buoyant),
// Copyright (c) 2024 Riley Williams and Buoyant contributors, MIT OR
// Apache-2.0; see LICENSE-BUOYANT.

//! The keys a screen is given.

/// A key press event.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// A character key.
    Character(char),
    /// Text entered at once, such as an emoji chosen from a picker.
    ///
    /// A text field inserts it whole, or not at all when it does not fit.
    Text(&'static str),
    /// The up arrow key.
    UpArrow,
    /// The down arrow key.
    DownArrow,
    /// The left arrow key.
    LeftArrow,
    /// The right arrow key.
    RightArrow,
    /// The escape key.
    Escape,
    /// The backspace key.
    Backspace,
    /// The delete key.
    Delete,
    /// The enter or return key.
    ///
    /// Distinct from a typed `'\n'`: what it does is up to the view, such as
    /// sending what a text field holds.
    Enter,
    /// A step to the next word, such as from a quickly spun wheel.
    ///
    /// A text field moves its cursor by a word; elsewhere it can be taken as
    /// a larger step through focus.
    NextWord,
    /// A step to the previous word. See [`Key::NextWord`].
    PreviousWord,
}
