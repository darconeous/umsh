// `Role`, `RoleSet` and `Boundary` are derived from Buoyant
// (https://github.com/riley-williams/buoyant), Copyright (c) 2024 Riley
// Williams and Buoyant contributors, MIT OR Apache-2.0; see
// LICENSE-BUOYANT. `FocusKey` and `FocusState` are this project's own.

//! Focus: the keys the app names elements by, the focus state it keeps,
//! the roles an element takes focus with, and what a scope does at its
//! edges.

use core::ops::{BitAnd, BitOr};

/// A stable name for a focusable element, chosen by the application.
///
/// A key identifies what is focused independently of where it sits in the
/// view tree, so focus can follow an element when its position changes.
/// Keys need only be unique among the elements mounted at the same time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FocusKey(pub u32);

/// Focus as the application sees it, kept in application state, which the
/// engine reaches through [`Config::focus`](crate::Config::focus).
///
/// Views read [`current`](Self::current) when what they show depends on
/// focus. Anything that changes application state can ask for focus to move
/// with [`request`](Self::request); the engine moves it once the view is
/// settled, if the requested element can be focused there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FocusState {
    current: Option<FocusKey>,
    request: Option<FocusKey>,
}

impl FocusState {
    /// No focus, and nothing requested.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current: None,
            request: None,
        }
    }

    /// No focus yet, with a request for `key`.
    #[must_use]
    pub const fn requesting(key: FocusKey) -> Self {
        Self {
            current: None,
            request: Some(key),
        }
    }

    /// The key of the focused element, as of the last time focus settled.
    #[must_use]
    pub const fn current(&self) -> Option<FocusKey> {
        self.current
    }

    /// Asks for focus to move to `key`, replacing any earlier request.
    pub fn request(&mut self, key: FocusKey) {
        self.request = Some(key);
    }

    /// The request not yet acted on.
    #[must_use]
    pub const fn pending(&self) -> Option<FocusKey> {
        self.request
    }

    /// Takes the request not yet acted on, leaving none: for a view layer
    /// outside this crate that settles focus itself.
    pub fn take_request(&mut self) -> Option<FocusKey> {
        self.request.take()
    }

    /// Records where focus is: for a view layer outside this crate that
    /// settles focus itself.
    pub fn set_current(&mut self, key: Option<FocusKey>) {
        self.current = key;
    }
}

/// Behavior when focus reaches the boundary of the bounded region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Boundary {
    /// Wrap focus around to the other side when reaching the end
    #[default]
    Wrap,
    /// Stop movement at the boundaries (focus stays on the current element)
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    /// No role, does not match any mask and cannot be focused
    None,
    /// An element that performs an action
    Button,
    /// An element that displays text
    Text,
    /// An element that supports text entry
    TextEntry,
    /// A container which holds other focusable elements, often wrapping focus
    /// within the container.
    Container,
    /// An element only a touch reaches, such as a button that duplicates
    /// what focus navigation already offers.
    ///
    /// Focus never lands on it: navigation and seeks pass over it whatever
    /// roles they allow, and touching it does not move focus.
    Pointer,
}

impl Role {
    /// The mask corresponding to this role
    #[must_use]
    const fn mask(self) -> RoleSet {
        match self {
            Self::None => RoleSet(0),
            Self::Button => RoleSet(1 << 0),
            Self::Text => RoleSet(1 << 1),
            Self::TextEntry => RoleSet(1 << 2),
            Self::Container => RoleSet(1 << 3),
            Self::Pointer => RoleSet(1 << 4),
        }
    }
}

impl BitOr for Role {
    type Output = RoleSet;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.mask() | rhs.mask()
    }
}

impl BitAnd for Role {
    type Output = RoleSet;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.mask() & rhs.mask()
    }
}

impl From<Role> for RoleSet {
    fn from(value: Role) -> Self {
        value.mask()
    }
}

/// A set of [`Role`]s
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleSet(u16);

impl RoleSet {
    /// A set matching all roles
    #[must_use]
    pub const fn any() -> Self {
        Self(u16::MAX)
    }

    /// A set not matching any roles
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Returns true if this set contains the given role
    #[must_use]
    pub const fn contains(self, role: Role) -> bool {
        self.0 & role.mask().0 != 0
    }
}

impl BitOr for RoleSet {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for RoleSet {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}
