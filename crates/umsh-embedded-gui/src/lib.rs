#![no_std]

//! A data-driven GUI engine for small color screens.
//!
//! A screen is a function that builds nodes into a [`Ui`] each frame:
//!
//! ```ignore
//! fn channels(state: &State, ui: &mut Ui<State>) {
//!     ui.screen(screen::CHANNELS, 0, Transition::Push);
//!     ui.column(|ui| {
//!         header(ui, "Channels");
//!         ui.scroll(|ui| {
//!             add_row(ui, "Add channel", keys::ADD_CHANNEL)
//!                 .on_press(State::open_add_channel);
//!             ui.list(count, Extent::Fixed(ROW), key, |ui, i, key| row(ui, key, &rows[i]));
//!         });
//!     })
//!     .focus_scope(Boundary::Stop)
//!     .on_back(State::back);
//! }
//! ```
//!
//! Each frame the engine builds the nodes, lays them out, and compares what
//! it would paint with what it painted last: only what changed is painted
//! again, and only those rectangles of the screen are sent to the panel.
//!
//! # The model
//!
//! - **Nodes** are rows, columns, stacks, text, images, shapes, buttons,
//!   scroll views, lists, text fields, floating layers, and canvases. A
//!   node's look (fill, corner radii, border, outline, shadow) is part of
//!   it: there are no wrapper nodes for padding, frames, or backgrounds.
//! - **Identity**: a node is matched from one frame to the next by its
//!   [`key`](Node::key) where it has one, and by its place in the screen
//!   where it does not. A node that takes focus has a key, the same
//!   [`FocusKey`] the app requests focus by. The screen itself is named by
//!   the build ([`Ui::screen`]): a new name drops what was kept for the old
//!   screen.
//! - **Sizing** is per axis: [`Sizing::Fixed`], [`Sizing::Fit`] to the
//!   content, or [`Sizing::Grow`] into the room the parent has left. Layout
//!   runs in linear passes over the nodes, with no recursion.
//! - **Handlers** are closures, or plain functions such as `State::back`,
//!   kept in the frame until the next is built. They capture what they
//!   need by value. They are `Copy` because they are never dropped: `Copy`
//!   is how Rust says a value has nothing to drop. A capture aligned to
//!   more than 16 bytes does not compile.
//! - **Changes**: the engine builds the screen again after one of its
//!   handlers ran; after anything a build reads changed, which is focus
//!   and how a node stands ([`Interaction`]); when a scroll reaches rows
//!   not built; and when the app says the state changed
//!   ([`Gui::state_changed`]). Between builds, frames only move what is in
//!   motion.
//! - **Animation** is asked for by a subtree ([`Node::animation`]): its
//!   nodes move to new places, sizes, colors, and opacities over it. A
//!   list's rows ease to where a row that changed height moved them
//!   ([`Node::row_motion`]), apart from any scrolling. A stack fades in
//!   again each time a value it is built with changes
//!   ([`Node::fade_on_change`]). A change of screen
//!   is named by the build, with how it should change ([`Transition`]).
//! - **Focus** lives in the app's state, as a [`FocusState`] the engine is
//!   given a way to reach ([`Config::focus`]).
//!
//! # Flash
//!
//! The engine is compiled once. What a screen adds is the code of its
//! build function: the calls that add its nodes, and its handlers. A
//! container's closure is inlined where it is written; a node's setters are
//! each one call into the engine; only a list's closures are passed on, as
//! `dyn`.

// The sketch: the public surface, with nothing behind it yet.
#![allow(dead_code)]

extern crate alloc;

mod anim;
mod bump;
mod engine;
mod field;
mod frame;
mod geometry;
mod gesture;
mod gui;
mod handler;
mod image;
mod input;
mod kept;
mod layout;
mod list;
mod navigate;
mod node;
mod paint;
mod render;
mod sort;
mod style;
mod text;
mod textlay;
mod ui;

pub mod prelude;

pub use geometry::{Align, Alignment, Axis, Insets, Point, Rect, Size};
pub use gui::{Capacity, Config, Gui, Stats};
pub use image::{Bitmap, Mask};
pub use input::{Drag, DragAxes, Drags, KeyResponse, Move, Phase, Touch};
pub use paint::{Framebuffer, Painter};
pub use style::{Corners, Shadow, Sizing};
pub use text::{Font, LineMetrics, TextAlign};
pub use ui::{Extent, Interaction, Node, ScrollOptions, Transition, Ui, kind};

// Shared with the Buoyant screens while both engines are linked; they move
// into this crate when the last of those goes.
pub use buoyant::animation::{Animation, Curve};
pub use buoyant::event::Key;
pub use buoyant::focus::{BoundaryBehavior as Boundary, FocusKey, FocusState, Role, RoleSet};
pub use buoyant::view::{EditBuffer, EditText};
pub use embedded_graphics::pixelcolor::Rgb565;
