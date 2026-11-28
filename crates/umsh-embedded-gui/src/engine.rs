//! The engine's core, not generic over the app's state: the frame being
//! built, and what is kept from frame to frame.
//!
//! [`Ui`](crate::Ui) is this with the state's type attached; its methods
//! are thin shims over the ones here.

use alloc::vec::Vec;

use buoyant::focus::FocusKey;

use crate::bump::{Bump, BumpWriter, Str};
use crate::kept::Kept;
use crate::node::{Content, Flags, NONE, Node, child_id, keyed_id, mix};
use crate::ui::{Interaction, Transition};

/// A container being built: its node, and how many children it has so far.
#[derive(Clone, Copy, Debug)]
struct Open {
    index: u32,
    children: u32,
}

/// How focus and touch stood as the frame began, for builds to read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Standing {
    pub focused: Option<FocusKey>,
    pub pressed: Option<FocusKey>,
    pub editing: Option<FocusKey>,
}

impl Standing {
    pub(crate) fn of(&self, key: FocusKey) -> Interaction {
        Interaction {
            focused: self.focused == Some(key),
            pressed: self.pressed == Some(key),
            active: self.editing == Some(key),
        }
    }
}

/// The screen as the build named it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ScreenName {
    pub kind: u16,
    pub instance: u32,
}

pub(crate) struct Engine {
    pub nodes: Vec<Node>,
    pub bump: Bump,
    open: Vec<Open>,
    /// The node a [`Node`](crate::Node)'s setters write to: the one last
    /// added or closed.
    target: u32,
    /// The least room set aside for nodes.
    reserve: usize,
    /// Nodes and bytes that could not be had, ever.
    pub dropped: u32,
    pub standing: Standing,
    /// The screen this build named, and how it came.
    pub named: Option<(ScreenName, Transition)>,
    pub kept: Kept,
    /// The screen's length along a list's axis: what a list shows before
    /// its scroll has been laid out.
    pub screen_length: u32,
    /// The focus request pending as the build began.
    pub request: Option<FocusKey>,
    /// Lists have already looked for `request`'s row.
    pub request_scanned: bool,
    /// A list found `request`'s row this build.
    pub request_found_in_list: bool,
    /// The rows each list chose this build, by its place, and last build.
    pub chosen: Vec<(u32, crate::list::Rows)>,
    pub chosen_before: Vec<(u32, crate::list::Rows)>,
    /// Everything about the frame past building it.
    pub frame: crate::frame::Frame,
}

impl Engine {
    pub(crate) fn new(nodes: usize, bytes: usize, kept: usize, frame: crate::frame::Frame) -> Self {
        let mut engine = Self {
            nodes: Vec::new(),
            bump: Bump::new(bytes.max(256)),
            open: Vec::new(),
            target: NONE,
            reserve: nodes,
            dropped: 0,
            standing: Standing::default(),
            named: None,
            kept: Kept::new(kept),
            screen_length: 0,
            request: None,
            request_scanned: false,
            request_found_in_list: false,
            chosen: Vec::new(),
            chosen_before: Vec::new(),
            frame,
        };
        if engine.nodes.try_reserve(nodes).is_err() {
            engine.dropped += 1;
        }
        engine
    }

    /// Starts a frame: everything built before is gone, and the root, a
    /// stack the size of the screen, is open.
    pub(crate) fn begin(&mut self, standing: Standing) {
        self.nodes.clear();
        self.bump.reset();
        self.open.clear();
        self.standing = standing;
        self.named = None;
        core::mem::swap(&mut self.chosen, &mut self.chosen_before);
        self.chosen.clear();
        let mut root = Node::new(Content::Root, NONE, 0x5c4e_e000);
        root.sizing = [crate::Sizing::GROW; 2];
        self.nodes.push(root);
        self.open.push(Open {
            index: 0,
            children: 0,
        });
        self.target = 0;
    }

    /// Ends a frame: the root closes, along with anything a build left open
    /// by unwinding.
    pub(crate) fn finish(&mut self) {
        while let Some(open) = self.open.pop() {
            if open.index != NONE {
                let end = self.len();
                self.nodes[open.index as usize].end = end;
            }
        }
    }

    fn len(&self) -> u32 {
        // Node counts stay far below u32::MAX: a frame is bounded by what
        // memory holds.
        self.nodes.len() as u32
    }

    /// Adds a node under the innermost open container; `NONE` where it
    /// could not be had, or its container could not.
    fn push(&mut self, content: Content, key: Option<FocusKey>) -> u32 {
        let Some(open) = self.open.last_mut() else {
            return NONE;
        };
        if open.index == NONE {
            return NONE;
        }
        let ordinal = open.children;
        open.children += 1;
        let parent = open.index;
        if self.nodes.len() == self.nodes.capacity() {
            let more = self.nodes.len().max(self.reserve).max(16);
            if self.nodes.try_reserve(more).is_err() {
                self.dropped += 1;
                return NONE;
            }
        }
        let parent_node = &self.nodes[parent as usize];
        // A list's rows are matched by their keys within the list.
        let place = match content {
            Content::Row { key, .. } => mix(parent_node.place, key.0),
            _ => child_id(parent_node.place, ordinal),
        };
        let index = self.len();
        let mut node = Node::new(content, parent, place);
        node.end = index + 1;
        if let Some(key) = key {
            node.key = Some(key);
            node.id = keyed_id(key);
            node.flags.set(Flags::FOCUSABLE, true);
        }
        self.nodes.push(node);
        index
    }

    /// Adds a node with no children.
    pub(crate) fn add(&mut self, content: Content, key: Option<FocusKey>) -> u32 {
        let index = self.push(content, key);
        self.target = index;
        index
    }

    /// Opens a container: what is added until it is closed goes in it.
    pub(crate) fn open(&mut self, content: Content, key: Option<FocusKey>) -> u32 {
        let index = self.push(content, key);
        self.open.push(Open { index, children: 0 });
        self.target = index;
        index
    }

    /// Sizes a list's row as its list's extent says: as wide as the list,
    /// and a fixed extent's height.
    pub(crate) fn size_row(&mut self, row: u32, extent: crate::Extent) {
        if let Some(node) = self.nodes.get_mut(row as usize) {
            node.sizing[0] = crate::Sizing::GROW;
            if let crate::Extent::Fixed(height) = extent {
                node.sizing[1] = crate::Sizing::Fixed(height);
            }
        }
    }

    /// Closes the innermost container, which `index` names.
    pub(crate) fn close(&mut self, index: u32) {
        let open = self.open.pop();
        debug_assert!(open.is_none_or(|o| o.index == index));
        if index != NONE {
            let end = self.len();
            self.nodes[index as usize].end = end;
        }
        self.target = index;
    }

    /// The node setters write to, if it could be had.
    pub(crate) fn target(&mut self) -> Option<&mut Node> {
        self.nodes.get_mut(self.target as usize)
    }

    pub(crate) fn target_index(&self) -> u32 {
        self.target
    }

    /// Text, copied into the frame unless it lives forever.
    pub(crate) fn text(&mut self, args: core::fmt::Arguments<'_>) -> Str {
        if let Some(text) = args.as_str() {
            return Str::from_static(text);
        }
        let mut writer = BumpWriter::new(&mut self.bump);
        let _ = core::fmt::write(&mut writer, args);
        writer.finish().unwrap_or_else(|| {
            self.dropped += 1;
            Str::EMPTY
        })
    }

    /// Copies `text` into the frame.
    pub(crate) fn copy_str(&mut self, text: &str) -> Str {
        match self.bump.copy_bytes(text.as_bytes()) {
            // SAFETY: copied from a str, into the frame's arena.
            Some(ptr) => unsafe { Str::from_raw(ptr, text.len()) },
            None => {
                self.dropped += 1;
                Str::EMPTY
            }
        }
    }

    /// Gives the target node a key of its own: its identity for focus and
    /// animation, wherever it is built.
    pub(crate) fn set_key(&mut self, key: FocusKey) {
        if let Some(node) = self.target() {
            node.key = Some(key);
            node.id = keyed_id(key);
            node.flags.set(Flags::KEYED, true);
        }
    }

    /// Counts a handler or value that could not be had.
    pub(crate) fn drop_one(&mut self) {
        self.dropped += 1;
    }

    /// Counts a node that could not be added; setters until the next node
    /// do nothing.
    pub(crate) fn drop_node(&mut self) {
        self.dropped += 1;
        self.target = NONE;
    }
}

/// A color as the `u32` the shared setter takes.
pub(crate) fn raw(color: embedded_graphics::pixelcolor::Rgb565) -> u32 {
    use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
    u32::from(RawU16::from(color).into_inner())
}

/// The color a [`raw`] value holds.
pub(crate) fn color(raw: u32) -> embedded_graphics::pixelcolor::Rgb565 {
    use embedded_graphics::pixelcolor::raw::RawU16;
    // Only values `raw` made reach here.
    embedded_graphics::pixelcolor::Rgb565::from(RawU16::new(raw as u16))
}

// Setters: each out of line, so a screen's chain of them is a chain of
// calls. They change the target node where it could be had, and count what
// could not.
impl Engine {
    #[inline(never)]
    pub(crate) fn set(&mut self, f: fn(&mut Node, u32), value: u32) {
        if let Some(node) = self.target() {
            f(node, value);
        }
    }

    #[inline(never)]
    pub(crate) fn set_sizing(&mut self, axis: crate::Axis, sizing: crate::Sizing) {
        if let Some(node) = self.target() {
            node.sizing[axis as usize] = sizing;
        }
    }

    #[inline(never)]
    pub(crate) fn set_insets(&mut self, margin: bool, insets: crate::Insets) {
        if let Some(node) = self.target() {
            if margin {
                node.margin = insets;
            } else {
                node.padding = insets;
            }
        }
    }

    #[inline(never)]
    pub(crate) fn set_focus_inset(&mut self, inset: crate::Insets) {
        if let Some(node) = self.target()
            && let Content::Button { focus_inset, .. } = &mut node.content
        {
            *focus_inset = inset;
        }
    }

    #[inline(never)]
    pub(crate) fn set_align(&mut self, alignment: crate::Alignment) {
        if let Some(node) = self.target() {
            node.align = Some(alignment);
        }
    }

    #[inline(never)]
    pub(crate) fn set_align_children(&mut self, alignment: crate::Alignment) {
        if let Some(node) = self.target() {
            match &mut node.content {
                Content::Linear { cross, .. } | Content::Floating { cross, .. } => {
                    *cross = Some(alignment.x);
                }
                Content::Stack { align, .. } | Content::Button { align, .. } => {
                    *align = Some(alignment);
                }
                _ => {}
            }
        }
    }

    #[inline(never)]
    pub(crate) fn set_offset(&mut self, by: crate::Point) {
        if let Some(node) = self.target() {
            node.offset = by;
        }
    }

    #[inline(never)]
    pub(crate) fn set_corners(&mut self, corners: crate::Corners) {
        if let Some(node) = self.target() {
            node.look.corners = corners;
        }
    }

    #[inline(never)]
    pub(crate) fn set_border(&mut self, width: u32, color: embedded_graphics::pixelcolor::Rgb565) {
        if let Some(node) = self.target() {
            node.look.border = (width > 0).then_some((width, color));
        }
    }

    #[inline(never)]
    pub(crate) fn set_outline(
        &mut self,
        width: u32,
        gap: u32,
        color: embedded_graphics::pixelcolor::Rgb565,
    ) {
        if let Some(node) = self.target() {
            node.look.outline = (width > 0).then_some((width, gap, color));
        }
    }

    #[inline(never)]
    pub(crate) fn set_shadow(&mut self, shadow: crate::Shadow) {
        if let Some(node) = self.target() {
            node.look.shadow = Some(shadow);
        }
    }

    #[inline(never)]
    pub(crate) fn set_font(&mut self, font: &'static dyn crate::Font, size: u32) {
        if let Some(node) = self.target() {
            node.font = Some((font, size));
        }
    }

    #[inline(never)]
    pub(crate) fn set_animation(&mut self, motion: Option<crate::node::Motion>) {
        if let Some(node) = self.target() {
            node.animation = motion;
        }
    }

    #[inline(never)]
    pub(crate) fn set_row_motion(&mut self, motion: crate::node::Motion) {
        if let Some(node) = self.target()
            && let Content::List {
                row_motion, extent, ..
            } = &mut node.content
        {
            debug_assert!(
                matches!(extent, crate::Extent::Natural { .. }),
                "rows of fixed height never change it"
            );
            *row_motion = Some(motion);
        }
    }

    #[inline(never)]
    pub(crate) fn set_fade(&mut self, motion: crate::node::Motion) {
        if let Some(node) = self.target()
            && let Content::Floating { fade, .. } = &mut node.content
        {
            *fade = Some(motion);
        }
    }

    #[inline(never)]
    pub(crate) fn set_fade_on_change(&mut self, value: u32, motion: crate::node::Motion) {
        if let Some(node) = self.target()
            && let Content::Stack { refade, .. } = &mut node.content
        {
            *refade = Some((value, motion));
        }
    }

    #[inline(never)]
    pub(crate) fn set_focusable(&mut self, key: FocusKey) {
        self.set_key(key);
        if let Some(node) = self.target() {
            node.flags.set(Flags::FOCUSABLE, true);
        }
    }

    #[inline(never)]
    pub(crate) fn set_role(&mut self, role: buoyant::focus::Role) {
        if let Some(node) = self.target() {
            node.role = role;
        }
    }

    #[inline(never)]
    pub(crate) fn set_scope(&mut self, boundary: crate::Boundary) {
        if let Some(node) = self.target() {
            node.scope = Some(boundary);
        }
    }

    #[inline(never)]
    pub(crate) fn set_on_key(&mut self, handler: Option<crate::handler::OnKey>) {
        match (handler, self.target()) {
            (Some(handler), Some(node)) => node.handlers.key = Some(handler),
            (None, _) => self.drop_one(),
            _ => {}
        }
    }

    #[inline(never)]
    pub(crate) fn set_on_back(&mut self, handler: Option<crate::handler::Act>) {
        match (handler, self.target()) {
            (Some(handler), Some(node)) => node.handlers.back = Some(handler),
            (None, _) => self.drop_one(),
            _ => {}
        }
    }

    #[inline(never)]
    pub(crate) fn set_on_turn(&mut self, handler: Option<crate::handler::OnTurn>) {
        match (handler, self.target()) {
            (Some(handler), Some(node)) => node.handlers.turn = Some(handler),
            (None, _) => self.drop_one(),
            _ => {}
        }
    }

    #[inline(never)]
    pub(crate) fn set_on_drag(
        &mut self,
        drags: crate::Drags,
        handler: Option<crate::handler::OnDrag>,
    ) {
        match (handler, self.target()) {
            (Some(handler), Some(node)) => node.handlers.drag = Some((drags, handler)),
            (None, _) => self.drop_one(),
            _ => {}
        }
    }

    #[inline(never)]
    pub(crate) fn set_on_press(&mut self, handler: Option<crate::handler::Act>) {
        match (handler, self.target()) {
            (Some(handler), Some(node)) => {
                if let Content::Button { press, .. } = &mut node.content {
                    *press = Some(handler);
                }
            }
            (None, _) => self.drop_one(),
            _ => {}
        }
    }

    #[inline(never)]
    pub(crate) fn set_on_touch_hold(&mut self, handler: Option<crate::handler::Act>) {
        match (handler, self.target()) {
            (Some(handler), Some(node)) => {
                if let Content::Button { hold, .. } = &mut node.content {
                    *hold = Some(handler);
                }
            }
            (None, _) => self.drop_one(),
            _ => {}
        }
    }

    #[inline(never)]
    pub(crate) fn set_on_submit(&mut self, handler: Option<crate::handler::Act>) {
        match (handler, self.target()) {
            (Some(handler), Some(node)) => {
                if let Content::Field(field) = &mut node.content {
                    field.submit = Some(handler);
                }
            }
            (None, _) => self.drop_one(),
            _ => {}
        }
    }

    #[inline(never)]
    pub(crate) fn set_on_active(&mut self, handler: Option<crate::handler::OnFlag>) {
        match (handler, self.target()) {
            (Some(handler), Some(node)) => {
                if let Content::Field(field) = &mut node.content {
                    field.active = Some(handler);
                }
            }
            (None, _) => self.drop_one(),
            _ => {}
        }
    }

    #[inline(never)]
    pub(crate) fn set_placeholder(
        &mut self,
        text: core::fmt::Arguments<'_>,
        color: embedded_graphics::pixelcolor::Rgb565,
    ) {
        if self.target().is_none() {
            return;
        }
        let text = self.text(text);
        if let Some(node) = self.target()
            && let Content::Field(field) = &mut node.content
        {
            field.placeholder = Some((text, color));
        }
    }

    /// Adds a text node.
    #[inline(never)]
    pub(crate) fn add_text(&mut self, text: core::fmt::Arguments<'_>) {
        let text = self.text(text);
        self.add_str(text);
    }

    /// Adds `text`, which lives forever, kept by pointer.
    pub(crate) fn add_static_text(&mut self, text: &'static str) {
        self.add_str(Str::from_static(text));
    }

    fn add_str(&mut self, text: Str) {
        self.add(
            Content::Text {
                text,
                lines: None,
                align: crate::TextAlign::Left,
                anywhere: false,
                no_shrink: false,
            },
            None,
        );
    }

    /// Records the screen's name, once a build: a new name drops what was
    /// kept for the old screen before any list here chooses its rows.
    pub(crate) fn name_screen(&mut self, kind: u16, instance: u32, transition: Transition) {
        if self.named.is_none() {
            let name = ScreenName { kind, instance };
            self.named = Some((name, transition));
            self.enter_screen(Some(name));
        }
    }

    /// How the target node stands, by its key.
    pub(crate) fn target_interaction(&self) -> Interaction {
        self.nodes
            .get(self.target as usize)
            .and_then(|node| node.key)
            .map(|key| self.standing.of(key))
            .unwrap_or_default()
    }
}
