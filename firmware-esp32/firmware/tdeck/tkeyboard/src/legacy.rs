//! Key mode: characters queued for the host, and the modifier state the
//! status byte reports.
//!
//! Stock firmware's bytes are kept where a host can use them: the legends,
//! Enter `0D`, Backspace `08`, Alt+C `0C`, and Shift+`$` `04` (the speaker
//! key, a natural mute). Shift+Space sends [`SHIFT_SPACE`], a byte stock
//! firmware never sends. Shift otherwise changes letters only, and Sym on a
//! key with no Sym legend sends the base one. Sym and Shift never combine:
//! the one pressed last decides.
//!
//! Sym and Shift latch as well, one state at a time ([`Latch`]): one press
//! applies to the next key, a second within [`DOUBLE_TAP_MS`] locks it on,
//! and the press after that, or a late second, lets it go. Pressing the
//! other modifier replaces the state with its own, and so does a host's
//! [`set_latch`](LegacyEncoder::set_latch).
//!
//! A held key repeats what its press sent: a letter, a symbol, Space, or
//! Backspace. Only the key pressed last repeats. Another key going down
//! ends its repeat, and so does its going up; a key still held from before
//! does not take over. Sym, Shift, and Alt neither repeat nor end one. A
//! repeat waits only in an empty queue: one due while anything is unread
//! is dropped, so the host never falls behind a held key.

use crate::keymap;
use crate::matrix::{Key, Snapshot};
use crate::protocol::Repeat;

/// The longest gap between a modifier's presses that locks it.
pub const DOUBLE_TAP_MS: u64 = 500;
/// Characters held for the host. One typed into a full queue is dropped.
pub const QUEUE_LEN: usize = 16;
/// Shift+Space. Stock firmware sends Shift on a symbol as the symbol less
/// 32, which no symbol makes this.
pub const SHIFT_SPACE: u8 = 0x1e;

/// Status bits 0–2.
pub const STATUS_LATCH: u8 = 0b111;
pub const STATUS_BACKLIGHT: u8 = 1 << 3;
pub const STATUS_LEFT_SHIFT: u8 = 1 << 4;
pub const STATUS_RIGHT_SHIFT: u8 = 1 << 5;
pub const STATUS_ALT: u8 = 1 << 6;
/// The character beside it is a held key's repeat.
pub const STATUS_REPEAT: u8 = 1 << 7;

/// The latching modifier state, apart from what is held.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Latch {
    #[default]
    None,
    /// Shift for the next key, since the press at this time, or since a
    /// host set it.
    ShiftNext(Option<u64>),
    /// Sym for the next key, since the press at this time, or since a host
    /// set it.
    SymNext(Option<u64>),
    CapsLock,
    SymLock,
}

impl Latch {
    /// The status byte's bits 0–2. 3 is reserved for Alt next, 6 and 7
    /// for later.
    pub const fn code(self) -> u8 {
        match self {
            Latch::None => 0,
            Latch::ShiftNext(_) => 1,
            Latch::SymNext(_) => 2,
            Latch::CapsLock => 4,
            Latch::SymLock => 5,
        }
    }

    /// The latch with status code `code`, set by a host: a one-shot counts
    /// as pressed long ago, so the next press lets it go.
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Latch::None,
            1 => Latch::ShiftNext(None),
            2 => Latch::SymNext(None),
            4 => Latch::CapsLock,
            5 => Latch::SymLock,
            _ => return None,
        })
    }

    fn press(&mut self, modifier: Modifier, at_ms: u64) {
        // A latch a host set was never pressed quickly before this.
        let quick = |since: Option<u64>| {
            since.is_some_and(|since| at_ms.saturating_sub(since) <= DOUBLE_TAP_MS)
        };
        *self = match (*self, modifier) {
            (Latch::ShiftNext(since), Modifier::Shift) if quick(since) => Latch::CapsLock,
            (Latch::SymNext(since), Modifier::Sym) if quick(since) => Latch::SymLock,
            (Latch::ShiftNext(_) | Latch::CapsLock, Modifier::Shift)
            | (Latch::SymNext(_) | Latch::SymLock, Modifier::Sym) => Latch::None,
            (_, Modifier::Shift) => Latch::ShiftNext(Some(at_ms)),
            (_, Modifier::Sym) => Latch::SymNext(Some(at_ms)),
        };
    }

    fn layer(self) -> Layer {
        match self {
            Latch::None => Layer::Base,
            Latch::ShiftNext(_) => Layer::Shift,
            Latch::SymNext(_) | Latch::SymLock => Layer::Sym,
            Latch::CapsLock => Layer::Caps,
        }
    }

    fn use_up(&mut self) {
        if let Latch::ShiftNext(_) | Latch::SymNext(_) = self {
            *self = Latch::None;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Modifier {
    Shift,
    Sym,
}

/// How a key is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layer {
    Base,
    Shift,
    /// Shift, for letters alone.
    Caps,
    Sym,
}

/// What `key` sends on `layer`, or 0 for nothing.
fn encode(key: Key, layer: Layer) -> u8 {
    let (base, symbol) = (keymap::base(key), keymap::symbol(key));
    match layer {
        Layer::Sym if symbol != 0 => symbol,
        Layer::Shift if key == keymap::DOLLAR => 0x04,
        Layer::Shift if key == keymap::SPACE => SHIFT_SPACE,
        Layer::Shift | Layer::Caps => base.to_ascii_uppercase(),
        Layer::Base | Layer::Sym => base,
    }
}

/// A queued character.
#[derive(Clone, Copy, Debug, Default)]
struct Typed {
    byte: u8,
    /// For [`STATUS_REPEAT`].
    repeat: bool,
}

/// Whether a held key that sent `byte` repeats it: letters, symbols,
/// Space, and Backspace do; Enter, Alt+C, the speaker key under Shift, and
/// Shift+Space do not.
const fn repeats(byte: u8) -> bool {
    !matches!(byte, 0 | 0x0d | 0x0c | 0x04 | SHIFT_SPACE)
}

/// The key that repeats while it is held.
#[derive(Clone, Copy, Debug)]
struct Held {
    key: Key,
    /// What its press sent, and each repeat sends.
    byte: u8,
    /// When it next repeats.
    due_ms: u64,
}

#[derive(Clone, Debug)]
pub struct LegacyEncoder {
    queue: [Typed; QUEUE_LEN],
    head: usize,
    len: usize,
    latch: Latch,
    /// Of Sym and Shift, the one pressed last.
    last: Option<Modifier>,
    repeat: Repeat,
    held: Option<Held>,
}

impl Default for LegacyEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl LegacyEncoder {
    pub const fn new() -> Self {
        Self {
            queue: [Typed {
                byte: 0,
                repeat: false,
            }; QUEUE_LEN],
            head: 0,
            len: 0,
            latch: Latch::None,
            last: None,
            repeat: Repeat::DEFAULT,
            held: None,
        }
    }

    /// Encodes the change from `before` to `now`, scanned at `at_ms`.
    /// Returns whether Alt+B was pressed, which toggles the key light.
    pub fn on_scan(&mut self, before: &Snapshot, now: &Snapshot, at_ms: u64) -> bool {
        let pressed = now.pressed_since(before);
        let held = |key| now.is_down(key);
        let shift_held = held(keymap::LEFT_SHIFT) || held(keymap::RIGHT_SHIFT);
        if pressed.is_down(keymap::SYM) {
            self.press(Modifier::Sym, at_ms);
        }
        if pressed.is_down(keymap::LEFT_SHIFT) || pressed.is_down(keymap::RIGHT_SHIFT) {
            self.press(Modifier::Shift, at_ms);
        }
        let layer = match (held(keymap::SYM), shift_held) {
            (false, false) => self.latch.layer(),
            (true, false) => Layer::Sym,
            (false, true) => Layer::Shift,
            (true, true) if self.last == Some(Modifier::Sym) => Layer::Sym,
            (true, true) => Layer::Shift,
        };
        let alt = held(keymap::ALT);
        let toggle = alt && pressed.is_down(keymap::B);
        let mut typed = false;
        // The last key pressed, in the order its byte was sent, and that
        // byte: the key that repeats from now, if the byte does.
        let mut latest = None;
        for key in Key::all().filter(|&key| pressed.is_down(key)) {
            if keymap::is_modifier(key) {
                continue;
            }
            typed = true;
            let byte = if alt && (key == keymap::B || key == keymap::C) {
                0
            } else {
                encode(key, layer)
            };
            self.push(byte);
            latest = Some((key, byte));
        }
        if pressed.is_down(keymap::ENTER) {
            self.push(0x0d);
            latest = Some((keymap::ENTER, 0x0d));
        }
        if pressed.is_down(keymap::BACKSPACE) {
            self.push(0x08);
            latest = Some((keymap::BACKSPACE, 0x08));
        }
        if alt && pressed.is_down(keymap::C) {
            self.push(0x0c);
            latest = Some((keymap::C, 0x0c));
        }
        if typed {
            self.latch.use_up();
        }
        if let Some((key, byte)) = latest {
            self.held = (repeats(byte) && self.repeat.delay_ms != 0).then_some(Held {
                key,
                byte,
                due_ms: at_ms + u64::from(self.repeat.delay_ms),
            });
        }
        toggle
    }

    /// The matrix is `now` at `at_ms`, changed or not: the held key
    /// repeats when its time comes, and lets go once it is up. Called on
    /// every scan, after [`on_scan`](Self::on_scan) for a changed one.
    pub fn tick(&mut self, now: &Snapshot, at_ms: u64) {
        let Some(mut held) = self.held else {
            return;
        };
        if !now.is_down(held.key) {
            self.held = None;
            return;
        }
        if at_ms < held.due_ms {
            return;
        }
        // Only into an empty queue: a repeat behind anything unread would
        // keep typing after the key is let go.
        if self.len == 0 {
            self.queue[self.head] = Typed {
                byte: held.byte,
                repeat: true,
            };
            self.len = 1;
        }
        // On the beat, but never a burst to catch up.
        let interval = u64::from(self.repeat.interval_ms);
        held.due_ms += interval;
        if held.due_ms <= at_ms {
            held.due_ms = at_ms + interval;
        }
        self.held = Some(held);
    }

    pub fn repeat(&self) -> Repeat {
        self.repeat
    }

    /// Sets key repeat, for the keys pressed from now on and the next
    /// repeat of one held now.
    pub fn set_repeat(&mut self, repeat: Repeat) {
        self.repeat = repeat;
        if repeat.delay_ms == 0 {
            self.held = None;
        }
    }

    fn press(&mut self, modifier: Modifier, at_ms: u64) {
        self.latch.press(modifier, at_ms);
        self.last = Some(modifier);
    }

    fn push(&mut self, byte: u8) {
        if byte != 0 && self.len < QUEUE_LEN {
            self.queue[(self.head + self.len) % QUEUE_LEN] = Typed {
                byte,
                repeat: false,
            };
            self.len += 1;
        }
    }

    /// The oldest character, which a key-mode read takes, or 0 for none,
    /// with whether it is a repeat.
    pub fn take(&mut self) -> (u8, bool) {
        if self.len == 0 {
            return (0, false);
        }
        let typed = self.queue[self.head];
        self.head = (self.head + 1) % QUEUE_LEN;
        self.len -= 1;
        (typed.byte, typed.repeat)
    }

    pub fn latch(&self) -> Latch {
        self.latch
    }

    /// A host sets the latch to the one with status code `code`, for the
    /// keys pressed from now on. A code with no latch changes nothing.
    pub fn set_latch(&mut self, code: u8) {
        if let Some(latch) = Latch::from_code(code) {
            self.latch = latch;
        }
    }
}
