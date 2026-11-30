//! The keyboard's ESP32-C3 at [`ADDRESS`], in its stock key mode (§8.4):
//! a one-byte read gives the last key pressed, or 0. There are no
//! releases, no modifiers, and no repeat.
//!
//! UMSH's own C3 firmware answers [`IDENTIFY`] as well, may sleep, and
//! follows the key with a [`Status`] byte, reporting its latches. Its
//! protocol is `docs/tdeck-keyboard-firmware.md`; the constants here are
//! copies of those in its `protocol.rs`.

/// The C3's I²C target address.
pub const ADDRESS: u8 = 0x55;

/// What one key-mode byte means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Character(char),
    Space,
    Enter,
    Backspace,
    /// Alt+C, the only Alt chord the C3 reports.
    AltC,
    /// Shift+`$`, the key under the speaker legend.
    Mute,
    /// Shift+Space, from UMSH's C3 firmware.
    ShiftSpace,
}

/// The key behind `byte`, if it is one. Shift subtracts 32 from whatever
/// the key would have sent, so Shift on a symbol gives a control code;
/// those are taken back to the symbol, except where the code is one the
/// C3 sends for a key of its own.
#[must_use]
pub fn key(byte: u8) -> Option<Key> {
    Some(match byte {
        0x08 => Key::Backspace,
        0x04 => Key::Mute,
        0x0c => Key::AltC,
        0x0d => Key::Enter,
        // No symbol less 32 is this, so stock firmware never sends it.
        0x1e => Key::ShiftSpace,
        b' ' => Key::Space,
        0x21..=0x7e => Key::Character(char::from(byte)),
        // Shift held on a symbol, from stock firmware: `1` comes as 0x11.
        0x01..=0x1f => Key::Character(char::from(byte + 32)),
        _ => return None,
    })
}

/// Sets the key backlight's duty, 0 (off) to 255, on C3 firmware from
/// 2024-12-25; earlier firmware ignores it.
#[must_use]
pub const fn backlight(duty: u8) -> [u8; 2] {
    [0x01, duty]
}

/// Asks UMSH's C3 firmware to identify itself in the next read, of
/// [`IDENTIFY_LEN`] bytes. Stock firmware ignores it, and that read's first
/// byte is then an ordinary key-mode byte.
pub const IDENTIFY: [u8; 1] = [0xa0];
pub const IDENTIFY_LEN: usize = 7;
const IDENTIFY_MAGIC: [u8; 2] = [0xa5, 0x5a];
const CAP_SLEEP: u16 = 1 << 0;
const CAP_STATUS: u16 = 1 << 1;

/// Sends the keyboard to sleep until the bus is next used. It must be a
/// write of its own, and only to a keyboard whose [`Identity`] sleeps.
pub const SLEEP: [u8; 1] = [0x50];

/// What UMSH's C3 firmware says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub major: u8,
    pub minor: u8,
    pub capabilities: u16,
}

impl Identity {
    /// Whether [`SLEEP`] is understood.
    pub const fn sleeps(&self) -> bool {
        self.capabilities & CAP_SLEEP != 0
    }

    /// Whether a key-mode read of [`KEY_STATUS_LEN`] bytes ends in a
    /// [`Status`].
    pub const fn reports_status(&self) -> bool {
        self.capabilities & CAP_STATUS != 0
    }

    /// Whether held keys repeat, and [`set_repeat`] and [`READ_REPEAT`]
    /// are understood: protocol 1.3 and later.
    pub const fn repeats(&self) -> bool {
        self.major == 1 && self.minor >= 3
    }
}

/// Sets how long a key is held before it repeats, and the time between its
/// repeats, in milliseconds; a hold of 0 never repeats. The keyboard keeps
/// them through restarts. Only for a keyboard whose [`Identity`] repeats,
/// in a write of its own; an interval of 0 is ignored.
#[must_use]
pub const fn set_repeat(delay_ms: u16, interval_ms: u16) -> [u8; 5] {
    let [delay_hi, delay_lo] = delay_ms.to_be_bytes();
    let [interval_hi, interval_lo] = interval_ms.to_be_bytes();
    [0x52, delay_hi, delay_lo, interval_hi, interval_lo]
}

/// Asks a keyboard whose [`Identity`] repeats for what [`set_repeat`] last
/// set, in the next read, of [`REPEAT_LEN`] bytes.
pub const READ_REPEAT: [u8; 1] = [0x53];
pub const REPEAT_LEN: usize = 5;

/// The hold and the interval, in milliseconds, in a read after
/// [`READ_REPEAT`]; `None` for a reply that fails its PEC or holds no
/// interval.
#[must_use]
pub fn repeat(reply: &[u8; REPEAT_LEN]) -> Option<(u16, u16)> {
    let delay = u16::from_be_bytes([reply[0], reply[1]]);
    let interval = u16::from_be_bytes([reply[2], reply[3]]);
    (pec(reply) == 0 && interval != 0).then_some((delay, interval))
}

/// A key-mode read's length on firmware that [reports its
/// status](Identity::reports_status): the key byte, then the [`Status`].
pub const KEY_STATUS_LEN: usize = 2;

/// The C3's latching modifiers, one state at a time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Latch {
    #[default]
    None,
    ShiftNext,
    SymNext,
    CapsLock,
    SymLock,
}

impl Latch {
    /// Its code, in the [`Status`] byte and in [`set_latch`].
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::ShiftNext => 1,
            Self::SymNext => 2,
            Self::CapsLock => 4,
            Self::SymLock => 5,
        }
    }
}

/// Sets the C3's latch, for the keys pressed from then on. Only for UMSH's
/// C3 firmware, in a write of its own. Firmware without it takes the code
/// as a command, harmlessly; stock would take a code of 3 as raw mode.
#[must_use]
pub const fn set_latch(latch: Latch) -> [u8; 2] {
    [0x51, latch.code()]
}

/// A key-mode read's second byte, as it stands at the read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub latch: Latch,
    pub light: bool,
    pub left_shift: bool,
    pub right_shift: bool,
    pub alt: bool,
    /// The key byte beside it is a held key's repeat.
    pub repeat: bool,
}

/// The status in a key-mode read's second byte. A latch this does not know
/// reads as none.
#[must_use]
pub fn status(byte: u8) -> Status {
    let bit = |n: u8| byte & 1 << n != 0;
    Status {
        latch: [
            Latch::ShiftNext,
            Latch::SymNext,
            Latch::CapsLock,
            Latch::SymLock,
        ]
        .into_iter()
        .find(|latch| latch.code() == byte & 0b111)
        .unwrap_or(Latch::None),
        light: bit(3),
        left_shift: bit(4),
        right_shift: bit(5),
        alt: bit(6),
        repeat: bit(7),
    }
}

/// The identity in a read after [`IDENTIFY`], or `None` from stock
/// firmware, whose first byte is then the key it was holding: no key-mode
/// byte is ever 0xA5.
#[must_use]
pub fn identity(reply: &[u8; IDENTIFY_LEN]) -> Option<Identity> {
    if reply[..2] != IDENTIFY_MAGIC || pec(reply) != 0 {
        return None;
    }
    Some(Identity {
        major: reply[2],
        minor: reply[3],
        capabilities: u16::from_be_bytes([reply[4], reply[5]]),
    })
}

/// CRC-8 with the SMBus polynomial; over a reply and its own PEC, 0.
pub(crate) fn pec(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0, |crc, &byte| {
        (0..8).fold(crc ^ byte, |crc, _| {
            if crc & 0x80 != 0 {
                (crc << 1) ^ 0x07
            } else {
                crc << 1
            }
        })
    })
}
