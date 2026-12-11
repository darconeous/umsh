//! Limits on the device's own interface (`PROP_LIMITS`,
//! `PROP_LIMITS_PIN`).
//!
//! The level, the PIN's salted digest and the count of wrong PINs are
//! security state rather than settings. They live in their own record,
//! which the device's store keeps as soon as it changes, apart from the
//! snapshot: `CMD_SAVE`, `CMD_RESTORE`, `CMD_CLEAR` and `CMD_RST` never
//! touch it, and only `CMD_FACTORY_RESET` erases it.
//!
//! Whether the PIN has been entered, and the one peer a Meet exchange
//! admitted, are live and never kept.

use sha2::{Digest, Sha256};
use umsh_ulcp::ids::limits as level;

/// Octets of random salt the PIN's digest is taken over.
pub const SALT_LEN: usize = crate::session::LIMITS_SALT_LEN;
/// Fewest digits a PIN has.
pub const PIN_MIN_LEN: usize = 4;
/// Most digits a PIN has.
pub const PIN_MAX_LEN: usize = 8;
/// Wrong PINs allowed before each further one imposes a wait.
pub const FREE_TRIES: u16 = 5;
/// The first wait, in seconds; each wrong PIN after it doubles it.
pub const FIRST_WAIT_S: u32 = 30;
/// The longest wait, in seconds.
pub const MAX_WAIT_S: u32 = 3600;
/// Largest record [`crate::Session::limits_to_keep`] lays out.
pub const LIMITS_RECORD_MAX: usize = 5 + SALT_LEN + DIGEST_LEN;

const DIGEST_LEN: usize = 32;
/// The record's layout. A record in any other is not this one's to read.
const RECORD_FORMAT: u8 = 1;

/// What entering a PIN at the device's own interface came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unlock {
    /// The limits are lifted until the device locks.
    Ok,
    /// Not the PIN, or there is no PIN to enter.
    Wrong,
    /// Too many wrong PINs: nothing is checked for this many more
    /// seconds.
    Wait(u32),
}

/// Whether `pin` is one `PROP_LIMITS_PIN` takes: 4 to 8 ASCII digits.
/// The empty value, which removes the PIN, is not a PIN.
pub fn valid_pin(pin: &[u8]) -> bool {
    (PIN_MIN_LEN..=PIN_MAX_LEN).contains(&pin.len()) && pin.iter().all(u8::is_ascii_digit)
}

/// The wait `failures` wrong PINs impose, in seconds.
pub const fn wait_after(failures: u16) -> u32 {
    if failures < FREE_TRIES {
        return 0;
    }
    let doublings = failures - FREE_TRIES;
    // 30 s doubled seven times is past the hour already.
    if doublings >= 7 {
        return MAX_WAIT_S;
    }
    let wait = FIRST_WAIT_S << doublings;
    if wait > MAX_WAIT_S { MAX_WAIT_S } else { wait }
}

/// No `Debug`: the salt and digest together are all an 8-digit PIN needs
/// to be found offline.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PinDigest {
    salt: [u8; SALT_LEN],
    digest: [u8; DIGEST_LEN],
}

impl PinDigest {
    fn of(salt: [u8; SALT_LEN], pin: &[u8]) -> Self {
        Self {
            salt,
            digest: digest(&salt, pin),
        }
    }

    /// Whether `pin` is this PIN, in time that does not depend on where
    /// the digests differ.
    fn matches(&self, pin: &[u8]) -> bool {
        let candidate = digest(&self.salt, pin);
        candidate
            .iter()
            .zip(&self.digest)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
    }
}

fn digest(salt: &[u8; SALT_LEN], pin: &[u8]) -> [u8; DIGEST_LEN] {
    let mut hash = Sha256::new();
    hash.update(salt);
    hash.update(pin);
    hash.finalize().into()
}

/// A `PROP_LIMITS_PIN` write waiting for the platform's salt. An empty
/// one removes the PIN. Its digits are zeroed when it is dropped.
pub(crate) struct PendingPin {
    pub(crate) tid: u8,
    digits: [u8; PIN_MAX_LEN],
    len: u8,
}

impl PendingPin {
    fn pin(&self) -> &[u8] {
        &self.digits[..usize::from(self.len)]
    }
}

impl Drop for PendingPin {
    fn drop(&mut self) {
        self.digits = [0; PIN_MAX_LEN];
        core::hint::black_box(&mut self.digits);
    }
}

/// What a PIN write applied but the store has not yet kept, so that a
/// store that refuses it leaves the PIN as it was.
#[derive(Clone, Copy)]
struct PinUndo {
    tid: u8,
    /// `None` when there was no salt, so nothing was applied.
    prior: Option<PriorPin>,
}

#[derive(Clone, Copy)]
struct PriorPin {
    pin: Option<PinDigest>,
    failures: u16,
    retry_at_ms: Option<u64>,
    changed: bool,
}

/// The limits, as the session holds them.
#[derive(Default)]
pub(crate) struct Limits {
    level: u8,
    pin: Option<PinDigest>,
    /// Wrong PINs since the last right one.
    failures: u16,
    /// When the wait the failures impose ends, on the session's clock.
    retry_at_ms: Option<u64>,
    /// Whether the PIN has been entered since the device last locked.
    unlocked: bool,
    /// The peer a just-completed Meet exchange admitted, which may be
    /// saved once while the peers are limited.
    admitted: Option<[u8; 32]>,
    /// Whether the record moved since the store last took it.
    changed: bool,
    pending: Option<PendingPin>,
    applied: Option<PinUndo>,
}

impl Limits {
    /// Take the store's record at boot, or the defaults with none. A wait
    /// the failures impose starts over at `now_ms`.
    pub(crate) fn hold(&mut self, stored: Option<&[u8]>, now_ms: u64) {
        *self = Self::default();
        if let Some(record) = stored.and_then(Record::decode) {
            self.level = record.level;
            self.pin = record.pin;
            self.failures = record.failures;
        }
        self.start_wait(now_ms);
    }

    pub(crate) fn level(&self) -> u8 {
        self.level
    }

    pub(crate) fn pin_set(&self) -> bool {
        self.pin.is_some()
    }

    pub(crate) fn unlocked(&self) -> bool {
        self.unlocked
    }

    /// Whether a write or command covered from `at` up may go ahead.
    pub(crate) fn allows(&self, at: u8) -> bool {
        at == level::OFF || self.level < at || self.unlocked
    }

    /// Whether saving `key` as a peer may go ahead while the peers are
    /// limited: it is saved already, or Meet admitted it.
    pub(crate) fn admits_peer(&self, key: &[u8; 32], saved: bool) -> bool {
        self.allows(level::SUPERVISED) || saved || self.admitted.as_ref() == Some(key)
    }

    /// A peer was saved: an admission for it is spent.
    pub(crate) fn peer_saved(&mut self, key: &[u8; 32]) {
        if self.admitted.as_ref() == Some(key) {
            self.admitted = None;
        }
    }

    pub(crate) fn admit(&mut self, key: [u8; 32]) {
        self.admitted = Some(key);
    }

    pub(crate) fn clear_admission(&mut self) {
        self.admitted = None;
    }

    /// The device locked: the limits are back, and an admission unspent
    /// is gone.
    pub(crate) fn relock(&mut self) {
        self.unlocked = false;
        self.admitted = None;
    }

    pub(crate) fn set_level(&mut self, new: u8) {
        if new != self.level {
            self.level = new;
            self.changed = true;
        }
    }

    /// Remove the PIN. The failures go with it.
    fn clear_pin(&mut self) {
        self.pin = None;
        self.reset_failures();
        self.changed = true;
    }

    /// Hold a PIN write, empty to remove the PIN, for the platform's salt;
    /// `false` if one is held already.
    pub(crate) fn stage_pin(&mut self, tid: u8, pin: &[u8]) -> bool {
        if self.pending.is_some() || self.applied.is_some() || pin.len() > PIN_MAX_LEN {
            return false;
        }
        let mut digits = [0; PIN_MAX_LEN];
        digits[..pin.len()].copy_from_slice(pin);
        self.pending = Some(PendingPin {
            tid,
            digits,
            len: pin.len() as u8,
        });
        true
    }

    /// Apply the staged write with its salt: set or remove the PIN, and
    /// start the failures over. True when the record must now be kept
    /// before the write is answered with [`Limits::settle_pin`]; false
    /// with no salt, or no write staged for `tid`.
    pub(crate) fn apply_pin(&mut self, tid: u8, salt: Option<[u8; SALT_LEN]>) -> bool {
        let Some(pending) = self.pending.as_ref().filter(|pending| pending.tid == tid) else {
            return false;
        };
        let prior = PriorPin {
            pin: self.pin,
            failures: self.failures,
            retry_at_ms: self.retry_at_ms,
            changed: self.changed,
        };
        let pin = match (pending.len, salt) {
            (0, _) => Some(None),
            (_, Some(salt)) => Some(Some(PinDigest::of(salt, pending.pin()))),
            (_, None) => None,
        };
        // Dropping it in place zeroes the digits where they were held.
        self.pending = None;
        let applied = match pin {
            Some(None) => {
                self.clear_pin();
                true
            }
            Some(Some(digest)) => {
                self.pin = Some(digest);
                self.reset_failures();
                self.changed = true;
                true
            }
            None => false,
        };
        self.applied = Some(PinUndo {
            tid,
            prior: applied.then_some(prior),
        });
        applied
    }

    /// The store kept the applied write, or refused it and the PIN is
    /// as it was. Returns whether the write took, or `None` if none was
    /// applied for `tid`.
    pub(crate) fn settle_pin(&mut self, tid: u8, kept: bool) -> Option<bool> {
        let undo = self.applied.take_if(|undo| undo.tid == tid)?;
        let Some(prior) = undo.prior else {
            return Some(false);
        };
        if !kept {
            self.pin = prior.pin;
            self.failures = prior.failures;
            self.retry_at_ms = prior.retry_at_ms;
            self.changed = prior.changed;
        }
        Some(kept)
    }

    pub(crate) fn unlock(&mut self, pin: &[u8], now_ms: u64) -> Unlock {
        if self.level == level::OFF {
            return Unlock::Ok;
        }
        if let Some(at) = self.retry_at_ms {
            if now_ms < at {
                return Unlock::Wait((at - now_ms).div_ceil(1000) as u32);
            }
            self.retry_at_ms = None;
        }
        let Some(stored) = self.pin else {
            return Unlock::Wrong;
        };
        if stored.matches(pin) {
            if self.failures != 0 {
                self.reset_failures();
                self.changed = true;
            }
            self.unlocked = true;
            return Unlock::Ok;
        }
        self.failures = self.failures.saturating_add(1);
        self.changed = true;
        self.start_wait(now_ms);
        Unlock::Wrong
    }

    /// Seconds until a PIN is checked again, 0 if one would be now.
    pub(crate) fn wait_s(&self, now_ms: u64) -> u32 {
        match self.retry_at_ms {
            Some(at) if now_ms < at => (at - now_ms).div_ceil(1000) as u32,
            _ => 0,
        }
    }

    pub(crate) fn to_keep(&self, out: &mut [u8]) -> Option<usize> {
        if !self.changed {
            return None;
        }
        Record {
            level: self.level,
            pin: self.pin,
            failures: self.failures,
        }
        .encode(out)
    }

    pub(crate) fn kept(&mut self) {
        self.changed = false;
    }

    fn reset_failures(&mut self) {
        self.failures = 0;
        self.retry_at_ms = None;
    }

    fn start_wait(&mut self, now_ms: u64) {
        let wait = wait_after(self.failures);
        self.retry_at_ms = (wait > 0).then(|| now_ms.saturating_add(u64::from(wait) * 1000));
    }
}

/// What the store keeps: the format, the level, the failures as a
/// big-endian UINT16, whether there is a PIN, and its salt and digest.
struct Record {
    level: u8,
    pin: Option<PinDigest>,
    failures: u16,
}

impl Record {
    fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let len = if self.pin.is_some() {
            LIMITS_RECORD_MAX
        } else {
            5
        };
        let out = out.get_mut(..len)?;
        out[0] = RECORD_FORMAT;
        out[1] = self.level;
        out[2..4].copy_from_slice(&self.failures.to_be_bytes());
        out[4] = self.pin.is_some() as u8;
        if let Some(pin) = &self.pin {
            out[5..5 + SALT_LEN].copy_from_slice(&pin.salt);
            out[5 + SALT_LEN..].copy_from_slice(&pin.digest);
        }
        Some(len)
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let [RECORD_FORMAT, level, hi, lo, has_pin, rest @ ..] = bytes else {
            return None;
        };
        if *level > level::MAX {
            return None;
        }
        let pin = match (*has_pin, rest.len()) {
            (0, 0) => None,
            (1, len) if len == SALT_LEN + DIGEST_LEN => Some(PinDigest {
                salt: rest[..SALT_LEN].try_into().ok()?,
                digest: rest[SALT_LEN..].try_into().ok()?,
            }),
            _ => return None,
        };
        Some(Self {
            level: *level,
            pin,
            failures: u16::from_be_bytes([*hi, *lo]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: [u8; SALT_LEN] = [7; SALT_LEN];

    fn with_pin(pin: &[u8], at: u8) -> Limits {
        let mut limits = Limits::default();
        assert!(limits.stage_pin(1, pin));
        assert!(limits.apply_pin(1, Some(SALT)));
        assert_eq!(limits.settle_pin(1, true), Some(true));
        limits.set_level(at);
        limits
    }

    #[test]
    fn pins_are_four_to_eight_digits() {
        assert!(valid_pin(b"0123"));
        assert!(valid_pin(b"01234567"));
        assert!(!valid_pin(b"123"));
        assert!(!valid_pin(b"123456789"));
        assert!(!valid_pin(b"12a4"));
        assert!(!valid_pin(b""));
    }

    #[test]
    fn five_tries_are_free_then_the_wait_doubles_to_an_hour() {
        assert_eq!(wait_after(0), 0);
        assert_eq!(wait_after(4), 0);
        assert_eq!(wait_after(5), 30);
        assert_eq!(wait_after(6), 60);
        assert_eq!(wait_after(11), 1920);
        assert_eq!(wait_after(12), 3600);
        assert_eq!(wait_after(u16::MAX), 3600);
    }

    #[test]
    fn the_right_pin_unlocks_and_starts_the_count_over() {
        let mut limits = with_pin(b"0123", level::SETTINGS);
        assert!(!limits.allows(level::SETTINGS));
        assert_eq!(limits.unlock(b"123", 0), Unlock::Wrong);
        assert_eq!(limits.failures, 1);
        assert_eq!(limits.unlock(b"0123", 0), Unlock::Ok);
        assert_eq!(limits.failures, 0);
        assert!(limits.allows(level::SUPERVISED));
        limits.relock();
        assert!(!limits.allows(level::SETTINGS));
    }

    #[test]
    fn wrong_pins_past_the_free_ones_wait() {
        let mut limits = with_pin(b"0123", level::SETTINGS);
        for _ in 0..4 {
            assert_eq!(limits.unlock(b"9999", 0), Unlock::Wrong);
            assert_eq!(limits.wait_s(0), 0);
        }
        assert_eq!(limits.unlock(b"9999", 0), Unlock::Wrong);
        assert_eq!(limits.wait_s(0), 30);
        // Nothing is checked while waiting, the right PIN included.
        assert_eq!(limits.unlock(b"0123", 29_001), Unlock::Wait(1));
        assert_eq!(limits.unlock(b"9999", 30_000), Unlock::Wrong);
        assert_eq!(limits.wait_s(30_000), 60);
        assert_eq!(limits.unlock(b"0123", 90_000), Unlock::Ok);
    }

    #[test]
    fn a_restart_starts_the_wait_over() {
        let mut limits = with_pin(b"0123", level::SETTINGS);
        for hour in 0..6 {
            assert_eq!(limits.unlock(b"9999", hour * 3_600_000), Unlock::Wrong);
        }
        let mut record = [0; LIMITS_RECORD_MAX];
        let len = limits.to_keep(&mut record).expect("changed");
        let mut booted = Limits::default();
        booted.hold(Some(&record[..len]), 5_000);
        assert_eq!(booted.level(), level::SETTINGS);
        assert!(booted.pin_set());
        assert!(!booted.unlocked());
        assert_eq!(booted.wait_s(5_000), 60);
        assert_eq!(booted.unlock(b"0123", 65_000), Unlock::Ok);
    }

    #[test]
    fn with_no_pin_nothing_unlocks_and_nothing_counts() {
        let mut limits = Limits::default();
        limits.set_level(level::SUPERVISED);
        assert_eq!(limits.unlock(b"", 0), Unlock::Wrong);
        assert_eq!(limits.unlock(b"0000", 0), Unlock::Wrong);
        assert_eq!(limits.failures, 0);
        limits.set_level(level::OFF);
        assert_eq!(limits.unlock(b"", 0), Unlock::Ok);
    }

    #[test]
    fn the_record_round_trips_and_refuses_what_it_cannot_read() {
        let limits = with_pin(b"55555555", level::SUPERVISED);
        let mut record = [0; LIMITS_RECORD_MAX];
        let len = limits.to_keep(&mut record).unwrap();
        assert_eq!(len, LIMITS_RECORD_MAX);
        let mut booted = Limits::default();
        booted.hold(Some(&record[..len]), 0);
        assert!(booted.pin == limits.pin);
        assert_eq!(booted.level, level::SUPERVISED);
        assert!(!booted.changed, "what the store gave back is kept");

        let mut bare = Limits::default();
        bare.set_level(level::SETTINGS);
        let len = bare.to_keep(&mut record).unwrap();
        assert_eq!(len, 5);

        for bad in [
            &[][..],
            &[2, 0, 0, 0, 0],
            &[RECORD_FORMAT, 3, 0, 0, 0],
            &[RECORD_FORMAT, 1, 0, 0, 1],
            &[RECORD_FORMAT, 1, 0, 0, 0, 9],
        ] {
            assert!(Record::decode(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn an_admission_is_spent_once() {
        let mut limits = with_pin(b"0123", level::SUPERVISED);
        let met = [1; 32];
        let other = [2; 32];
        assert!(!limits.admits_peer(&met, false));
        limits.admit(met);
        assert!(limits.admits_peer(&met, false));
        assert!(!limits.admits_peer(&other, false));
        assert!(limits.admits_peer(&other, true), "saved already");
        limits.peer_saved(&met);
        assert!(!limits.admits_peer(&met, false));
        limits.admit(met);
        limits.relock();
        assert!(!limits.admits_peer(&met, false));
    }

    #[test]
    fn a_pin_the_store_refuses_leaves_the_old_one() {
        let mut limits = with_pin(b"0123", level::SETTINGS);
        assert_eq!(limits.unlock(b"9999", 0), Unlock::Wrong);
        limits.kept();
        assert!(limits.stage_pin(2, b"4567"));
        assert!(limits.apply_pin(2, Some([9; SALT_LEN])));
        assert_eq!(limits.failures, 0);
        assert_eq!(limits.settle_pin(2, false), Some(false));
        assert_eq!(limits.failures, 1);
        assert!(!limits.changed, "nothing owed the store");
        assert_eq!(limits.unlock(b"0123", 0), Unlock::Ok);

        // Nor does a removal it refuses remove anything.
        assert!(limits.stage_pin(3, b""));
        assert!(limits.apply_pin(3, None));
        assert!(!limits.pin_set());
        assert_eq!(limits.settle_pin(3, false), Some(false));
        assert!(limits.pin_set());

        // With no salt, nothing is applied.
        assert!(limits.stage_pin(4, b"4567"));
        assert!(!limits.apply_pin(4, None));
        assert_eq!(limits.settle_pin(4, true), Some(false));
        assert!(limits.pending.is_none() && limits.applied.is_none());
    }

    #[test]
    fn the_salt_makes_the_digest() {
        let a = PinDigest::of([1; SALT_LEN], b"1234");
        let b = PinDigest::of([2; SALT_LEN], b"1234");
        assert_ne!(a.digest, b.digest);
        assert!(a.matches(b"1234"));
        assert!(!a.matches(b"12345"));
    }
}
