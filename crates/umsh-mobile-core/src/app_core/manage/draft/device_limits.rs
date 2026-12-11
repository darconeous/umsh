//! How far the device's own interface is limited. The PIN that lifts the
//! limits there is write-only and set on its own, never through a draft.

use umsh_ulcp::ids::{limits as limit_level, prop};

use super::{Fold, Source, choice, rebased};
use crate::app_core::manage::records::MobileDeviceLimitsDraft;

/// The levels a picker offers, lowest first.
pub(super) const LEVELS: [i64; 3] = [
    limit_level::OFF as i64,
    limit_level::SETTINGS as i64,
    limit_level::SUPERVISED as i64,
];

pub(super) fn build(source: &Source<'_>) -> MobileDeviceLimitsDraft {
    MobileDeviceLimitsDraft {
        reading_revision: source.revision(),
        level: choice(prop::LIMITS, source.held().limits),
    }
}

pub(super) fn rebase(
    fresh: MobileDeviceLimitsDraft,
    old: &MobileDeviceLimitsDraft,
) -> MobileDeviceLimitsDraft {
    MobileDeviceLimitsDraft {
        reading_revision: fresh.reading_revision,
        level: rebased(fresh.level, &old.level),
    }
}

pub(super) fn fold(draft: &MobileDeviceLimitsDraft, fold: &mut Fold) {
    // A level the device does not define is refused by the encoder, and
    // so lands on the row as out of range.
    fold.choice(&draft.level, |desired, value: u8| {
        desired.limits = Some(value);
    });
}

/// Whether `pin` can be written as the Limits PIN: 4 to 8 ASCII digits,
/// or empty for none. Judged as the device judges it.
#[uniffi::export]
pub fn limits_pin_acceptable(pin: String) -> bool {
    pin.is_empty() || umsh_ulcp_device::limits::valid_pin(pin.as_bytes())
}
