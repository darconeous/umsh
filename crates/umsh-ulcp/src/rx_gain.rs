//! Receive-gain settings: `PROP_PHY_RX_GAIN` picks one, and
//! `PROP_PHY_RX_GAINS` lists what a device has.

/// The setting that `requested` selects: the highest that does not exceed
/// it, or the lowest if they all do. `settings` ascends; `None` if empty.
pub fn choose(settings: impl IntoIterator<Item = i8>, requested: i8) -> Option<i8> {
    let mut settings = settings.into_iter();
    let lowest = settings.next()?;
    Some(
        settings
            .take_while(|&setting| setting <= requested)
            .last()
            .unwrap_or(lowest),
    )
}

/// The gain settings a device has, in dB, and which one it starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxGains {
    settings: &'static [i8],
    default_db: i8,
}

impl RxGains {
    /// A device with no gain to choose, which has neither property.
    pub const NONE: Self = Self {
        settings: &[],
        default_db: 0,
    };

    /// `settings` ascends and has `default_db` in it.
    pub const fn new(settings: &'static [i8], default_db: i8) -> Self {
        let mut has_default = false;
        let mut i = 0;
        while i < settings.len() {
            assert!(
                i == 0 || settings[i - 1] < settings[i],
                "gain settings ascend"
            );
            has_default |= settings[i] == default_db;
            i += 1;
        }
        assert!(has_default, "the default gain is one of the settings");
        Self {
            settings,
            default_db,
        }
    }

    pub const fn settings(&self) -> &'static [i8] {
        self.settings
    }

    /// The setting a device uses until another is chosen, or `None` where
    /// there is nothing to choose.
    pub const fn default_db(&self) -> Option<i8> {
        if self.settings.is_empty() {
            None
        } else {
            Some(self.default_db)
        }
    }

    /// The setting that `requested` [selects](choose).
    pub fn choose(&self, requested: i8) -> Option<i8> {
        choose(self.settings.iter().copied(), requested)
    }
}

/// The settings in a `PROP_PHY_RX_GAINS` value.
pub fn decode(value: &[u8]) -> impl ExactSizeIterator<Item = i8> + Clone + '_ {
    value.iter().map(|&byte| byte as i8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_selects_the_highest_setting_it_covers() {
        const GAINS: RxGains = RxGains::new(&[-2, 3, 23, 26], 23);
        for (requested, selected) in [
            (i8::MIN, -2),
            (-2, -2),
            (2, -2),
            (3, 3),
            (22, 3),
            (23, 23),
            (25, 23),
            (26, 26),
            (i8::MAX, 26),
        ] {
            assert_eq!(GAINS.choose(requested), Some(selected), "{requested}");
        }
        assert_eq!(GAINS.default_db(), Some(23));
    }

    #[test]
    fn nothing_selects_nothing() {
        assert_eq!(RxGains::NONE.choose(0), None);
        assert_eq!(RxGains::NONE.default_db(), None);
    }
}
