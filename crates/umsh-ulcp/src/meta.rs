//! `STR_PHY_RAW` metadata envelopes.
//!
//! The metadata trails the packet data in `CMD_STR_SEND` /
//! `CMD_STR_RECV` payloads and may be absent entirely; decoding an
//! empty slice yields the defaults.

use core::num::NonZeroU8;

/// `TX_POWER` value requesting the radio's default power.
pub const TX_POWER_DEFAULT: i8 = 0x7F;
/// `TX_POWER` value requesting maximum power.
pub const TX_POWER_MAX: i8 = 0x7E;

/// `TX_FLAGS` bit: do not use CCA (or the equivalent LoRa mechanism).
pub const TX_FLAG_NOCCA: u8 = 1 << 0;
/// `TX_FLAGS` bit: send even if it would exceed the duty-cycle limit.
pub const TX_FLAG_NODUTY: u8 = 1 << 1;
/// `TX_FLAGS` bit: [`TX_FLAG_NOCCA`] applies only to a transmission that
/// begins before `TX_NOCCA_UNTIL`, on the device's reception clock.
pub const TX_FLAG_NOCCA_UNTIL: u8 = 1 << 2;

/// `RX_FLAGS` bit: the frame was held in the inbound queue and is being
/// delivered by `CMD_QUEUE_DRAIN`.
pub const RX_FLAG_BUFFERED: u8 = 1 << 0;
/// `RX_FLAGS` bit: the device already transmitted a MAC ack for this frame
/// on the host's behalf; the host must not ack it again.
pub const RX_FLAG_ACKED: u8 = 1 << 1;
/// `RX_FLAGS` bit: the device transmitted this frame itself and is
/// delivering a copy. `RX_RSSI` and `RX_SNR` carry their unsupported
/// sentinels, since a transmitter measures nothing.
pub const RX_FLAG_SELF_TX: u8 = 1 << 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaError {
    /// The metadata was present but shorter than its wire format.
    Truncated,
    /// The output buffer cannot hold the encoded metadata.
    BufferTooSmall,
}

/// Transmit metadata for `Send` on `STR_PHY_RAW`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxMeta {
    /// Transmit power override in dBm, or one of [`TX_POWER_DEFAULT`]
    /// and [`TX_POWER_MAX`].
    pub power: i8,
    /// Combination of the `TX_FLAG_*` bits.
    pub flags: u8,
    /// `TX_NOCCA_UNTIL`: a time on the device's reception clock, the one
    /// [`BufferedRxMeta::rx_end_ms`] is read on. Encoded when present;
    /// read only under [`TX_FLAG_NOCCA_UNTIL`].
    pub nocca_until: Option<u32>,
}

/// How the device treats the channel before a transmission, as its
/// [`TxMeta`] asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxCca {
    /// Use CCA.
    Sense,
    /// Skip CCA.
    Skip,
    /// Skip CCA only for a transmission that begins before this time on
    /// the device's reception clock.
    SkipUntil(u32),
}

impl Default for TxMeta {
    fn default() -> Self {
        Self {
            power: TX_POWER_DEFAULT,
            flags: 0,
            nocca_until: None,
        }
    }
}

impl TxMeta {
    /// The length of `TX_POWER` and `TX_FLAGS`, all a frame without
    /// `TX_NOCCA_UNTIL` carries.
    pub const WIRE_LEN: usize = 2;
    /// The length with `TX_NOCCA_UNTIL`.
    pub const MAX_WIRE_LEN: usize = Self::WIRE_LEN + 4;

    /// The `TX_POWER` that asks the device for `power_dbm` in dBm, or for
    /// its default power when `None`. The top two values are sentinels; the
    /// device clamps the rest to its radio's range.
    pub fn power_for(power_dbm: Option<i8>) -> i8 {
        power_dbm.map_or(TX_POWER_DEFAULT, |dbm| dbm.min(TX_POWER_MAX - 1))
    }

    /// Ask to skip CCA only before `until` on the device's reception
    /// clock. Both flags are set, so a device that predates
    /// [`TX_FLAG_NOCCA_UNTIL`] skips CCA as for `TX_FLAG_NOCCA` alone.
    pub fn skip_cca_until(self, until: u32) -> Self {
        Self {
            flags: self.flags | TX_FLAG_NOCCA | TX_FLAG_NOCCA_UNTIL,
            nocca_until: Some(until),
            ..self
        }
    }

    /// What the device does about CCA for this transmission.
    pub fn cca(&self) -> TxCca {
        if self.flags & TX_FLAG_NOCCA == 0 {
            TxCca::Sense
        } else if self.flags & TX_FLAG_NOCCA_UNTIL == 0 {
            TxCca::Skip
        } else {
            // The flag without its time asks for nothing a device can
            // honor, so the device listens.
            self.nocca_until.map_or(TxCca::Sense, TxCca::SkipUntil)
        }
    }

    pub fn encode(self, out: &mut [u8]) -> Result<usize, MetaError> {
        let len = if self.nocca_until.is_some() {
            Self::MAX_WIRE_LEN
        } else {
            Self::WIRE_LEN
        };
        let Some(out) = out.get_mut(..len) else {
            return Err(MetaError::BufferTooSmall);
        };
        out[0] = self.power as u8;
        out[1] = self.flags;
        if let Some(until) = self.nocca_until {
            out[Self::WIRE_LEN..].copy_from_slice(&until.to_le_bytes());
        }
        Ok(len)
    }

    pub fn decode(input: &[u8]) -> Result<Self, MetaError> {
        match input {
            [] => Ok(Self::default()),
            [power, flags, rest @ ..] => Ok(Self {
                power: *power as i8,
                flags: *flags,
                nocca_until: match rest {
                    [] => None,
                    [a, b, c, d, ..] => Some(u32::from_le_bytes([*a, *b, *c, *d])),
                    _ => return Err(MetaError::Truncated),
                },
            }),
            _ => Err(MetaError::Truncated),
        }
    }
}

/// Receive metadata for `Recv` on `STR_PHY_RAW`.
///
/// Each field has a wire-level "not supported" sentinel, mapped to
/// `None` here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxMeta {
    /// RSSI in dBm. On the wire this is the negated RSSI as a `u8`,
    /// with `0xFF` meaning unsupported, so only values in `-254..=0`
    /// are representable; `encode` clamps to that range.
    pub rssi_dbm: Option<i16>,
    /// Link-quality indicator, 1 (worst) to 255 (perfect).
    pub lqi: Option<NonZeroU8>,
    /// Signal-to-noise ratio in centibels. The wire sentinel `0x8000`
    /// (`i16::MIN`, -3276.8 dB) means unsupported. No real link can
    /// report that value, so every genuine measurement round-trips
    /// without distortion.
    pub snr_cb: Option<i16>,
}

impl RxMeta {
    pub const WIRE_LEN: usize = 4;

    pub fn encode(self, out: &mut [u8]) -> Result<usize, MetaError> {
        if out.len() < Self::WIRE_LEN {
            return Err(MetaError::BufferTooSmall);
        }
        out[0] = match self.rssi_dbm {
            None => 0xFF,
            Some(rssi) => rssi.saturating_neg().clamp(0, 254) as u8,
        };
        out[1] = self.lqi.map(NonZeroU8::get).unwrap_or(0);
        // `i16::MIN` is the "unsupported" sentinel; it is physically
        // unreachable as a real SNR, so no genuine reading needs nudging.
        let snr = self.snr_cb.unwrap_or(i16::MIN);
        out[2..4].copy_from_slice(&snr.to_le_bytes());
        Ok(Self::WIRE_LEN)
    }

    pub fn decode(input: &[u8]) -> Result<Self, MetaError> {
        match input {
            [] => Ok(Self::default()),
            [rssi, lqi, snr_lo, snr_hi, ..] => {
                let snr = i16::from_le_bytes([*snr_lo, *snr_hi]);
                Ok(Self {
                    rssi_dbm: (*rssi != 0xFF).then(|| -i16::from(*rssi)),
                    lqi: NonZeroU8::new(*lqi),
                    snr_cb: (snr != i16::MIN).then_some(snr),
                })
            }
            _ => Err(MetaError::Truncated),
        }
    }
}

/// `Recv` metadata extended with the full protocol's trailing fields
/// (`RX_FLAGS`, `RX_AGE`, `RX_END`).
///
/// Live deliveries may omit the trailing fields entirely (`RX_FLAGS` and
/// `RX_AGE` decode as zero, `RX_END` as absent), keeping the encoding
/// byte-compatible with the minimal protocol. Truncation is legal only at
/// field boundaries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BufferedRxMeta {
    pub rx: RxMeta,
    /// Combination of the `RX_FLAG_*` bits.
    pub flags: u8,
    /// Seconds between reception and delivery; zero for live delivery.
    pub age_s: u32,
    /// `RX_END`: when the frame finished arriving, in milliseconds on the
    /// device's reception clock, which wraps at 2^32. Meaningful only to
    /// the device that delivered it, as the base of a
    /// [`TxMeta::nocca_until`]; `None` when the device gives none.
    pub rx_end_ms: Option<u32>,
}

impl BufferedRxMeta {
    /// The length through `RX_AGE`: all a delivery without `RX_END`
    /// carries, and all that may be relayed beyond the link it arrived on.
    pub const WIRE_LEN: usize = RxMeta::WIRE_LEN + 5;
    /// The length with `RX_END`.
    pub const MAX_WIRE_LEN: usize = Self::WIRE_LEN + 4;

    pub fn encode(self, out: &mut [u8]) -> Result<usize, MetaError> {
        let len = if self.rx_end_ms.is_some() {
            Self::MAX_WIRE_LEN
        } else {
            Self::WIRE_LEN
        };
        let Some(out) = out.get_mut(..len) else {
            return Err(MetaError::BufferTooSmall);
        };
        self.rx.encode(out)?;
        out[RxMeta::WIRE_LEN] = self.flags;
        out[RxMeta::WIRE_LEN + 1..Self::WIRE_LEN].copy_from_slice(&self.age_s.to_le_bytes());
        if let Some(rx_end_ms) = self.rx_end_ms {
            out[Self::WIRE_LEN..].copy_from_slice(&rx_end_ms.to_le_bytes());
        }
        Ok(len)
    }

    pub fn decode(input: &[u8]) -> Result<Self, MetaError> {
        let rx = RxMeta::decode(input)?;
        let trailer = input.get(RxMeta::WIRE_LEN..).unwrap_or(&[]);
        let (flags, age_s, rx_end_ms) = match trailer {
            [] => (0, 0, None),
            [flags] => (*flags, 0, None),
            [flags, a, b, c, d, end @ ..] => (
                *flags,
                u32::from_le_bytes([*a, *b, *c, *d]),
                match end {
                    [] => None,
                    [a, b, c, d, ..] => Some(u32::from_le_bytes([*a, *b, *c, *d])),
                    _ => return Err(MetaError::Truncated),
                },
            ),
            _ => return Err(MetaError::Truncated),
        };
        Ok(Self {
            rx,
            flags,
            age_s,
            rx_end_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frames_power_never_reads_as_a_sentinel() {
        assert_eq!(TxMeta::power_for(None), TX_POWER_DEFAULT);
        assert_eq!(TxMeta::power_for(Some(-9)), -9);
        assert_eq!(TxMeta::power_for(Some(TX_POWER_MAX)), TX_POWER_MAX - 1);
        assert_eq!(TxMeta::power_for(Some(TX_POWER_DEFAULT)), TX_POWER_MAX - 1);
    }

    #[test]
    fn tx_round_trip() {
        let meta = TxMeta {
            power: 22,
            flags: TX_FLAG_NODUTY,
            nocca_until: None,
        };
        let mut buf = [0u8; TxMeta::WIRE_LEN];
        assert_eq!(meta.encode(&mut buf).unwrap(), TxMeta::WIRE_LEN);
        assert_eq!(buf, [22, 0x02]);
        assert_eq!(TxMeta::decode(&buf).unwrap(), meta);
    }

    #[test]
    fn tx_absent_is_default() {
        assert_eq!(TxMeta::decode(&[]).unwrap(), TxMeta::default());
        assert_eq!(TxMeta::default().power, TX_POWER_DEFAULT);
        assert_eq!(TxMeta::decode(&[0x00]), Err(MetaError::Truncated));
    }

    #[test]
    fn rx_round_trip() {
        let meta = RxMeta {
            rssi_dbm: Some(-91),
            lqi: NonZeroU8::new(200),
            snr_cb: Some(-53),
        };
        let mut buf = [0u8; RxMeta::WIRE_LEN];
        meta.encode(&mut buf).unwrap();
        // Spec example: RSSI -91 encodes as 91.
        assert_eq!(buf[0], 91);
        assert_eq!(RxMeta::decode(&buf).unwrap(), meta);
    }

    #[test]
    fn rx_rssi_extremes_clamp() {
        let mut buf = [0u8; RxMeta::WIRE_LEN];
        for (rssi, octet) in [(i16::MIN, 254), (i16::MAX, 0), (-300, 254)] {
            RxMeta {
                rssi_dbm: Some(rssi),
                ..RxMeta::default()
            }
            .encode(&mut buf)
            .unwrap();
            assert_eq!(buf[0], octet);
        }
    }

    #[test]
    fn rx_sentinels() {
        let mut buf = [0u8; RxMeta::WIRE_LEN];
        RxMeta::default().encode(&mut buf).unwrap();
        // SNR sentinel is i16::MIN (0x8000), little-endian.
        assert_eq!(buf, [0xFF, 0x00, 0x00, 0x80]);
        assert_eq!(RxMeta::decode(&buf).unwrap(), RxMeta::default());
        assert_eq!(RxMeta::decode(&[]).unwrap(), RxMeta::default());
        assert_eq!(RxMeta::decode(&[91, 0, 0]), Err(MetaError::Truncated));
    }

    #[test]
    fn buffered_round_trip_and_boundary_truncation() {
        let meta = BufferedRxMeta {
            rx: RxMeta {
                rssi_dbm: Some(-101),
                lqi: NonZeroU8::new(17),
                snr_cb: Some(-22),
            },
            flags: RX_FLAG_BUFFERED | RX_FLAG_ACKED,
            age_s: 3_601,
            rx_end_ms: None,
        };
        let mut buf = [0u8; BufferedRxMeta::WIRE_LEN];
        assert_eq!(meta.encode(&mut buf).unwrap(), BufferedRxMeta::WIRE_LEN);
        assert_eq!(BufferedRxMeta::decode(&buf).unwrap(), meta);

        // Truncation at each legal field boundary: absent fields are zero.
        assert_eq!(
            BufferedRxMeta::decode(&[]).unwrap(),
            BufferedRxMeta::default()
        );
        let base_only = BufferedRxMeta::decode(&buf[..RxMeta::WIRE_LEN]).unwrap();
        assert_eq!(base_only.rx, meta.rx);
        assert_eq!((base_only.flags, base_only.age_s), (0, 0));
        let with_flags = BufferedRxMeta::decode(&buf[..RxMeta::WIRE_LEN + 1]).unwrap();
        assert_eq!(with_flags.flags, meta.flags);
        assert_eq!(with_flags.age_s, 0);

        // Truncation mid-RX_AGE is malformed.
        for len in RxMeta::WIRE_LEN + 2..BufferedRxMeta::WIRE_LEN {
            assert_eq!(
                BufferedRxMeta::decode(&buf[..len]),
                Err(MetaError::Truncated)
            );
        }
    }

    #[test]
    fn buffered_decode_matches_minimal_live_encoding() {
        // A live minimal-protocol RxMeta decodes as a BufferedRxMeta with
        // zero flags and age: the encodings stay byte-compatible.
        let rx = RxMeta {
            rssi_dbm: Some(-91),
            lqi: None,
            snr_cb: Some(55),
        };
        let mut buf = [0u8; RxMeta::WIRE_LEN];
        rx.encode(&mut buf).unwrap();
        let buffered = BufferedRxMeta::decode(&buf).unwrap();
        assert_eq!(
            buffered,
            BufferedRxMeta {
                rx,
                flags: 0,
                age_s: 0,
                rx_end_ms: None,
            }
        );
    }

    #[test]
    fn rx_snr_negative_one_round_trips() {
        // -0.1 dB used to collide with the old 0xFFFF sentinel; with the
        // i16::MIN sentinel it survives a round trip unchanged.
        let meta = RxMeta {
            rssi_dbm: Some(0),
            lqi: None,
            snr_cb: Some(-1),
        };
        let mut buf = [0u8; RxMeta::WIRE_LEN];
        meta.encode(&mut buf).unwrap();
        assert_eq!(RxMeta::decode(&buf).unwrap().snr_cb, Some(-1));
    }

    #[test]
    fn nocca_until_round_trips_and_reads_as_its_cca() {
        let meta = TxMeta::default().skip_cca_until(0xDEAD_BEEF);
        let mut buf = [0u8; TxMeta::MAX_WIRE_LEN];
        assert_eq!(meta.encode(&mut buf).unwrap(), TxMeta::MAX_WIRE_LEN);
        assert_eq!(
            buf,
            [
                TX_POWER_DEFAULT as u8,
                TX_FLAG_NOCCA | TX_FLAG_NOCCA_UNTIL,
                0xEF,
                0xBE,
                0xAD,
                0xDE
            ]
        );
        let decoded = TxMeta::decode(&buf).unwrap();
        assert_eq!(decoded, meta);
        assert_eq!(decoded.cca(), TxCca::SkipUntil(0xDEAD_BEEF));
        // A device that reads only the first two fields sees plain NOCCA.
        assert_eq!(decoded.flags & TX_FLAG_NOCCA, TX_FLAG_NOCCA);

        // Without the time it encodes no longer than before, and a buffer
        // too short for the time is refused.
        let mut short = [0u8; TxMeta::WIRE_LEN];
        assert_eq!(TxMeta::default().encode(&mut short), Ok(TxMeta::WIRE_LEN));
        assert_eq!(meta.encode(&mut short), Err(MetaError::BufferTooSmall));

        // Truncation inside the time is malformed.
        for len in TxMeta::WIRE_LEN + 1..TxMeta::MAX_WIRE_LEN {
            assert_eq!(TxMeta::decode(&buf[..len]), Err(MetaError::Truncated));
        }
    }

    #[test]
    fn cca_follows_the_flags() {
        let with = |flags, nocca_until| TxMeta {
            flags,
            nocca_until,
            ..TxMeta::default()
        };
        assert_eq!(with(0, None).cca(), TxCca::Sense);
        assert_eq!(with(TX_FLAG_NOCCA, None).cca(), TxCca::Skip);
        // The time is read only under its flag.
        assert_eq!(with(TX_FLAG_NOCCA, Some(5)).cca(), TxCca::Skip);
        // The flag has no effect without TX_FLAG_NOCCA.
        assert_eq!(with(TX_FLAG_NOCCA_UNTIL, Some(5)).cca(), TxCca::Sense);
        // The flag without its time listens.
        assert_eq!(
            with(TX_FLAG_NOCCA | TX_FLAG_NOCCA_UNTIL, None).cca(),
            TxCca::Sense
        );
    }

    #[test]
    fn rx_end_round_trips_and_absence_is_not_zero() {
        let meta = BufferedRxMeta {
            rx: RxMeta {
                rssi_dbm: Some(-91),
                lqi: None,
                snr_cb: Some(55),
            },
            flags: 0,
            age_s: 0,
            rx_end_ms: Some(0),
        };
        let mut buf = [0u8; BufferedRxMeta::MAX_WIRE_LEN];
        assert_eq!(meta.encode(&mut buf).unwrap(), BufferedRxMeta::MAX_WIRE_LEN);
        assert_eq!(BufferedRxMeta::decode(&buf).unwrap(), meta);

        // Cut at RX_AGE, the time is absent rather than zero.
        let cut = BufferedRxMeta::decode(&buf[..BufferedRxMeta::WIRE_LEN]).unwrap();
        assert_eq!(cut.rx_end_ms, None);
        assert_eq!(
            BufferedRxMeta {
                rx_end_ms: None,
                ..cut
            },
            BufferedRxMeta {
                rx_end_ms: None,
                ..meta
            }
        );

        // Truncation inside RX_END is malformed.
        for len in BufferedRxMeta::WIRE_LEN + 1..BufferedRxMeta::MAX_WIRE_LEN {
            assert_eq!(
                BufferedRxMeta::decode(&buf[..len]),
                Err(MetaError::Truncated)
            );
        }
        let mut short = [0u8; BufferedRxMeta::WIRE_LEN];
        assert_eq!(meta.encode(&mut short), Err(MetaError::BufferTooSmall));
    }
}
