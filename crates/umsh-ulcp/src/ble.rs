//! The Bluetooth link enumeration (`PROP_BLE_LINK`) and the identity
//! address (`PROP_BLE_ADDRESS`).
//!
//! The link's value is a single octet naming how far the device's
//! Bluetooth transport has got with whoever is on the other end of it.
//! Being connected and being attached are different claims: a central can
//! hold the device's one peripheral slot without ever opening a ULCP
//! session on it, and telling those apart is the difference between "a
//! host is talking to this device" and "something is sitting on its
//! Bluetooth".

/// `PROP_BLE_LINK` states.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BleLinkState {
    /// `BLE_LINK_NONE`—nothing is connected over Bluetooth.
    #[default]
    None = 0,
    /// `BLE_LINK_CONNECTED`—a central holds a connection but has not
    /// opened a ULCP session on it.
    Connected = 1,
    /// `BLE_LINK_ATTACHED`—a host is attached and running ULCP over
    /// Bluetooth.
    Attached = 2,
}

impl BleLinkState {
    /// The wire code for this state.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Strict conversion from a wire octet.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Connected),
            2 => Some(Self::Attached),
            _ => None,
        }
    }

    /// Whether anything at all holds a Bluetooth connection to the
    /// device, attached or not.
    pub const fn is_connected(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Whether a host is attached over Bluetooth, which is the question
    /// "is someone managing this device right now" actually asks.
    pub const fn is_attached(self) -> bool {
        matches!(self, Self::Attached)
    }
}

/// Octets in a `PROP_BLE_ADDRESS` value.
pub const ADDRESS_LEN: usize = 7;

/// Whether an identity address was assigned or drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BleAddressType {
    /// A public address, from an IEEE assignment.
    Public = 0,
    /// A random static address.
    RandomStatic = 1,
}

/// `PROP_BLE_ADDRESS`: the device's Bluetooth identity address, never the
/// resolvable private address it advertises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BleAddress {
    pub address_type: BleAddressType,
    /// Most significant octet first, the order an address is written in.
    pub octets: [u8; 6],
}

impl BleAddress {
    /// A random static address from the least-significant-first octets a
    /// Bluetooth controller takes.
    pub const fn random_static_from_le(le: [u8; 6]) -> Self {
        Self {
            address_type: BleAddressType::RandomStatic,
            octets: [le[5], le[4], le[3], le[2], le[1], le[0]],
        }
    }

    /// The wire value.
    pub const fn encode(self) -> [u8; ADDRESS_LEN] {
        let [a, b, c, d, e, f] = self.octets;
        [self.address_type as u8, a, b, c, d, e, f]
    }

    /// Strict conversion from a wire value.
    pub const fn decode(value: &[u8]) -> Option<Self> {
        let [kind, a, b, c, d, e, f] = *value else {
            return None;
        };
        let address_type = match kind {
            0 => BleAddressType::Public,
            1 => BleAddressType::RandomStatic,
            _ => return None,
        };
        Some(Self {
            address_type,
            octets: [a, b, c, d, e, f],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_strictly() {
        assert_eq!(BleLinkState::from_code(0), Some(BleLinkState::None));
        assert_eq!(BleLinkState::from_code(1), Some(BleLinkState::Connected));
        assert_eq!(BleLinkState::from_code(2), Some(BleLinkState::Attached));
        assert_eq!(BleLinkState::from_code(3), None);
        assert_eq!(BleLinkState::None.code(), 0);
        assert_eq!(BleLinkState::Connected.code(), 1);
        assert_eq!(BleLinkState::Attached.code(), 2);
    }

    #[test]
    fn an_address_is_written_most_significant_octet_first() {
        let address = BleAddress::random_static_from_le([0x01, 0x48, 0x53, 0x4D, 0x55, 0xC2]);
        let wire = address.encode();
        assert_eq!(wire, [1, 0xC2, 0x55, 0x4D, 0x53, 0x48, 0x01]);
        assert_eq!(BleAddress::decode(&wire), Some(address));
        assert_eq!(
            BleAddress::decode(&[0, 1, 2, 3, 4, 5, 6]).map(|a| a.address_type),
            Some(BleAddressType::Public)
        );
        assert_eq!(BleAddress::decode(&[2, 1, 2, 3, 4, 5, 6]), None);
        assert_eq!(BleAddress::decode(&wire[1..]), None);
        assert_eq!(BleAddress::decode(&[]), None);
    }

    #[test]
    fn connected_and_attached_are_different_claims() {
        assert_eq!(BleLinkState::default(), BleLinkState::None);
        assert!(!BleLinkState::None.is_connected());
        assert!(BleLinkState::Connected.is_connected());
        assert!(!BleLinkState::Connected.is_attached());
        assert!(BleLinkState::Attached.is_connected());
        assert!(BleLinkState::Attached.is_attached());
    }
}
