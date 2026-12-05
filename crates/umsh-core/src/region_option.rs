//! The Region option's value (UEP-0023 § Region Option).
//!
//! A Region option holds either a region list, one or more 2-byte region
//! codes, or a 1-byte intent. A packet whose option holds a list is confined
//! to the regions it lists; one that holds an intent, or carries no Region
//! option, is unconfined.

/// The most regions a sender lists, and the most a receiver uses from a
/// longer list.
pub const MAX_REGIONS: usize = 4;

/// Up to [`MAX_REGIONS`] region codes, in the order they are listed.
///
/// Empty is no Region option at all: a sender that confines nothing lists
/// nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegionList {
    codes: [[u8; 2]; MAX_REGIONS],
    len: u8,
}

/// A region list is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionListFull;

impl RegionList {
    /// The empty list.
    pub const fn new() -> Self {
        Self {
            codes: [[0; 2]; MAX_REGIONS],
            len: 0,
        }
    }

    /// A list of one region.
    pub const fn one(code: [u8; 2]) -> Self {
        let mut list = Self::new();
        list.codes[0] = code;
        list.len = 1;
        list
    }

    /// A list of `codes`, or `None` if there are more than [`MAX_REGIONS`].
    pub fn from_slice(codes: &[[u8; 2]]) -> Option<Self> {
        let mut list = Self::new();
        for &code in codes {
            list.push(code).ok()?;
        }
        Some(list)
    }

    /// The first [`MAX_REGIONS`] codes of `codes`, which is how a receiver
    /// reads a longer list.
    pub fn from_prefix(codes: impl IntoIterator<Item = [u8; 2]>) -> Self {
        let mut list = Self::new();
        for code in codes.into_iter().take(MAX_REGIONS) {
            let _ = list.push(code);
        }
        list
    }

    /// Append `code`.
    pub fn push(&mut self, code: [u8; 2]) -> Result<(), RegionListFull> {
        let slot = self
            .codes
            .get_mut(usize::from(self.len))
            .ok_or(RegionListFull)?;
        *slot = code;
        self.len += 1;
        Ok(())
    }

    /// The listed codes.
    pub fn as_slice(&self) -> &[[u8; 2]] {
        &self.codes[..usize::from(self.len)]
    }

    /// The option value that lists these codes: each code's two bytes, in
    /// order. Empty for the empty list.
    pub fn as_bytes(&self) -> &[u8] {
        self.as_slice().as_flattened()
    }

    /// How many codes are listed.
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Whether no code is listed.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether `code` is listed.
    pub fn contains(&self, code: &[u8; 2]) -> bool {
        self.as_slice().contains(code)
    }

    /// Iterate over the listed codes.
    pub fn iter(&self) -> core::iter::Copied<core::slice::Iter<'_, [u8; 2]>> {
        self.as_slice().iter().copied()
    }
}

impl<'a> IntoIterator for &'a RegionList {
    type Item = [u8; 2];
    type IntoIter = core::iter::Copied<core::slice::Iter<'a, [u8; 2]>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// A Region option as a receiver reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegionOption {
    /// A region list, holding at most its first [`MAX_REGIONS`] codes. The
    /// packet is confined to them.
    List(RegionList),
    /// An intent. No values are assigned; the packet is unconfined.
    Intent(u8),
}

impl RegionOption {
    /// Read a Region option's value, or `None` if it cannot be interpreted:
    /// no bytes, or an odd number other than one.
    pub fn parse(value: &[u8]) -> Option<Self> {
        match value {
            [] => None,
            [intent] => Some(Self::Intent(*intent)),
            _ if value.len().is_multiple_of(2) => Some(Self::List(RegionList::from_prefix(
                value.chunks_exact(2).map(|code| [code[0], code[1]]),
            ))),
            _ => None,
        }
    }

    /// The regions the packet is confined to: empty for an intent.
    pub fn confined_to(&self) -> &[[u8; 2]] {
        match self {
            Self::List(list) => list.as_slice(),
            Self::Intent(_) => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_parse_as_lists_intents_or_nothing() {
        assert_eq!(RegionOption::parse(&[]), None);
        assert_eq!(
            RegionOption::parse(&[0x0A]),
            Some(RegionOption::Intent(0x0A))
        );
        assert_eq!(
            RegionOption::parse(&[0x78, 0x53]),
            Some(RegionOption::List(RegionList::one([0x78, 0x53])))
        );
        assert_eq!(
            RegionOption::parse(&[0x78, 0x53, 0x52, 0x42]),
            Some(RegionOption::List(
                RegionList::from_slice(&[[0x78, 0x53], [0x52, 0x42]]).unwrap()
            ))
        );
        assert_eq!(RegionOption::parse(&[1, 2, 3]), None);
        assert_eq!(RegionOption::parse(&[1, 2, 3, 4, 5]), None);
    }

    #[test]
    fn a_receiver_uses_the_first_four_regions_of_a_longer_list() {
        let value: [u8; 10] = core::array::from_fn(|i| i as u8);
        let Some(RegionOption::List(list)) = RegionOption::parse(&value) else {
            panic!("a list");
        };
        assert_eq!(list.as_slice(), [[0, 1], [2, 3], [4, 5], [6, 7]]);
    }

    #[test]
    fn a_list_holds_at_most_four_and_encodes_its_codes_in_order() {
        let codes = [[1, 2], [3, 4], [5, 6], [7, 8]];
        let list = RegionList::from_slice(&codes).unwrap();
        assert_eq!(list.as_bytes(), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(RegionList::from_slice(&[[0, 0]; 5]).is_none());
        let mut full = list;
        assert_eq!(full.push([9, 9]), Err(RegionListFull));
        assert!(RegionList::new().as_bytes().is_empty());
    }
}
