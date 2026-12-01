use alloc::string::String;

use umsh_core::{GroupHint, GroupKey};
use umsh_crypto::{
    CryptoEngine, GroupNameError,
    software::{SoftwareAes, SoftwareSha256},
};

/// A group descriptor: holds the key, group hint, and display name.
///
/// Not bound to any node. Create via [`Group::public`] (key derived from name)
/// or [`Group::private`] (key independent of name).
#[derive(Clone)]
pub struct Group {
    key: GroupKey,
    group_hint: GroupHint,
    name: String,
}

impl core::fmt::Debug for Group {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Group")
            .field("group_hint", &self.group_hint)
            .field("name", &self.name)
            .finish()
    }
}

impl Group {
    /// Create a public group whose key is derived from the name.
    ///
    /// Uses the same derivation as the MAC layer's `add_public_group`: the
    /// name is canonicalized (ASCII lowercase fold) before derivation, so
    /// `Public` and `public` are the same group. The display name keeps the
    /// caller's original casing. Fails if the name is non-ASCII or too long.
    pub fn public(name: &str) -> Result<Self, GroupNameError> {
        let crypto = CryptoEngine::new(SoftwareAes, SoftwareSha256);
        let key = crypto.derive_public_group_key(name)?;
        let group_hint = crypto.derive_group_hint(&key);

        Ok(Self {
            key,
            group_hint,
            name: String::from(name),
        })
    }

    /// Create a private group with an explicit key.
    ///
    /// The name is for display only—it does not affect the key.
    pub fn private(key: GroupKey, name: &str) -> Self {
        let crypto = CryptoEngine::new(SoftwareAes, SoftwareSha256);
        let group_hint = crypto.derive_group_hint(&key);

        Self {
            key,
            group_hint,
            name: String::from(name),
        }
    }

    /// The group's display name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The 2-byte group hint (used for routing/filtering).
    pub fn group_hint(&self) -> &GroupHint {
        &self.group_hint
    }

    /// The full symmetric group key.
    pub fn key(&self) -> &GroupKey {
        &self.key
    }
}

impl PartialEq for Group {
    fn eq(&self, other: &Self) -> bool {
        self.key.0 == other.key.0
    }
}

impl Eq for Group {}
