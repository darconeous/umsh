//! Identity issuance, so a deployment needs nothing but this binary.
//!
//! An identity's Ed25519 seed is the only credential a participant
//! holds. Its public half—the UMSH address—is what the other end of
//! the tunnel pins, and it is public: sharing it needs no confidential
//! channel. The TLS certificates the handshake requires are minted in
//! memory from the identity at startup and never stored.

use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::identity::{BridgeIdentity, format_seed};

pub fn write_identity(path: &Path, force: bool) -> Result<()> {
    let seed = umsh_crypto::software::generate_identity_secret(|seed| {
        rand::fill(seed);
        Ok::<_, std::convert::Infallible>(())
    })
    .unwrap_or_else(|never| match never {});
    let identity = BridgeIdentity::from_seed(&seed);

    write_secret(path, &format!("{}\n", format_seed(&seed)), force)?;

    println!("identity key: {}", path.display());
    println!("address:      {}", identity.public_key());
    println!();
    println!("The address is public: configure it at the other end of the tunnel.");
    Ok(())
}

/// Print the address of an existing identity—what the operator copies
/// into the other end's configuration.
pub fn print_address(path: &Path) -> Result<()> {
    let identity = BridgeIdentity::load(path)?;
    println!("{}", identity.public_key());
    Ok(())
}

fn write_secret(path: &Path, contents: &str, force: bool) -> Result<()> {
    guard_existing(path, force)?;
    create_parent(path)?;
    use std::io::Write;

    // Stage beside the destination so replacement is atomic and never
    // follows an existing file or symlink. tempfile creates owner-only
    // files on Unix.
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("staging {}", path.display()))?;
    staged.write_all(contents.as_bytes())?;
    staged.as_file().sync_all()?;
    let persisted = if force {
        staged.persist(path)
    } else {
        staged.persist_noclobber(path)
    };
    persisted
        .map_err(|error| error.error)
        .with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn guard_existing(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists; pass --force to replace it (the identity's address changes, \
             and every peer pinning it must be updated)",
            path.display()
        );
    }
    Ok(())
}

fn create_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_existing_identity_is_not_replaced_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        write_identity(&path, false).unwrap();
        let first = *BridgeIdentity::load(&path).unwrap().public_key();
        assert!(write_identity(&path, false).is_err());
        assert_eq!(
            *BridgeIdentity::load(&path).unwrap().public_key(),
            first,
            "a refused overwrite leaves the identity untouched"
        );
        assert!(write_identity(&path, true).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_written_identity_key_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let identity = dir.path().join("identity.key");
        write_identity(&identity, false).unwrap();
        let mode = std::fs::metadata(&identity).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "identity key mode");
        // And the loader accepts what the generator wrote.
        BridgeIdentity::load(&identity).unwrap();
        print_address(&identity).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn force_replaces_an_exposed_file_without_following_a_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let identity = dir.path().join("identity.key");
        std::fs::write(&target, b"untouched").unwrap();
        symlink(&target, &identity).unwrap();
        write_identity(&identity, true).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        assert!(
            !std::fs::symlink_metadata(&identity)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::metadata(&identity).unwrap().permissions().mode() & 0o777,
            0o600
        );
        BridgeIdentity::load(&identity).unwrap();

        std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_identity(&identity, true).unwrap();
        assert_eq!(
            std::fs::metadata(&identity).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
