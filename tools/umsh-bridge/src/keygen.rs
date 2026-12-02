//! Identity issuance, so a deployment needs nothing but this binary.
//!
//! An identity's Ed25519 seed is the only credential a participant
//! holds. Its public half—the UMSH address—is what the other end of
//! the tunnel pins, and it is public: sharing it needs no confidential
//! channel. The TLS certificates the handshake requires are minted in
//! memory from the identity at startup and never stored.

use std::io::Write;
use std::path::{Path, PathBuf};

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
    write_owner_only(path, contents).with_context(|| format!("writing {}", path.display()))
}

/// Write `contents` to a fresh owner-only file beside `path`, then
/// rename it into place.
///
/// A file replaced in place keeps its old mode, so a world-readable key
/// overwritten with `--force` would stay world-readable; the rename
/// gives the new key the new file's mode, and a crash part-way leaves
/// the old key whole rather than a torn one.
fn write_owner_only(path: &Path, contents: &str) -> std::io::Result<()> {
    let staging = staging_path(path);
    let written = create_owner_only(&staging).and_then(|mut file| {
        file.write_all(contents.as_bytes())?;
        file.sync_all()
    });
    let renamed = written.and_then(|()| std::fs::rename(&staging, path));
    if renamed.is_err() {
        std::fs::remove_file(&staging).ok();
    }
    renamed
}

/// A name for the not-yet-complete key, in the same directory so the
/// rename stays on one filesystem.
fn staging_path(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".{}.tmp", std::process::id()));
    path.with_file_name(name)
}

#[cfg(unix)]
fn create_owner_only(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    // Mode goes on `open`, not a later `chmod`: between the two the key
    // would exist world-readable.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_owner_only(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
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
    fn a_forced_overwrite_does_not_inherit_a_readable_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let identity = dir.path().join("identity.key");
        std::fs::write(&identity, "not a key\n").unwrap();
        std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_identity(&identity, true).unwrap();
        let mode = std::fs::metadata(&identity).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "identity key mode");
        BridgeIdentity::load(&identity).unwrap();
        // Nothing is left behind beside it.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
