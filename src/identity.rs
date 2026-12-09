//! ML-DSA-65 identities and the Fondula address scheme.
//!
//! An address is a hash, never a key:
//!
//! `address = sha256("fondula-mldsa-account-v1" || param_byte || public_key)`
//!
//! rendered as `fnd1` + 64 lowercase hex characters (the full 32 bytes).
//! The parameter byte is inside the hash, so ML-DSA-44, -65 and -87 keys can
//! never collide into one address space. Hashing does not keep the key secret
//! forever: the first spend publishes it. That is stated plainly, not hidden.

use crate::codec::Decoder;
use crate::hex;
use crate::{sha256, Error, Result};
use ml_dsa::{
    EncodedVerifyingKey, Generate, Keypair, MlDsa65, Seed, Signature, Signer, Verifier,
    VerifyingKey,
};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// A 32-byte account address (a hash of a public key).
pub type Address = [u8; 32];

/// Human-readable address prefix for Fondula v2.
pub const ADDRESS_PREFIX: &str = "fnd1";

/// Domain string for address derivation. Fixed forever.
pub const ADDRESS_DOMAIN: &[u8] = b"fondula-mldsa-account-v1";

/// ML-DSA-65 parameter-set byte, inside the address hash. Same convention as
/// the v1 scheme (44/87 for the other parameter sets).
pub const MLDSA65_PARAM_BYTE: u8 = 65;

/// Name of the key seed file inside a data directory.
pub const KEY_FILE_NAME: &str = "node.key";

/// Derive an address from an ML-DSA public key.
pub fn address_from_public_key(public_key: &[u8]) -> Address {
    let mut buf = Vec::with_capacity(ADDRESS_DOMAIN.len() + 1 + public_key.len());
    buf.extend_from_slice(ADDRESS_DOMAIN);
    buf.push(MLDSA65_PARAM_BYTE);
    buf.extend_from_slice(public_key);
    sha256(&buf)
}

/// Render an address as `fnd1<hex>`.
pub fn address_to_string(address: &Address) -> String {
    format!("{ADDRESS_PREFIX}{}", hex::encode(address))
}

/// Parse `fnd1<hex>` back into 32 bytes.
pub fn address_from_string(s: &str) -> Result<Address> {
    let rest = s
        .strip_prefix(ADDRESS_PREFIX)
        .ok_or(Error::Decode("address must start with fnd1"))?;
    let bytes = hex::decode(rest)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::Decode("address must be 32 bytes"))
}

/// Verify an ML-DSA-65 signature. Any malformed input is simply `false`.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&enc);
    let Ok(sig) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

/// Is this exactly an ML-DSA-65 public key?
pub fn public_key_is_valid(public_key: &[u8]) -> bool {
    EncodedVerifyingKey::<MlDsa65>::try_from(public_key).is_ok()
}

/// An ML-DSA-65 key pair held in memory.
///
/// `Debug` prints only the address - never key material.
pub struct Identity {
    key: ml_dsa::SigningKey<MlDsa65>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("address", &address_to_string(&self.address()))
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Fresh random key from the OS RNG.
    pub fn generate() -> Self {
        Self {
            key: ml_dsa::SigningKey::<MlDsa65>::generate(),
        }
    }

    /// Deterministic key from a 32-byte seed (FIPS 204 KeyGen).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: ml_dsa::SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed)),
        }
    }

    /// The seed this key was derived from.
    ///
    /// This is key material: callers may only use it to write the 0600 seed
    /// file. Never print, log or transmit it.
    pub fn to_seed(&self) -> [u8; 32] {
        self.key.to_seed().into()
    }

    /// Encoded ML-DSA-65 public key (1952 bytes).
    pub fn public_key(&self) -> Vec<u8> {
        self.key.verifying_key().encode().as_slice().to_vec()
    }

    /// The account address: `sha256(domain || 65 || pk)`.
    pub fn address(&self) -> Address {
        address_from_public_key(&self.public_key())
    }

    /// Sign a message; returns the encoded ML-DSA-65 signature.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key.sign(message).encode().as_slice().to_vec()
    }
}

/// Load the node key from `<dir>/node.key`, or generate and store it 0600.
///
/// An existing key file that is not private to the running user - group or
/// other bits, or a different owner - is refused, not silently fixed.
pub fn load_or_create_identity(dir: &Path) -> Result<Identity> {
    fs::create_dir_all(dir).map_err(|e| Error::Io(format!("create {}: {e}", dir.display())))?;
    let path = dir.join(KEY_FILE_NAME);
    if path.exists() {
        load_identity(&path)
    } else {
        let identity = Identity::generate();
        write_seed_file(&path, &identity.to_seed())?;
        Ok(identity)
    }
}

fn load_identity(path: &Path) -> Result<Identity> {
    let meta =
        fs::metadata(path).map_err(|e| Error::Io(format!("stat {}: {e}", path.display())))?;
    check_private_file(path, &meta)?;
    let text =
        fs::read_to_string(path).map_err(|e| Error::Io(format!("read {}: {e}", path.display())))?;
    let bytes = hex::decode(text.trim())?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::Decode("key seed must be 32 bytes"))?;
    Ok(Identity::from_seed(&seed))
}

/// Refuse a file holding key material unless it is private to the running
/// user: no group/other bits, and owned by this process's user. Never fixed,
/// always refused.
#[cfg(unix)]
pub(crate) fn check_private_file(path: &Path, meta: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mode = meta.permissions().mode() & 0o777;
    // SAFETY: geteuid is always safe; it reads one process attribute.
    let euid = unsafe { libc::geteuid() };
    check_private_metadata(path, mode, meta.uid(), euid)
}

/// The check itself, split from the metadata so both branches (mode and
/// ownership) are testable without privileges.
#[cfg(unix)]
pub(crate) fn check_private_metadata(
    path: &Path,
    mode: u32,
    owner: u32,
    expected_owner: u32,
) -> Result<()> {
    if mode & !0o600 != 0 {
        return Err(Error::KeyPermissions(format!(
            "{} has mode {mode:03o}; key files must be 0600 (or stricter)",
            path.display()
        )));
    }
    if owner != expected_owner {
        return Err(Error::KeyOwnership(format!(
            "{} is owned by uid {owner}, but this process runs as uid {expected_owner}; key files must be owned by the running user",
            path.display()
        )));
    }
    Ok(())
}

/// Non-unix has no ownership bits to check; the caller still gets a Result.
#[cfg(not(unix))]
pub(crate) fn check_private_file(_path: &Path, _meta: &fs::Metadata) -> Result<()> {
    Ok(())
}

/// Create a new seed file with mode 0600 and fsync it.
fn write_seed_file(path: &Path, seed: &[u8; 32]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| Error::Io(format!("create {}: {e}", path.display())))?;
    // Hex text so the file is easy to back up; permissions are the guard.
    let line = format!("{}\n", hex::encode(seed));
    file.write_all(line.as_bytes())
        .map_err(|e| Error::Io(format!("write {}: {e}", path.display())))?;
    file.sync_all()
        .map_err(|e| Error::Io(format!("sync {}: {e}", path.display())))?;
    Ok(())
}

/// Path of the key file inside a data directory.
pub fn key_file_path(dir: &Path) -> PathBuf {
    dir.join(KEY_FILE_NAME)
}

/// Helper for tests and tools: decode exactly 32 bytes from a decoder.
pub fn decode_address(d: &mut Decoder<'_>) -> Result<Address> {
    d.array32()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_is_hash_of_key_with_prefix() {
        let id = Identity::generate();
        let address = id.address();
        let text = address_to_string(&address);
        assert!(text.starts_with("fnd1"));
        assert_eq!(text.len(), 4 + 64);
        assert_eq!(address_from_string(&text).unwrap(), address);
        // Deterministic: same key, same address.
        assert_eq!(address_from_public_key(&id.public_key()), address);
        // Distinct keys, distinct addresses (overwhelmingly).
        let other = Identity::generate();
        assert_ne!(other.address(), address);
    }

    #[test]
    fn address_parse_rejects_bad_input() {
        assert!(address_from_string("apq1dead").is_err());
        assert!(address_from_string("fnd1dead").is_err());
        assert!(address_from_string(&format!("fnd1{}", "00".repeat(31))).is_err());
    }

    #[test]
    fn signature_roundtrip_and_rejections() {
        let id = Identity::generate();
        let msg = b"fondula test message";
        let sig = id.sign(msg);
        assert!(verify(&id.public_key(), msg, &sig));
        assert!(!verify(&id.public_key(), b"other message", &sig));
        let mut tampered = sig.clone();
        tampered[0] ^= 1;
        assert!(!verify(&id.public_key(), msg, &tampered));
        assert!(!verify(b"not a key", msg, &sig));
    }

    #[test]
    fn seed_is_deterministic() {
        let seed = [7u8; 32];
        let a = Identity::from_seed(&seed);
        let b = Identity::from_seed(&seed);
        assert_eq!(a.address(), b.address());
        assert_eq!(a.to_seed(), seed);
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_0600_and_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "fondula-key-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let a = load_or_create_identity(&dir).unwrap();
        let path = key_file_path(&dir);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Reloading gives the same identity.
        let b = load_or_create_identity(&dir).unwrap();
        assert_eq!(a.address(), b.address());
        // Loosening permissions makes the loader refuse.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_or_create_identity(&dir).unwrap_err(),
            Error::KeyPermissions(_)
        ));

        // A file owned by another user is refused too. Changing ownership
        // needs privileges; unprivileged, the same branch is exercised
        // directly with a foreign uid.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        use std::os::unix::fs::MetadataExt;
        let owner = fs::metadata(&path).unwrap().uid();
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(&path, Some(owner + 1), Some(owner + 1)).unwrap();
            assert!(matches!(
                load_or_create_identity(&dir).unwrap_err(),
                Error::KeyOwnership(_)
            ));
        } else {
            assert!(matches!(
                check_private_metadata(&path, 0o600, owner + 1, owner),
                Err(Error::KeyOwnership(_))
            ));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn private_file_check_rejects_loose_modes_and_foreign_owners() {
        let path = Path::new("node.key");
        // 0600 (or stricter) by the running user: accepted.
        check_private_metadata(path, 0o600, 1000, 1000).unwrap();
        check_private_metadata(path, 0o400, 1000, 1000).unwrap();
        // Any group/other bit: refused, whatever the owner.
        for mode in [0o640, 0o604, 0o644, 0o660, 0o700, 0o777] {
            assert!(
                matches!(
                    check_private_metadata(path, mode, 1000, 1000),
                    Err(Error::KeyPermissions(_))
                ),
                "mode {mode:03o}"
            );
        }
        // Right mode, wrong owner: refused with the ownership error.
        assert!(matches!(
            check_private_metadata(path, 0o600, 0, 1000),
            Err(Error::KeyOwnership(_))
        ));
    }
}
