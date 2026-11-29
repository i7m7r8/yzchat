//! Encrypted at-rest storage for an [`Identity`].
//!
//! [`IdentityStore::load_or_create`] returns the identity stored in a
//! directory, creating and storing a fresh one when there is none yet,
//! so a second open of the same directory returns the same identity.
//!
//! The identity bytes ([`Identity::to_bytes`]) are encrypted with
//! ChaCha20-Poly1305 under a 32-byte file key with AAD
//! `b"yzchat identity v1"`. That file key comes from the OS keychain
//! (service `"yzchat"`, account `"identity-key"`) when one is available,
//! and otherwise is derived from the passphrase with Argon2id. The
//! encrypted file is `<dir>/identity.enc`, laid out as:
//! ```text
//! magic "YZENC1" (6 bytes) || salt (16 bytes) || AEAD output
//! (nonce 12 bytes || ciphertext || tag 16 bytes)
//! ```
//! The salt is only used for the passphrase-derived key; files created
//! with a keychain key carry a random salt that is ignored on load.
//!
//! When the keychain holds a key but the file was created with a
//! passphrase (for example a keychain became available after the
//! identity was created), loading falls back to the passphrase, so an
//! identity created either way stays openable.

use std::fs;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;

use crate::aead::{decrypt, encrypt};
use crate::{CryptoError, Identity, Result};

/// Keychain service name for the identity file key.
const SERVICE: &str = "yzchat";
/// Keychain account name for the identity file key.
const ACCOUNT: &str = "identity-key";
/// File name of the encrypted identity inside the store directory.
const FILE_NAME: &str = "identity.enc";
/// Magic bytes at the start of an encrypted identity file.
const FILE_MAGIC: &[u8; 6] = b"YZENC1";
/// Length of the Argon2id salt stored in the identity file.
const SALT_LEN: usize = 16;
/// AAD bound to the encrypted identity bytes.
const FILE_KEY_AAD: &[u8] = b"yzchat identity v1";

/// What the OS keychain reported about the identity file key.
enum Keychain {
    /// A 32-byte file key was read from the OS keychain.
    Key([u8; 32]),
    /// The keychain works but holds no entry yet.
    Empty,
    /// No usable keychain (no store, locked, or any other failure).
    Unavailable,
}

/// Read the identity file key from the OS keychain, without creating
/// an entry. Any failure is reported as [`Keychain::Unavailable`],
/// except a working-but-empty keychain, which is [`Keychain::Empty`].
fn keychain_status() -> Keychain {
    let Ok(entry) = keyring::Entry::new(SERVICE, ACCOUNT) else {
        return Keychain::Unavailable;
    };
    match entry.get_password() {
        Ok(hex) => match hex_decode(&hex) {
            Some(key) if key.len() == 32 => {
                let mut out = [0u8; 32];
                out.copy_from_slice(&key);
                Keychain::Key(out)
            }
            _ => Keychain::Unavailable,
        },
        Err(keyring::Error::NoEntry) => Keychain::Empty,
        Err(_) => Keychain::Unavailable,
    }
}

/// Store a fresh file key in the OS keychain. Returns whether the
/// store succeeded.
fn keychain_store_key(key: &[u8; 32]) -> bool {
    match keyring::Entry::new(SERVICE, ACCOUNT) {
        Ok(entry) => entry.set_password(&hex_encode(key)).is_ok(),
        Err(_) => false,
    }
}

/// Derive a 32-byte file key from a passphrase with Argon2id
/// (19 MiB memory, 2 iterations, 1 lane).
///
/// # Errors
///
/// Returns an error if the Argon2 parameters or derivation fail.
fn derive_file_key(passphrase: &str, salt: &[u8; SALT_LEN]) -> Result<[u8; 32]> {
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| CryptoError::Other(format!("argon2 parameters rejected: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| CryptoError::Other(format!("argon2 key derivation failed: {e}")))?;
    Ok(key)
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_DIGITS[(b >> 4) as usize] as char);
        out.push(HEX_DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks(2) {
        out.push((hex_value(pair[0])? << 4) | hex_value(pair[1])?);
    }
    Some(out)
}

/// Split an encrypted identity file into its salt and AEAD output.
///
/// # Errors
///
/// Returns an error if the file is too short or has the wrong magic.
fn parse_file(bytes: &[u8]) -> Result<([u8; SALT_LEN], Vec<u8>)> {
    if bytes.len() < FILE_MAGIC.len() + SALT_LEN || &bytes[..FILE_MAGIC.len()] != FILE_MAGIC {
        return Err(CryptoError::InvalidInput(
            "bad identity file magic (expected YZENC1)".to_string(),
        ));
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[FILE_MAGIC.len()..FILE_MAGIC.len() + SALT_LEN]);
    Ok((salt, bytes[FILE_MAGIC.len() + SALT_LEN..].to_vec()))
}

/// Write an encrypted identity file, restricting it to owner-only
/// access on Unix.
///
/// # Errors
///
/// Returns an error if the file cannot be written.
fn write_file(path: &Path, salt: &[u8; SALT_LEN], ciphertext: &[u8]) -> Result<()> {
    let mut contents = FILE_MAGIC.to_vec();
    contents.extend_from_slice(salt);
    contents.extend_from_slice(ciphertext);
    fs::write(path, contents)
        .map_err(|e| CryptoError::Other(format!("could not write identity file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Encrypted at-rest storage for an [`Identity`] in one directory.
pub struct IdentityStore;

impl IdentityStore {
    /// Load the identity stored in `dir`, or create, store and return
    /// a fresh one when the directory holds no identity yet.
    ///
    /// The file key comes from the OS keychain (service `"yzchat"`,
    /// account `"identity-key"`) when one is available. Otherwise it
    /// is derived from `passphrase` with Argon2id. When neither the
    /// keychain nor a passphrase is available, this returns an error
    /// telling the caller to supply a passphrase.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be created, the stored
    /// identity cannot be decrypted (wrong passphrase or keychain key,
    /// or a corrupt file), or no key source is available.
    pub fn load_or_create(dir: &Path, passphrase: Option<&str>) -> Result<Identity> {
        fs::create_dir_all(dir)
            .map_err(|e| CryptoError::Other(format!("could not create identity directory: {e}")))?;
        let path = dir.join(FILE_NAME);
        match fs::read(&path) {
            Ok(bytes) => Self::load_existing(&bytes, passphrase),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::create_new(&path, passphrase)
            }
            Err(e) => Err(CryptoError::Other(format!(
                "could not read identity file: {e}"
            ))),
        }
    }

    fn load_existing(bytes: &[u8], passphrase: Option<&str>) -> Result<Identity> {
        let (salt, ciphertext) = parse_file(bytes)?;
        // The keychain key wins when it decrypts the file. When it does
        // not (for example the file was created with a passphrase before
        // a keychain became available), fall back to the passphrase.
        if let Keychain::Key(key) = keychain_status() {
            if let Ok(plain) = decrypt(&key, &ciphertext, FILE_KEY_AAD) {
                return Identity::from_bytes(&plain);
            }
        }
        let passphrase = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
            CryptoError::Other(
                "cannot open the stored identity with the OS keychain key, and no passphrase was given; pass a passphrase"
                    .to_string(),
            )
        })?;
        let key = derive_file_key(passphrase, &salt)?;
        let plain = decrypt(&key, &ciphertext, FILE_KEY_AAD).map_err(|_| {
            CryptoError::VerificationFailed(
                "cannot decrypt the stored identity: wrong passphrase or wrong keychain key"
                    .to_string(),
            )
        })?;
        Identity::from_bytes(&plain)
    }

    fn create_new(path: &Path, passphrase: Option<&str>) -> Result<Identity> {
        let mut salt = [0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let key = match keychain_status() {
            Keychain::Key(key) => key,
            Keychain::Empty => {
                let mut key = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut key);
                if keychain_store_key(&key) {
                    key
                } else {
                    Self::passphrase_key(passphrase, &salt)?
                }
            }
            Keychain::Unavailable => Self::passphrase_key(passphrase, &salt)?,
        };
        let identity = Identity::generate();
        let ciphertext = encrypt(&key, &identity.to_bytes(), FILE_KEY_AAD)?;
        write_file(path, &salt, &ciphertext)?;
        Ok(identity)
    }

    fn passphrase_key(passphrase: Option<&str>, salt: &[u8; SALT_LEN]) -> Result<[u8; 32]> {
        let passphrase = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
            CryptoError::Other(
                "cannot create an identity: no OS keychain is available and no passphrase was given; pass a passphrase"
                    .to_string(),
            )
        })?;
        derive_file_key(passphrase, salt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Mutex;

    /// The keychain entry is process-global, so the store tests that
    /// touch it serialise on this lock.
    static KEYCHAIN_GUARD: Mutex<()> = Mutex::new(());

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yzchat-crypto-persist-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn delete_keychain_entry() {
        if let Ok(entry) = keyring::Entry::new(SERVICE, ACCOUNT) {
            let _ = entry.delete_credential();
        }
    }

    fn lock_keychain() -> std::sync::MutexGuard<'static, ()> {
        KEYCHAIN_GUARD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn identity_store_passphrase_round_trip() {
        let _guard = lock_keychain();
        delete_keychain_entry();
        let dir = test_dir("round-trip");
        let passphrase = Some("correct horse battery staple");
        let first = IdentityStore::load_or_create(&dir, passphrase).unwrap();
        let second = IdentityStore::load_or_create(&dir, passphrase).unwrap();
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_eq!(first.to_bytes(), second.to_bytes());

        // From here the keychain entry is removed, so the passphrase
        // path is genuinely exercised whatever this machine provides.
        delete_keychain_entry();
        let third = IdentityStore::load_or_create(&dir, passphrase).unwrap();
        assert_eq!(third.fingerprint(), first.fingerprint());
        assert!(IdentityStore::load_or_create(&dir, Some("wrong passphrase")).is_err());
        assert!(IdentityStore::load_or_create(&dir, None).is_err());

        // A tampered file must not open.
        let path = dir.join(FILE_NAME);
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(IdentityStore::load_or_create(&dir, passphrase).is_err());

        delete_keychain_entry();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn identity_store_without_key_source_reports_clearly() {
        let _guard = lock_keychain();
        delete_keychain_entry();
        let dir = test_dir("no-key-source");
        match IdentityStore::load_or_create(&dir, None) {
            Err(e) => {
                assert!(
                    e.to_string().contains("passphrase"),
                    "error should tell the caller a passphrase is needed: {e}"
                );
            }
            Ok(_) => {
                // A keychain was available in this environment, so the
                // identity was created without a passphrase.
                delete_keychain_entry();
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
