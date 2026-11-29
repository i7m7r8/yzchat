//! yzchat app entry point: Slint UI + pure-Rust layers.
//!
//! Startup order:
//! 1. Resolve the data directory and open the encrypted store. The
//!    store key is derived with Argon2id from a passphrase, or a
//!    random key kept in the OS keychain with a local 0600 file as a
//!    clearly-logged fallback.
//! 2. Load or create the local identity and persist the full
//!    identity (secrets included) in an encrypted `identity.bin`
//!    using `Identity::to_bytes` / `from_bytes`. The fingerprint is
//!    stable across launches because the same secrets are restored.
//!    A version-1 file (public keys only) is replaced with a full
//!    identity on first load, and the fingerprint changes once.
//! 3. Bind the P2P node (local-only by default, no server), using a
//!    node secret derived from the store key so the endpoint id is
//!    stable across launches in local mode.
//! 4. Create the messaging session and wire Slint callbacks to it.
//! 5. Run the Slint event loop.
//!
//! The app never invents peer data: chats, messages and contacts
//! shown in the UI come from the encrypted store, and the sticker /
//! GIF pickers list real files shipped under `assets/`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use argon2::{Algorithm, Argon2, Params, Version};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use slint::{ModelRc, SharedString, VecModel, Weak};
use tracing::{error, info, warn};
use uuid::Uuid;
use yzchat_crypto::aead::{decrypt, derive_key, encrypt};
use yzchat_crypto::{
    safety_number, HybridKemPublicKey, HybridVerifyingKey, Identity, PublicIdentity,
};
use yzchat_media::webrtc::{
    add_audio_track, add_video_track, create_answer, create_offer, create_peer_connection,
    handle_answer, handle_ice_candidate,
};
use yzchat_media::{CallSession, CallSignaling, CallState, MediaKind, PeerConnection};
use yzchat_messaging::{
    Chunk, Conversation, DeliveryStatus, FileTransfer, MessagingSession, Reassembler, Receipt,
};
use yzchat_p2p::{
    advertise_port, safety_number_for_invite, safety_number_from_public_identity, HandshakeFrame,
    IncomingFrame, KnownPeerCache, MdnsDiscovery, Node, PeerInfo,
};
use yzchat_store::records::{
    ContactRecord, ConversationRecord, MediaRecord, MessageRecord, SettingsRecord,
};
use yzchat_store::Store;

/// Android entry point (`src/android.rs`, wired in per its header
/// and `android/README.md`). Its Android-only items are live on
/// Android and unused on host builds by design, so dead-code
/// warnings for the module are allowed on this declaration rather
/// than in that file.
#[allow(dead_code)]
mod android;

/// libc++ `__hash_memory` compatibility shim (`src/libcxx_hash_memory.rs`):
/// defines the one libc++ symbol the prebuilt Skia binary needs on
/// Android (`std::__ndk1::__hash_memory`, missing from NDK 27.2's
/// libc++) as CityHash64, exported from `libyzchat.so` itself. The
/// exported symbol is Android-gated inside the module; the hash
/// itself is platform-independent and unit-tested on host. Declared
/// unconditionally so those tests run, with dead-code warnings
/// allowed here as for `mod android` above.
#[allow(dead_code)]
mod libcxx_hash_memory;

slint::include_modules!();

/// Maximum text message size: 64 KiB.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Maximum attached file size: 100 MiB.
pub const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// File transfer chunk size: 64 KiB per frame.
pub const FILE_CHUNK_BYTES: usize = 64 * 1024;
/// Backup file format version.
pub const BACKUP_VERSION: u32 = 1;
/// Identity file format version.
const IDENTITY_FILE_VERSION: u32 = 2;

/// Encode bytes as lowercase hex.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Decode lowercase (or uppercase) hex.
///
/// # Errors
///
/// Returns an error if the input is not valid hex.
pub fn hex_decode(text: &str) -> anyhow::Result<Vec<u8>> {
    let text = text.trim();
    if (text.len() & 1) != 0 {
        anyhow::bail!("hex string has odd length");
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_nibble(bytes[index])?;
        let low = hex_nibble(bytes[index + 1])?;
        out.push((high << 4) | low);
        index += 2;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> anyhow::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => anyhow::bail!("invalid hex character"),
    }
}

/// Current Unix time in milliseconds.
#[must_use]
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Format Unix millis as `HH:MM` (UTC).
#[must_use]
pub fn format_time(millis: u64) -> String {
    let secs = millis / 1000;
    let hours = (secs / 3600) % 24;
    let minutes = (secs / 60) % 60;
    format!("{hours:02}:{minutes:02}")
}

// ---------------------------------------------------------------------------
// Identity persistence
// ---------------------------------------------------------------------------

/// The persisted form of the local identity.
///
/// The full identity bytes (secrets included, as produced by
/// `Identity::to_bytes`) are stored encrypted on disk, so the
/// restored identity can sign and decapsulate exactly like the
/// original. The fingerprint is cached at construction so display
/// code never needs to parse secrets.
#[derive(Clone, Debug)]
pub struct PersistedIdentity {
    /// Full identity bytes (`Identity::to_bytes` format).
    identity_bytes: Vec<u8>,
    /// Fingerprint of the identity's public keys.
    fingerprint: String,
}

impl PersistedIdentity {
    /// Build from a freshly generated identity.
    #[must_use]
    pub fn from_identity(identity: &Identity) -> Self {
        Self {
            fingerprint: identity.fingerprint(),
            identity_bytes: identity.to_bytes(),
        }
    }

    /// Restore the full identity, with secrets intact.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored bytes are corrupt.
    pub fn identity(&self) -> anyhow::Result<Identity> {
        Identity::from_bytes(&self.identity_bytes)
            .map_err(|e| anyhow::anyhow!("stored identity is corrupt: {e}"))
    }

    /// Full identity bytes as hex (for backups).
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_encode(&self.identity_bytes)
    }

    /// Build from hex-encoded full identity bytes (for backups).
    ///
    /// # Errors
    ///
    /// Returns an error if the hex or the identity bytes are invalid.
    pub fn from_hex(text: &str) -> anyhow::Result<Self> {
        let bytes = hex_decode(text)?;
        let identity = Identity::from_bytes(&bytes)
            .map_err(|e| anyhow::anyhow!("stored identity is corrupt: {e}"))?;
        Ok(Self::from_identity(&identity))
    }

    /// Fingerprint of the stored public keys.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    /// Safety number against a remote fingerprint.
    #[must_use]
    pub fn safety_number_against(&self, remote_fingerprint: &str) -> String {
        safety_number(&self.fingerprint, remote_fingerprint)
    }
}

/// On-disk identity file payload (hex-encoded full identity bytes,
/// versioned). Version 1 stored public keys only and is replaced
/// with a full identity on load.
#[derive(Serialize, Deserialize)]
struct IdentityFile {
    version: u32,
    identity: String,
}

fn identity_key(store_key: &[u8; 32]) -> [u8; 32] {
    derive_key(store_key, b"yzchat identity", b"yzchat identity key v1")
}

/// Save the identity, AEAD-encrypted with a key derived from the
/// store key, to `identity.bin` in the data directory.
///
/// # Errors
///
/// Returns an error if the file cannot be written.
pub fn save_identity(
    data_dir: &Path,
    store_key: &[u8; 32],
    identity: &PersistedIdentity,
) -> anyhow::Result<()> {
    let payload = IdentityFile {
        version: IDENTITY_FILE_VERSION,
        identity: hex_encode(&identity.identity_bytes),
    };
    let json = serde_json::to_vec(&payload)?;
    let key = identity_key(store_key);
    let ciphertext = encrypt(&key, &json, b"yzchat identity v1")
        .map_err(|e| anyhow::anyhow!("identity encryption failed: {e}"))?;
    std::fs::write(data_dir.join("identity.bin"), ciphertext)?;
    Ok(())
}

/// Load the identity from `identity.bin`, or `None` on first run.
/// A version-1 file (public keys only, no secrets) is treated as
/// absent: the caller creates a full identity and overwrites it,
/// because the secrets it never stored cannot be recovered.
///
/// # Errors
///
/// Returns an error if a present version-2 identity file cannot be
/// decrypted or parsed, or has an unsupported version.
pub fn load_identity(
    data_dir: &Path,
    store_key: &[u8; 32],
) -> anyhow::Result<Option<PersistedIdentity>> {
    let path = data_dir.join("identity.bin");
    if !path.exists() {
        return Ok(None);
    }
    let ciphertext = std::fs::read(&path)?;
    let key = identity_key(store_key);
    let json = decrypt(&key, &ciphertext, b"yzchat identity v1")
        .map_err(|e| anyhow::anyhow!("identity decryption failed: {e}"))?;
    let payload: IdentityFile = serde_json::from_slice(&json)?;
    if payload.version == 1 {
        warn!(
            "legacy public-only identity file found; replacing it with a full persisted identity"
        );
        return Ok(None);
    }
    if payload.version != IDENTITY_FILE_VERSION {
        anyhow::bail!("unsupported identity file version {}", payload.version);
    }
    let identity_bytes = hex_decode(&payload.identity)?;
    let identity = Identity::from_bytes(&identity_bytes)
        .map_err(|e| anyhow::anyhow!("stored identity is corrupt: {e}"))?;
    Ok(Some(PersistedIdentity::from_identity(&identity)))
}

// ---------------------------------------------------------------------------
// Data directory, passphrase, store key
// ---------------------------------------------------------------------------

/// Resolve the data directory: `$YZCHAT_DATA_DIR`, else the OS data
/// directory (`dirs::data_dir()/yzchat`), else `~/.yzchat`.
#[must_use]
pub fn resolve_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("YZCHAT_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Some(dir) = dirs::data_dir() {
        return dir.join("yzchat");
    }
    if let Some(home) = dirs::home_dir() {
        return home.join(".yzchat");
    }
    PathBuf::from(".yzchat-data")
}

/// Derive a 32-byte store key from a passphrase with Argon2id.
///
/// # Errors
///
/// Returns an error if the Argon2 parameters or hashing fail.
pub fn derive_store_key(passphrase: &str, salt: &[u8]) -> anyhow::Result<[u8; 32]> {
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("argon2 parameters rejected: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2 hashing failed: {e}"))?;
    Ok(out)
}

/// Read a passphrase from stdin once (interactive runs only).
/// Returns `None` when stdin is not a terminal or the line is empty.
fn prompt_passphrase() -> anyhow::Result<Option<String>> {
    if !std::io::stdin().is_terminal() {
        return Ok(None);
    }
    eprint!("yzchat passphrase (leave empty to use a generated local key): ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed))
    }
}

/// Passphrase source: environment variable first, then one stdin prompt.
fn passphrase_source() -> anyhow::Result<Option<String>> {
    if let Ok(passphrase) = std::env::var("YZCHAT_PASSPHRASE") {
        if !passphrase.is_empty() {
            return Ok(Some(passphrase));
        }
    }
    prompt_passphrase()
}

/// Write bytes to a file readable only by the owner (0600 on Unix).
fn write_private_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

/// Try to load a previously generated random key from the OS keychain.
fn keychain_load() -> Option<[u8; 32]> {
    let entry = keyring::Entry::new("yzchat", "store-key").ok()?;
    let hex = entry.get_password().ok()?;
    let bytes = hex_decode(&hex).ok()?;
    <[u8; 32]>::try_from(bytes).ok()
}

/// Try to store a generated random key in the OS keychain.
fn keychain_store(key: &[u8; 32]) -> bool {
    match keyring::Entry::new("yzchat", "store-key") {
        Ok(entry) => entry.set_password(&hex_encode(key)).is_ok(),
        Err(_) => false,
    }
}

/// Obtain the 32-byte store key.
///
/// Order: a passphrase-wrapped key (see [`wrap_store_key`]), a
/// local 0600 key file, the OS keychain, a passphrase-derived key
/// (Argon2id over a persisted salt, legacy path), or — on first run
/// with no passphrase available — a fresh random key kept in the
/// keychain, or in a 0600 file with a clear warning when the keychain
/// is absent.
///
/// # Errors
///
/// Returns an error when an existing passphrase-protected store
/// cannot be unlocked because no passphrase was supplied, or the
/// passphrase is wrong.
pub fn obtain_store_key(data_dir: &Path) -> anyhow::Result<[u8; 32]> {
    obtain_store_key_with(data_dir, None)
}

/// Same as [`obtain_store_key`], but the passphrase comes from the
/// caller — the unlock/settings UI on Android, where there is no
/// terminal for the stdin prompt — instead of the environment or
/// stdin. `None` means no passphrase was supplied, so a locked
/// store reports the locked error instead of prompting.
///
/// The passphrase is resolved lazily, only in the branches that
/// need one, so an existing key file or keychain key never triggers
/// a prompt.
///
/// # Errors
///
/// Returns an error when an existing passphrase-protected store
/// cannot be unlocked because no passphrase was supplied, or the
/// passphrase is wrong.
pub fn obtain_store_key_with(
    data_dir: &Path,
    explicit_passphrase: Option<&str>,
) -> anyhow::Result<[u8; 32]> {
    let wrap_file = data_dir.join(STORE_KEY_WRAP_FILE);
    if wrap_file.exists() {
        let wrapped = std::fs::read(&wrap_file)?;
        let Some(passphrase) = resolve_passphrase(explicit_passphrase)? else {
            anyhow::bail!("store is locked: enter the passphrase to unlock it");
        };
        return unwrap_store_key(&wrapped, &passphrase);
    }
    let key_file = data_dir.join("store-key.bin");
    if key_file.exists() {
        let bytes = std::fs::read(&key_file)?;
        return <[u8; 32]>::try_from(bytes)
            .map_err(|_| anyhow::anyhow!("store-key.bin is not 32 bytes"));
    }
    if let Some(key) = keychain_load() {
        info!("store key loaded from the OS keychain");
        return Ok(key);
    }
    let salt_file = data_dir.join("key-salt.bin");
    if salt_file.exists() {
        let salt = std::fs::read(&salt_file)?;
        let Some(passphrase) = resolve_passphrase(explicit_passphrase)? else {
            anyhow::bail!(
                "store is locked: set YZCHAT_PASSPHRASE or run interactively to enter it"
            );
        };
        return derive_store_key(&passphrase, &salt);
    }
    // First run.
    if let Some(passphrase) = resolve_passphrase(explicit_passphrase)? {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        std::fs::write(&salt_file, salt)?;
        info!("store key derived from passphrase with Argon2id");
        return derive_store_key(&passphrase, &salt);
    }
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    if keychain_store(&key) {
        info!("generated store key saved in the OS keychain");
    } else {
        write_private_file(&key_file, &key)?;
        warn!(
            "OS keychain unavailable: generated store key saved to {} with owner-only permissions. \
             This is a local-only fallback; anyone with read access to this file can open the store.",
            key_file.display()
        );
    }
    Ok(key)
}

/// Resolve the passphrase to use: the caller's explicit passphrase
/// (the unlock/settings UI) first, otherwise the environment
/// variable, otherwise one stdin prompt.
fn resolve_passphrase(explicit: Option<&str>) -> anyhow::Result<Option<String>> {
    if let Some(passphrase) = explicit.filter(|p| !p.is_empty()) {
        return Ok(Some(passphrase.to_string()));
    }
    passphrase_source()
}

/// Whether the store can only be opened with a passphrase: a
/// passphrase-wrapped key exists, or a legacy salt file exists with
/// no generated key (file or keychain) available. Used by `run_app` to
/// decide whether to show the unlock screen instead of failing at
/// startup.
fn store_needs_passphrase(data_dir: &Path) -> bool {
    if data_dir.join(STORE_KEY_WRAP_FILE).exists() {
        // A wrapped key is only created by an explicit "set
        // passphrase" action, and it shadows any generated key
        // material, so the passphrase is always required.
        return true;
    }
    let key_file = data_dir.join("store-key.bin");
    let salt_file = data_dir.join("key-salt.bin");
    salt_file.exists() && !key_file.exists() && keychain_load().is_none()
}

/// Whether the store is currently passphrase-protected (wrapped key
/// or legacy salt file), for the settings UI. Unlike
/// [`store_needs_passphrase`], this is also true when a generated
/// key still exists alongside the protection.
fn store_is_passphrase_protected(data_dir: &Path) -> bool {
    data_dir.join(STORE_KEY_WRAP_FILE).exists() || data_dir.join("key-salt.bin").exists()
}

/// Length of the salt in a store-key wrap file.
const STORE_KEY_SALT_LEN: usize = 16;
/// AAD for the store-key wrap AEAD.
const STORE_KEY_WRAP_AAD: &[u8] = b"yzchat store key wrap v1";
/// File holding the store key wrapped with a passphrase-derived key.
const STORE_KEY_WRAP_FILE: &str = "key-wrap.bin";

/// Wrap the store key with a passphrase-derived key (Argon2id over
/// a fresh salt) and write it to `key-wrap.bin` (via a temp file +
/// atomic rename, so a crash cannot leave a torn wrap behind).
/// The file layout is `salt (16 bytes) || AEAD(store key)`.
///
/// The wrapped key is the *same* store key the store and identity
/// are already encrypted with, so setting a passphrase never
/// re-encrypts any data and never changes the node endpoint id (the
/// node secret derives from the store key). The wrap file is as
/// essential as `identity.bin`: losing it and the generated-key
/// material loses the store, so it is covered by the encrypted
/// backup export like everything else in the data directory.
///
/// # Errors
///
/// Returns an error when the wrap cannot be written.
fn wrap_store_key(data_dir: &Path, store_key: &[u8; 32], passphrase: &str) -> anyhow::Result<()> {
    let mut salt = [0u8; STORE_KEY_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let kek = derive_store_key(passphrase, &salt)?;
    let ciphertext = encrypt(&kek, store_key, STORE_KEY_WRAP_AAD)
        .map_err(|e| anyhow::anyhow!("store key wrap failed: {e}"))?;
    let mut bytes = salt.to_vec();
    bytes.extend_from_slice(&ciphertext);
    let tmp = data_dir.join("key-wrap.bin.tmp");
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, data_dir.join(STORE_KEY_WRAP_FILE))?;
    Ok(())
}

/// Unwrap the store key from a `key-wrap.bin` payload with a
/// passphrase.
///
/// # Errors
///
/// Returns an error when the file is malformed or the passphrase is
/// wrong (AEAD authentication fails).
fn unwrap_store_key(wrapped: &[u8], passphrase: &str) -> anyhow::Result<[u8; 32]> {
    if wrapped.len() <= STORE_KEY_SALT_LEN {
        anyhow::bail!("store key wrap is corrupt: too short");
    }
    let (salt, ciphertext) = wrapped.split_at(STORE_KEY_SALT_LEN);
    let kek = derive_store_key(passphrase, salt)?;
    let key = decrypt(&kek, ciphertext, STORE_KEY_WRAP_AAD).map_err(|_| {
        anyhow::anyhow!("wrong passphrase — the store is protected by a different passphrase")
    })?;
    <[u8; 32]>::try_from(key)
        .map_err(|_| anyhow::anyhow!("store key wrap is corrupt: wrong key length"))
}

/// Remove the generated store key from the OS keychain, if present.
/// Best effort: returns `false` when there was nothing to remove
/// or the removal failed, in which case the caller warns that the
/// passphrase may not be required on this device.
fn delete_keychain_store_key() -> bool {
    match keyring::Entry::new("yzchat", "store-key") {
        Ok(entry) => match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => true,
            Err(_) => false,
        },
        Err(_) => false,
    }
}

/// Set (or change) the passphrase protecting the store, from the
/// settings UI.
///
/// The store key itself never changes: the passphrase wraps it (see
/// [`wrap_store_key`]), so no message, identity or node key is
/// re-encrypted and the endpoint id — and the invite — stay the
/// same. When the store is already passphrase-protected, `current`
/// must be the existing passphrase; a wrong one returns an error
/// and nothing is changed, never a silent re-key. When the store
/// was created with a generated key, `current` is ignored.
///
/// After this returns, the generated-key material (file and
/// keychain entry) is removed, so the next launch asks for the
/// passphrase on the unlock screen.
///
/// # Errors
///
/// Returns an error when the new passphrase is too short, the
/// current passphrase is wrong, or the wrap cannot be written.
pub fn set_store_passphrase(
    state: &AppState,
    current: &str,
    new_passphrase: &str,
) -> anyhow::Result<()> {
    let new_passphrase = new_passphrase.trim();
    if new_passphrase.len() < 8 {
        anyhow::bail!("passphrase must be at least 8 characters");
    }
    let data_dir = &state.data_dir;
    let wrap_file = data_dir.join(STORE_KEY_WRAP_FILE);
    let salt_file = data_dir.join("key-salt.bin");
    let old_key = state.store_key;
    if wrap_file.exists() {
        let wrapped = std::fs::read(&wrap_file)?;
        let unwrapped = unwrap_store_key(&wrapped, current.trim())?;
        if unwrapped != old_key {
            anyhow::bail!("the stored passphrase does not match this identity");
        }
    } else if salt_file.exists() {
        let salt = std::fs::read(&salt_file)?;
        let derived = derive_store_key(current.trim(), &salt)?;
        if derived != old_key {
            anyhow::bail!("wrong passphrase — the identity is protected by a different passphrase");
        }
    }
    // Write the wrap first: if anything after it fails, the old key
    // material is still there and the store still opens.
    wrap_store_key(data_dir, &old_key, new_passphrase)?;
    let _ = std::fs::remove_file(data_dir.join("store-key.bin"));
    if !delete_keychain_store_key() {
        warn!(
            "could not remove the generated store key from the OS keychain; \
             the passphrase may not be required on this device"
        );
    }
    // The legacy salt file is redundant once the wrap exists (the
    // wrap carries its own salt); remove it best-effort.
    let _ = std::fs::remove_file(&salt_file);
    Ok(())
}

// ---------------------------------------------------------------------------
// Extra settings (fields the store record does not carry yet)
// ---------------------------------------------------------------------------

/// Settings kept in `app-settings.json` in the data directory:
/// notifications and the custom relay URL. The other settings live
/// in the store `SettingsRecord`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtraSettings {
    /// Whether notifications are enabled.
    pub notifications: bool,
    /// Custom user-run relay URL (empty means none configured).
    pub relay_url: String,
}

impl Default for ExtraSettings {
    fn default() -> Self {
        Self {
            notifications: true,
            relay_url: String::new(),
        }
    }
}

/// Load extra settings, or the defaults when none were saved.
///
/// # Errors
///
/// Returns an error if a saved settings file cannot be parsed.
pub fn load_extra_settings(data_dir: &Path) -> anyhow::Result<ExtraSettings> {
    let path = data_dir.join("app-settings.json");
    if !path.exists() {
        return Ok(ExtraSettings::default());
    }
    let json = std::fs::read(&path)?;
    Ok(serde_json::from_slice(&json)?)
}

/// Save extra settings to `app-settings.json`.
///
/// # Errors
///
/// Returns an error if the file cannot be written.
pub fn save_extra_settings(data_dir: &Path, settings: &ExtraSettings) -> anyhow::Result<()> {
    let json = serde_json::to_vec_pretty(settings)?;
    std::fs::write(data_dir.join("app-settings.json"), json)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Known peers (invite addresses, persisted)
// ---------------------------------------------------------------------------

/// Load peer id -> invite text mappings from `known-peers.json`.
fn load_known_peers(data_dir: &Path) -> HashMap<String, String> {
    let path = data_dir.join("known-peers.json");
    let Ok(json) = std::fs::read(&path) else {
        return HashMap::new();
    };
    serde_json::from_slice(&json).unwrap_or_default()
}

/// Save peer id -> invite text mappings to `known-peers.json`.
fn save_known_peers(data_dir: &Path, peers: &HashMap<String, String>) -> anyhow::Result<()> {
    let json = serde_json::to_vec_pretty(peers)?;
    std::fs::write(data_dir.join("known-peers.json"), json)?;
    Ok(())
}

/// Build the invite text for a node address: endpoint id, plus
/// direct addresses after `@`, in the format
/// `KnownPeerCache::parse_invite` accepts.
#[must_use]
pub fn invite_text_for(addr: &iroh::EndpointAddr) -> String {
    let id = addr.id.to_string();
    let direct: Vec<String> = addr.ip_addrs().map(ToString::to_string).collect();
    if direct.is_empty() {
        id
    } else {
        format!("{id}@{}", direct.join(","))
    }
}

// ---------------------------------------------------------------------------
// Limits and chunking
// ---------------------------------------------------------------------------

/// Reject text messages over 64 KiB.
///
/// # Errors
///
/// Returns an error when the text is too large.
pub fn validate_text_message(text: &str) -> anyhow::Result<()> {
    if text.len() > MAX_TEXT_BYTES {
        anyhow::bail!("message is {} bytes, over the 64 KiB limit", text.len());
    }
    Ok(())
}

/// Reject files over 100 MiB.
///
/// # Errors
///
/// Returns an error when the file is too large.
pub fn validate_file_size(size: u64) -> anyhow::Result<()> {
    if size > MAX_FILE_BYTES {
        anyhow::bail!("file is {size} bytes, over the 100 MiB limit");
    }
    Ok(())
}

/// Number of 64 KiB chunks needed for `total` bytes.
#[must_use]
pub fn chunk_count(total: usize, chunk_size: usize) -> usize {
    if chunk_size == 0 || total == 0 {
        return 0;
    }
    total.div_ceil(chunk_size)
}

/// Split bytes into 64 KiB chunks.
#[must_use]
pub fn split_chunks(data: &[u8], chunk_size: usize) -> Vec<&[u8]> {
    if chunk_size == 0 {
        return Vec::new();
    }
    data.chunks(chunk_size).collect()
}

// ---------------------------------------------------------------------------
// Backup export / import
// ---------------------------------------------------------------------------

/// Versioned backup payload: identity, settings and all records.
/// The identity is stored as hex-encoded full identity bytes
/// (secrets included), so a restored backup can sign and
/// decapsulate exactly like the original.
#[derive(Serialize, Deserialize)]
struct BackupPayload {
    version: u32,
    identity: String,
    settings: SettingsRecord,
    extra: ExtraSettings,
    contacts: Vec<ContactRecord>,
    conversations: Vec<ConversationRecord>,
    messages: Vec<MessageRecord>,
}

/// What an import restored.
#[derive(Clone, Debug)]
pub struct BackupSummary {
    /// Identity restored from the backup.
    pub identity: PersistedIdentity,
    /// Contacts restored.
    pub contacts: usize,
    /// Conversations restored.
    pub conversations: usize,
    /// Messages restored.
    pub messages: usize,
}

/// Build the encrypted backup bytes: `salt (16 bytes) ||
/// ChaCha20-Poly1305 ciphertext`, with the key derived from the
/// passphrase with Argon2id. Shared by [`export_backup`] (which
/// writes the bytes to a file) and the backup-export UI, which hands
/// the bytes to the native save picker (`save_data`) instead, so the
/// user chooses the destination in the system picker on every
/// platform, including Android.
///
/// # Errors
///
/// Returns an error if the store cannot be read or encryption fails.
pub fn export_backup_bytes(
    store: &Store,
    identity: &PersistedIdentity,
    extra: &ExtraSettings,
    passphrase: &str,
) -> anyhow::Result<Vec<u8>> {
    let payload = BackupPayload {
        version: BACKUP_VERSION,
        identity: identity.to_hex(),
        settings: store.settings()?,
        extra: extra.clone(),
        contacts: store.list_contacts()?,
        conversations: store.list_conversations()?,
        messages: store.list_messages()?,
    };
    let json = serde_json::to_vec(&payload)?;
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let key = derive_store_key(passphrase, &salt)?;
    let ciphertext = encrypt(&key, &json, b"yzchat backup v1")
        .map_err(|e| anyhow::anyhow!("backup encryption failed: {e}"))?;
    let mut out = salt.to_vec();
    out.extend_from_slice(&ciphertext);
    info!(
        "backup exported: {} contacts, {} conversations, {} messages",
        payload.contacts.len(),
        payload.conversations.len(),
        payload.messages.len()
    );
    Ok(out)
}

/// Export identity + settings + all records to an encrypted file.
/// The file is `salt (16 bytes) || ChaCha20-Poly1305 ciphertext`,
/// with the key derived from the passphrase with Argon2id.
///
/// # Errors
///
/// Returns an error if the store cannot be read or the file cannot
/// be written.
pub fn export_backup(
    store: &Store,
    identity: &PersistedIdentity,
    extra: &ExtraSettings,
    path: &Path,
    passphrase: &str,
) -> anyhow::Result<()> {
    let bytes = export_backup_bytes(store, identity, extra, passphrase)?;
    std::fs::write(path, bytes)?;
    Ok(())
}

/// Import a backup file: validates the version, decrypts with the
/// passphrase-derived key, and restores every record into the store.
/// The caller must save the returned identity with `save_identity`.
///
/// # Errors
///
/// Returns an error if the file is missing, malformed, has an
/// unsupported version, or the passphrase is wrong.
pub fn import_backup(
    store: &Store,
    path: &Path,
    passphrase: &str,
) -> anyhow::Result<BackupSummary> {
    let data = std::fs::read(path)?;
    if data.len() < 16 + 28 {
        anyhow::bail!("backup file is too short to be valid");
    }
    let (salt, ciphertext) = data.split_at(16);
    let key = derive_store_key(passphrase, salt)?;
    let json = decrypt(&key, ciphertext, b"yzchat backup v1").map_err(|_| {
        anyhow::anyhow!("backup decryption failed: wrong passphrase or corrupt file")
    })?;
    let payload: BackupPayload = serde_json::from_slice(&json)?;
    if payload.version != BACKUP_VERSION {
        anyhow::bail!("unsupported backup version {}", payload.version);
    }
    for contact in &payload.contacts {
        store.put_contact(contact)?;
    }
    for conversation in &payload.conversations {
        store.put_conversation(conversation)?;
    }
    for message in &payload.messages {
        store.put_message(message)?;
    }
    store.put_settings(&payload.settings)?;
    Ok(BackupSummary {
        identity: PersistedIdentity::from_hex(&payload.identity)?,
        contacts: payload.contacts.len(),
        conversations: payload.conversations.len(),
        messages: payload.messages.len(),
    })
}

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

/// A request to the background node task, which owns the P2P node.
enum NodeRequest {
    /// Send one raw frame to a peer; the reply reports success.
    Send {
        addr: iroh::EndpointAddr,
        payload: Vec<u8>,
        done: tokio::sync::oneshot::Sender<bool>,
    },
    /// Send a text message through the messaging session (ratchet
    /// encryption, node send, Sent marking); the reply is `None` on
    /// success or the error text. When sending fails after the
    /// message was persisted, it stays Queued in the store.
    SendText {
        addr: iroh::EndpointAddr,
        conversation_id: Uuid,
        text: String,
        done: tokio::sync::oneshot::Sender<Option<String>>,
    },
    /// Send a handshake frame to a peer over the node, with the
    /// node task's send timeout. Fire-and-forget: the UI thread
    /// must not block on a dial. The node task reports a timeout
    /// or failure by clearing the peer's in-flight handshake
    /// marker, so the next send retries with a fresh Initiate.
    SendHandshake {
        addr: iroh::EndpointAddr,
        frame: HandshakeFrame,
    },
}

/// Header frame sent before the chunks of a file transfer.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct FileHeader {
    /// Always `"file-header"`.
    kind: String,
    /// Transfer id shared with every chunk.
    transfer_id: Uuid,
    /// Original file name.
    file_name: String,
    /// Media kind: `"file"`, `"image"`, `"video"`, `"voice"`,
    /// `"gif"` or `"sticker"`.
    media_kind: String,
    /// Conversation the file belongs to (shared conversation id).
    conversation_id: String,
    /// Total byte size.
    size_bytes: u64,
    /// Total number of chunks that follow.
    total_chunks: u32,
    /// BLAKE3 hash of the file bytes, hex.
    blake3_hex: String,
}

/// Shared state behind the Slint callbacks.
pub struct AppState {
    store: Arc<Store>,
    session: Arc<MessagingSession>,
    node_tx: tokio::sync::mpsc::Sender<NodeRequest>,
    runtime: tokio::runtime::Runtime,
    data_dir: PathBuf,
    store_key: [u8; 32],
    identity: PersistedIdentity,
    /// Identity fingerprint (for display and safety numbers).
    fingerprint: String,
    /// Local peer id for messaging: the P2P endpoint id. The
    /// messaging layer keys ratchets and senders by endpoint id, so
    /// the session is built on this, not on the fingerprint.
    local_peer_id: String,
    current_conversation: Mutex<Option<Uuid>>,
    chat_peer: Mutex<HashMap<String, String>>,
    chat_id: Mutex<HashMap<String, Uuid>>,
    reply_to: Mutex<Option<Uuid>>,
    reply_context: Mutex<String>,
    call: Mutex<Option<CallSession>>,
    peer_connection: Mutex<Option<std::sync::Arc<dyn PeerConnection>>>,
    known_peers: Mutex<HashMap<String, iroh::EndpointAddr>>,
    /// Peers' public identities (hybrid signing + KEM public
    /// keys), learned from the app-layer public-identity exchange
    /// and persisted in `peer-identities.json`. The real handshake
    /// needs these keys; an invite carries only the fingerprint,
    /// never the keys themselves.
    peer_identities: Mutex<HashMap<String, PublicIdentity>>,
    /// Identity fingerprints expected for peers, from v2 invites
    /// and mDNS TXT records. An exchanged identity whose
    /// fingerprint does not match the expected one is rejected.
    expected_fingerprints: Mutex<HashMap<String, String>>,
    /// LAN peers discovered by the mDNS browser, keyed by
    /// endpoint id hex. Empty when nothing is on the LAN (or when
    /// mDNS is unavailable); never faked.
    lan_peers: Mutex<HashMap<String, PeerInfo>>,
    /// Whether the mDNS browser started successfully.
    mdns_available: Mutex<bool>,
    /// Handshake frames that arrived before the sender's public
    /// identity did, keyed by peer id: processed as soon as the
    /// identity exchange lands.
    pending_handshake_frames: Mutex<HashMap<String, Vec<u8>>>,
    /// Peers with a handshake Initiate sent and a Respond awaited.
    handshake_inflight: Mutex<HashSet<String>>,
    /// Group keys waiting for a 1:1 session with the member:
    /// (group id, member peer id). Flushed when a handshake with
    /// that member completes.
    pending_group_keys: Mutex<Vec<(Uuid, String)>>,
    /// Peer ids picked for the group being created or edited in
    /// the Create Group screen.
    group_draft_members: Mutex<Vec<String>>,
    /// Group being edited, if any (`None` while creating a new one).
    group_draft_id: Mutex<Option<Uuid>>,
    extra_settings: Mutex<ExtraSettings>,
    /// In-progress incoming file transfers: transfer id ->
    /// (reassembler, header if it has arrived yet). Chunks can
    /// arrive before the header (separate streams), so the header
    /// is optional until it shows up.
    reassemblers: Mutex<HashMap<Uuid, (Reassembler, Option<FileHeader>)>>,
}

impl AppState {
    /// Dialable address for a peer, if one was learned from an invite.
    fn peer_addr(&self, peer_id: &str) -> Option<iroh::EndpointAddr> {
        self.known_peers.lock().ok()?.get(peer_id).cloned()
    }

    /// Send one frame over P2P from a synchronous context (the
    /// Slint UI thread). Returns `true` on success.
    fn send_envelope(&self, addr: &iroh::EndpointAddr, payload: &[u8]) -> bool {
        self.runtime
            .block_on(self.send_envelope_async(addr, payload))
    }

    /// Send one frame over P2P from an async context, via the node
    /// task. Returns `true` on success.
    async fn send_envelope_async(&self, addr: &iroh::EndpointAddr, payload: &[u8]) -> bool {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let request = NodeRequest::Send {
            addr: addr.clone(),
            payload: payload.to_vec(),
            done: done_tx,
        };
        if self.node_tx.send(request).await.is_err() {
            return false;
        }
        done_rx.await.unwrap_or(false)
    }

    /// Send a text message through the node task (ratchet
    /// encryption, node send, Sent marking). Returns `None` when the
    /// message was sent, or the error text. A transport failure
    /// after persistence leaves the message Queued in the store.
    fn send_text_via_node(
        &self,
        addr: &iroh::EndpointAddr,
        conversation_id: Uuid,
        text: &str,
    ) -> Option<String> {
        self.runtime.block_on(async {
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            let request = NodeRequest::SendText {
                addr: addr.clone(),
                conversation_id,
                text: text.to_string(),
                done: done_tx,
            };
            if self.node_tx.send(request).await.is_err() {
                return Some("P2P node task is not running".to_string());
            }
            done_rx
                .await
                .unwrap_or(Some("P2P node task stopped while sending".to_string()))
        })
    }
}

// ---------------------------------------------------------------------------
// Peer public identities and the real handshake
// ---------------------------------------------------------------------------
//
// The old static-DH adapter is gone: it derived a shared secret from
// the peers' long-term endpoint keys with no fresh key material and
// no authentication, and `MessagingSession::establish_session` no
// longer accepts it. Sessions now start with the real hybrid KEM +
// Noise handshake (`MessagingSession::establish_session` /
// `accept_session` / `complete_session`), which needs the peer's
// hybrid KEM + signing public keys.
//
// Those keys do not come from an invite: an invite carries only the
// endpoint id and, in v2, the identity fingerprint. The keys are
// exchanged in the clear over P2P first — public keys are public —
// in a small JSON frame (`IdentityExchangeFrame`); the fingerprint
// from the v2 invite or the mDNS TXT record is then checked against
// the exchanged identity, so a key that does not match the
// fingerprint the user was given is rejected outright. When no
// fingerprint was ever exchanged (v1 invite), the first exchange is
// trust-on-first-use and the safety number — computed from the
// exchanged fingerprint — is what the user verifies out of band.
// Exchanged identities are persisted in `peer-identities.json`, so
// a handshake can start immediately on the next launch.

/// App-layer public-identity exchange frame: our public identity
/// (hybrid signing + KEM public keys, hex of `PublicIdentity`
/// bytes) so the peer can run the real handshake against our keys —
/// and we can run it against theirs.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct IdentityExchangeFrame {
    /// Always `"yzchat-public-identity-v1"`.
    kind: String,
    /// Sender's endpoint id hex.
    peer_id: String,
    /// Hex of `PublicIdentity` bytes (`YZPB01` format).
    identity_hex: String,
}

/// App-layer group-key distribution frame: the shared group key,
/// ratchet-encrypted for one member by the messaging layer.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct GroupKeyFrame {
    /// Always `"yzchat-group-key-v1"`.
    kind: String,
    /// Group (conversation) id.
    group_id: String,
    /// Key epoch the key belongs to.
    epoch: u32,
    /// Hex of the ratchet-encrypted group key bytes.
    key_hex: String,
    /// Sender's endpoint id hex.
    sender: String,
    /// Group title, so the receiver can list the group.
    title: String,
    /// Group members (peer ids), so the receiver can list them.
    members: Vec<String>,
}

/// App-layer group-message frame: a text message encrypted under
/// the group's shared key.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct GroupMessageFrame {
    /// Always `"yzchat-group-message-v1"`.
    kind: String,
    /// Group (conversation) id.
    group_id: String,
    /// Key epoch the ciphertext was encrypted under.
    epoch: u32,
    /// Hex of the group-encrypted message bytes.
    ciphertext_hex: String,
    /// Sender's endpoint id hex.
    sender: String,
}

/// Serialised bytes of a public identity, in the same format as
/// `Identity::public_identity_bytes`: magic `"YZPB01"`, then two
/// u32 little-endian length-prefixed fields (signing public key,
/// then KEM public key). Parse with `PublicIdentity::from_bytes`.
fn public_identity_bytes(identity: &PublicIdentity) -> Vec<u8> {
    let mut out = b"YZPB01".to_vec();
    for field in [&identity.signing_public, &identity.kem_public] {
        out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// Load peer id -> public identity mappings from
/// `peer-identities.json`. Unknown or corrupt entries are skipped,
/// never guessed.
fn load_peer_identities(data_dir: &Path) -> HashMap<String, PublicIdentity> {
    let Ok(json) = std::fs::read(data_dir.join("peer-identities.json")) else {
        return HashMap::new();
    };
    let map: HashMap<String, String> = serde_json::from_slice(&json).unwrap_or_default();
    map.into_iter()
        .filter_map(|(peer_id, hex)| {
            hex_decode(&hex)
                .ok()
                .and_then(|bytes| PublicIdentity::from_bytes(&bytes).ok())
                .map(|identity| (peer_id, identity))
        })
        .collect()
}

/// Save peer id -> public identity mappings to
/// `peer-identities.json` (hex of `PublicIdentity` bytes).
fn save_peer_identities(data_dir: &Path, identities: &HashMap<String, PublicIdentity>) {
    let map: HashMap<String, String> = identities
        .iter()
        .map(|(peer_id, identity)| {
            (
                peer_id.clone(),
                hex_encode(&public_identity_bytes(identity)),
            )
        })
        .collect();
    let result = serde_json::to_vec_pretty(&map)
        .map_err(anyhow::Error::from)
        .and_then(|json| {
            std::fs::write(data_dir.join("peer-identities.json"), json).map_err(anyhow::Error::from)
        });
    if let Err(e) = result {
        warn!("could not persist peer identities: {e}");
    }
}

/// Load expected identity fingerprints for peers: from
/// `peer-fingerprints.json`, plus any v2 invite stored in the
/// known-peers map.
fn load_expected_fingerprints(
    data_dir: &Path,
    known_peers: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut fingerprints: HashMap<String, String> =
        std::fs::read(data_dir.join("peer-fingerprints.json"))
            .ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .unwrap_or_default();
    for (peer_id, invite) in known_peers {
        if let Ok(parsed) = KnownPeerCache::parse_invite_full(invite) {
            if let Some(fingerprint) = parsed.identity_fingerprint {
                fingerprints.insert(peer_id.clone(), fingerprint);
            }
        }
    }
    fingerprints
}

/// Save expected identity fingerprints to `peer-fingerprints.json`.
fn save_expected_fingerprints(data_dir: &Path, fingerprints: &HashMap<String, String>) {
    let result = serde_json::to_vec_pretty(fingerprints)
        .map_err(anyhow::Error::from)
        .and_then(|json| {
            std::fs::write(data_dir.join("peer-fingerprints.json"), json)
                .map_err(anyhow::Error::from)
        });
    if let Err(e) = result {
        warn!("could not persist expected fingerprints: {e}");
    }
}

/// Record the identity fingerprint expected for a peer (from a v2
/// invite or an mDNS TXT record) and persist it.
fn record_expected_fingerprint(state: &AppState, peer_id: &str, fingerprint: &str) {
    let fingerprint = fingerprint.to_ascii_lowercase();
    let changed = match state.expected_fingerprints.lock() {
        Ok(mut guard) => {
            if guard.get(peer_id).is_some_and(|old| old == &fingerprint) {
                false
            } else {
                guard.insert(peer_id.to_string(), fingerprint);
                true
            }
        }
        Err(_) => false,
    };
    if changed {
        if let Ok(guard) = state.expected_fingerprints.lock() {
            save_expected_fingerprints(&state.data_dir, &guard);
        }
    }
}

impl AppState {
    /// A peer's exchanged public identity, if one has arrived.
    fn peer_public_identity(&self, peer_id: &str) -> Option<PublicIdentity> {
        self.peer_identities.lock().ok()?.get(peer_id).cloned()
    }

    /// The identity fingerprint expected for a peer, if a v2 invite
    /// or mDNS advertisement supplied one.
    fn expected_fingerprint(&self, peer_id: &str) -> Option<String> {
        self.expected_fingerprints
            .lock()
            .ok()?
            .get(peer_id)
            .cloned()
    }

    /// Whether a handshake Initiate is already in flight for a peer.
    fn handshake_inflight(&self, peer_id: &str) -> bool {
        self.handshake_inflight
            .lock()
            .is_ok_and(|guard| guard.contains(peer_id))
    }

    /// Mark a handshake Initiate as in flight for a peer.
    fn mark_handshake_inflight(&self, peer_id: &str) {
        if let Ok(mut guard) = self.handshake_inflight.lock() {
            guard.insert(peer_id.to_string());
        }
    }

    /// Clear a peer's in-flight handshake marker (completed,
    /// rejected, or timed out and safe to retry).
    fn clear_handshake_inflight(&self, peer_id: &str) {
        if let Ok(mut guard) = self.handshake_inflight.lock() {
            guard.remove(peer_id);
        }
    }

    /// Hand a handshake frame to the node task for sending. The
    /// node task owns the node, so the UI thread never dials.
    fn send_handshake_via_node_task(
        &self,
        addr: &iroh::EndpointAddr,
        frame: HandshakeFrame,
    ) -> bool {
        self.node_tx
            .blocking_send(NodeRequest::SendHandshake {
                addr: addr.clone(),
                frame,
            })
            .is_ok()
    }
}

/// The peer's KEM + signing public keys, from its exchanged public
/// identity.
///
/// # Errors
///
/// Returns an error when no public identity has been exchanged for
/// the peer yet, or the stored keys are malformed.
fn peer_keys(
    state: &AppState,
    peer_id: &str,
) -> anyhow::Result<(HybridKemPublicKey, HybridVerifyingKey)> {
    let identity = state
        .peer_public_identity(peer_id)
        .ok_or_else(|| anyhow::anyhow!("no public identity exchanged for peer {peer_id} yet"))?;
    let kem = HybridKemPublicKey::from_bytes(&identity.kem_public)
        .map_err(|e| anyhow::anyhow!("peer's KEM public key is malformed: {e}"))?;
    let sig = HybridVerifyingKey::from_bytes(&identity.signing_public)
        .map_err(|e| anyhow::anyhow!("peer's signing public key is malformed: {e}"))?;
    Ok((kem, sig))
}

/// Begin a session handshake with a peer, as initiator: run the
/// hybrid KEM + Noise handshake against the peer's exchanged public
/// keys and return the Initiate frame to send.
///
/// # Errors
///
/// Returns an error when the peer's keys are unknown or the
/// handshake cannot be started.
fn initiate_handshake(state: &AppState, peer_id: &str) -> anyhow::Result<HandshakeFrame> {
    let (kem, sig) = peer_keys(state, peer_id)?;
    state
        .session
        .establish_session(peer_id, &kem, &sig)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Handle one incoming handshake frame's bytes for a peer: an
/// Initiate is accepted (returning the Respond frame to send back),
/// a Respond completes a handshake this side initiated (returning
/// `None`).
///
/// # Errors
///
/// Returns an error when the peer's keys are unknown or the
/// handshake step fails.
fn handle_handshake_bytes(
    state: &AppState,
    peer_id: &str,
    payload: &[u8],
) -> anyhow::Result<Option<HandshakeFrame>> {
    let (kem, sig) = peer_keys(state, peer_id)?;
    let peer: iroh::EndpointId = peer_id
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid peer id {peer_id}: {e}"))?;
    let frame = IncomingFrame {
        peer,
        payload: payload.to_vec(),
    };
    state
        .session
        .handle_handshake_frame(frame, &kem, &sig)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Take a handshake frame held for a peer while its public identity
/// was still missing, if one was stashed.
fn take_pending_handshake_frame(state: &AppState, peer_id: &str) -> Option<Vec<u8>> {
    state.pending_handshake_frames.lock().ok()?.remove(peer_id)
}

/// Record a peer's exchanged public identity, after checking it
/// against the fingerprint from their v2 invite or LAN
/// advertisement when one is known. Also fills in the contact's
/// safety number from the real keys when it is still missing.
///
/// # Errors
///
/// Returns an error when the identity's fingerprint does not match
/// the expected fingerprint: the keys are rejected, never stored.
fn note_peer_identity(
    state: &AppState,
    peer_id: &str,
    identity: &PublicIdentity,
) -> anyhow::Result<()> {
    if let Some(expected) = state.expected_fingerprint(peer_id) {
        if identity.fingerprint() != expected {
            anyhow::bail!(
                "identity fingerprint {} does not match the fingerprint from the invite / LAN advertisement ({expected})",
                identity.fingerprint()
            );
        }
    }
    let snapshot = match state.peer_identities.lock() {
        Ok(mut guard) => {
            if guard.get(peer_id) == Some(identity) {
                None
            } else {
                guard.insert(peer_id.to_string(), identity.clone());
                Some(guard.clone())
            }
        }
        Err(_) => None,
    };
    if let Some(snapshot) = snapshot {
        save_peer_identities(&state.data_dir, &snapshot);
    }
    if let Ok(contacts) = state.store.list_contacts() {
        for mut contact in contacts {
            if contact.peer_id == peer_id && contact.safety_number.is_none() {
                contact.safety_number = Some(safety_number_from_public_identity(
                    &state.fingerprint,
                    identity,
                ));
                if let Err(e) = state.store.put_contact(&contact) {
                    warn!("could not store safety number: {e}");
                }
            }
        }
    }
    info!("public identity recorded for peer {peer_id}");
    Ok(())
}

/// Our public-identity exchange frame, as bytes.
fn identity_exchange_bytes(state: &AppState) -> anyhow::Result<Vec<u8>> {
    let identity = state.identity.identity()?;
    let frame = IdentityExchangeFrame {
        kind: "yzchat-public-identity-v1".to_string(),
        peer_id: state.local_peer_id.clone(),
        identity_hex: hex_encode(&identity.public_identity_bytes()),
    };
    Ok(serde_json::to_vec(&frame)?)
}

/// Send our public identity to a peer from a synchronous context
/// (the Slint UI thread), via the node task. Returns `true` when
/// the node task accepted the send.
fn send_public_identity(state: &AppState, addr: &iroh::EndpointAddr) -> bool {
    match identity_exchange_bytes(state) {
        Ok(bytes) => state.send_envelope(addr, &bytes),
        Err(e) => {
            warn!("could not build public identity frame: {e}");
            false
        }
    }
}

/// Send our public identity to a peer from an async context (the
/// node task). Returns `true` on success.
async fn send_public_identity_async(state: &AppState, addr: &iroh::EndpointAddr) -> bool {
    match identity_exchange_bytes(state) {
        Ok(bytes) => state.send_envelope_async(addr, &bytes).await,
        Err(e) => {
            warn!("could not build public identity frame: {e}");
            false
        }
    }
}

/// Establish the Double Ratchet session for a peer if none exists,
/// using the real hybrid KEM + Noise handshake.
///
/// The peer's public identity goes first (the responder needs our
/// keys to accept the Initiate frame); then the Initiate frame is
/// handed to the node task, which sends it with
/// `send_handshake_via_node`. When the peer's keys have not been
/// exchanged yet, our identity is sent so the peer can reply with
/// theirs, and the handshake starts when that reply lands — the
/// call still succeeds, because the contact itself is usable and
/// the session completes in the background.
///
/// # Errors
///
/// Returns an error only when the handshake itself cannot be
/// started (bad peer keys) or the node task is gone.
pub fn establish_peer_session(state: &AppState, peer_endpoint_id: &str) -> anyhow::Result<()> {
    if state.session.has_session(peer_endpoint_id) {
        return Ok(());
    }
    if state.handshake_inflight(peer_endpoint_id) {
        return Ok(());
    }
    let Some(addr) = state.peer_addr(peer_endpoint_id) else {
        // No dialable address yet: nothing to send to. The
        // handshake starts once an invite or LAN discovery provides one.
        return Ok(());
    };
    // The responder needs our public keys before it can accept the
    // Initiate frame, so our identity goes first — every time; it
    // is idempotent and doubles as the request for theirs.
    send_public_identity(state, &addr);
    if state.peer_public_identity(peer_endpoint_id).is_none() {
        info!("waiting for {peer_endpoint_id}'s public identity before handshaking");
        return Ok(());
    }
    let frame = initiate_handshake(state, peer_endpoint_id)?;
    state.mark_handshake_inflight(peer_endpoint_id);
    if !state.send_handshake_via_node_task(&addr, frame) {
        state.clear_handshake_inflight(peer_endpoint_id);
        anyhow::bail!("P2P node task is not running");
    }
    info!("handshake initiated with {peer_endpoint_id}");
    Ok(())
}

/// Handle one incoming handshake frame from a peer (the node task
/// owns the node, so replies go out over it directly). An Initiate
/// is accepted and its Respond frame sent back with
/// `send_handshake_via_node` under an 8-second dial timeout; a
/// Respond completes a handshake this side initiated. When the
/// peer's public identity has not arrived yet, the frame is held
/// and our identity is sent so the peer can reply with theirs.
/// Returns `true` when the UI should refresh.
async fn handle_incoming_handshake(
    state: &Arc<AppState>,
    node: &Node,
    frame: IncomingFrame,
) -> bool {
    let peer_id = frame.peer.to_string();
    if state.peer_public_identity(&peer_id).is_none() {
        if let Ok(mut pending) = state.pending_handshake_frames.lock() {
            pending.insert(peer_id.clone(), frame.payload.clone());
        }
        if let Some(addr) = state.peer_addr(&peer_id) {
            send_public_identity_async(state, &addr).await;
        }
        warn!("handshake frame from {peer_id} held until their public identity arrives");
        return false;
    }
    match handle_handshake_bytes(state, &peer_id, &frame.payload) {
        Ok(Some(reply)) => {
            let addr = state
                .peer_addr(&peer_id)
                .unwrap_or_else(|| iroh::EndpointAddr::new(frame.peer));
            match tokio::time::timeout(
                std::time::Duration::from_secs(8),
                state.session.send_handshake_via_node(node, addr, &reply),
            )
            .await
            {
                Ok(Ok(())) => {
                    info!("handshake reply sent to {peer_id}");
                    flush_pending_group_keys(state, &peer_id);
                    true
                }
                Ok(Err(e)) => {
                    warn!("could not send handshake reply to {peer_id}: {e}");
                    false
                }
                Err(_) => {
                    warn!(
                        "handshake reply to {peer_id} timed out (dial took over 8s); the peer retries when it next sends"
                    );
                    false
                }
            }
        }
        Ok(None) => {
            // The peer answered a handshake we initiated: our
            // session is complete.
            state.clear_handshake_inflight(&peer_id);
            info!("handshake with {peer_id} complete");
            flush_pending_group_keys(state, &peer_id);
            true
        }
        Err(e) => {
            warn!("handshake frame from {peer_id} rejected: {e}");
            state.clear_handshake_inflight(&peer_id);
            false
        }
    }
}

/// Handle an incoming public-identity exchange frame: verify and
/// record the peer's keys, share ours back when theirs is new, and
/// answer any Initiate frame that arrived before the identity did.
/// Returns `true` when the UI should refresh.
async fn handle_identity_exchange(
    state: &Arc<AppState>,
    node: &Node,
    peer: &iroh::EndpointId,
    exchange: &IdentityExchangeFrame,
) -> bool {
    let peer_id = peer.to_string();
    if exchange.peer_id != peer_id {
        warn!(
            "public identity from {peer_id} names a different peer {}",
            exchange.peer_id
        );
        return false;
    }
    let Ok(bytes) = hex_decode(&exchange.identity_hex) else {
        warn!("public identity from {peer_id} is not valid hex");
        return false;
    };
    let Ok(identity) = PublicIdentity::from_bytes(&bytes) else {
        warn!("public identity from {peer_id} failed to parse");
        return false;
    };
    let is_new = state.peer_public_identity(&peer_id).is_none();
    if let Err(e) = note_peer_identity(state, &peer_id, &identity) {
        warn!("rejected public identity from {peer_id}: {e}");
        return false;
    }
    if is_new {
        if let Some(addr) = state.peer_addr(&peer_id) {
            send_public_identity_async(state, &addr).await;
        }
        if let Some(payload) = take_pending_handshake_frame(state, &peer_id) {
            return handle_incoming_handshake(
                state,
                node,
                IncomingFrame {
                    peer: *peer,
                    payload,
                },
            )
            .await;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Groups (create / add / remove / send)
// ---------------------------------------------------------------------------

/// The stored conversation record for a conversation id, if any.
fn conversation_record(state: &AppState, conversation_id: Uuid) -> Option<ConversationRecord> {
    state
        .store
        .list_conversations()
        .ok()?
        .into_iter()
        .find(|conversation| conversation.id == conversation_id.to_string())
}

/// The kind of a stored conversation (`"direct"`, `"group"` or
/// `"channel"`), if it exists.
fn conversation_kind(state: &AppState, conversation_id: Uuid) -> Option<String> {
    conversation_record(state, conversation_id).map(|record| record.kind)
}

/// Persist a text message locally as Queued (no ratchet session
/// exists yet, so nothing can be sent — the message is kept, not
/// dropped, and shows in the chat history).
fn queue_text_locally(state: &AppState, conversation_id: Uuid, text: &str) {
    let record = MessageRecord {
        id: Uuid::now_v7().to_string(),
        conversation_id: conversation_id.to_string(),
        sender_id: state.local_peer_id.clone(),
        kind: "text".to_string(),
        body: text.to_string(),
        reply_to: None,
        media_id: None,
        sent_millis: now_millis(),
        status: "queued".to_string(),
    };
    if let Err(e) = state.store.put_message(&record) {
        warn!("could not queue message locally: {e}");
    }
}

/// Send a text message to a group: encrypt it under the group's
/// shared key, persist the own copy, and fan the ciphertext out to
/// every member with a dialable address.
///
/// # Errors
///
/// Returns an error when the group is unknown, the message is too
/// large, or encryption / persistence fails.
pub fn send_group_text_message(
    state: &AppState,
    conversation_id: Uuid,
    text: &str,
) -> anyhow::Result<()> {
    validate_text_message(text)?;
    let (epoch, ciphertext) = state
        .session
        .encrypt_group_message(conversation_id, text.as_bytes())?;
    let frame = GroupMessageFrame {
        kind: "yzchat-group-message-v1".to_string(),
        group_id: conversation_id.to_string(),
        epoch,
        ciphertext_hex: hex_encode(&ciphertext),
        sender: state.local_peer_id.clone(),
    };
    let bytes = serde_json::to_vec(&frame)?;
    let mut sent_any = false;
    for member in state.session.group_members(conversation_id)? {
        if member == state.local_peer_id {
            continue;
        }
        if let Some(addr) = state.peer_addr(&member) {
            sent_any |= state.send_envelope(&addr, &bytes);
        }
    }
    state.store.put_message(&MessageRecord {
        id: Uuid::now_v7().to_string(),
        conversation_id: conversation_id.to_string(),
        sender_id: state.local_peer_id.clone(),
        kind: "text".to_string(),
        body: text.to_string(),
        reply_to: None,
        media_id: None,
        sent_millis: now_millis(),
        status: if sent_any { "sent" } else { "queued" }.to_string(),
    })?;
    touch_conversation(state, conversation_id);
    Ok(())
}

/// Keep a stored group conversation record's member list in sync
/// with the live group session after an add / remove.
fn sync_group_record_members(state: &AppState, group_id: Uuid, members: &[String]) {
    let Ok(mut conversations) = state.store.list_conversations() else {
        return;
    };
    for conversation in &mut conversations {
        if conversation.id == group_id.to_string() {
            conversation.members = members.to_vec();
            if let Err(e) = state.store.put_conversation(conversation) {
                warn!("could not update group record: {e}");
            }
        }
    }
}

/// Distribute the current group key to one member over their 1:1
/// ratchet session.
///
/// # Errors
///
/// Returns an error when the group or the member's ratchet session
/// is unknown, or the key frame cannot be sent.
fn distribute_group_key_to_member(
    state: &AppState,
    group_id: Uuid,
    member_id: &str,
) -> anyhow::Result<()> {
    let record = conversation_record(state, group_id)
        .ok_or_else(|| anyhow::anyhow!("unknown group {group_id}"))?;
    let (epoch, key_bytes) = state.session.distribute_group_key(group_id, member_id)?;
    let addr = state
        .peer_addr(member_id)
        .ok_or_else(|| anyhow::anyhow!("no dialable address for {member_id}"))?;
    let frame = GroupKeyFrame {
        kind: "yzchat-group-key-v1".to_string(),
        group_id: group_id.to_string(),
        epoch,
        key_hex: hex_encode(&key_bytes),
        sender: state.local_peer_id.clone(),
        title: record.title.clone(),
        members: record.members.clone(),
    };
    let bytes = serde_json::to_vec(&frame)?;
    if !state.send_envelope(&addr, &bytes) {
        anyhow::bail!("P2P node task is not running");
    }
    Ok(())
}

/// Distribute the group key to a member when possible; when the
/// member has no 1:1 session yet, remember the key for delivery
/// once their handshake completes instead of dropping it.
fn distribute_group_key_best_effort(state: &AppState, group_id: Uuid, member_id: &str) -> bool {
    match distribute_group_key_to_member(state, group_id, member_id) {
        Ok(()) => true,
        Err(e) => {
            info!("group key for {member_id} waits for a session: {e}");
            if let Ok(mut pending) = state.pending_group_keys.lock() {
                let entry = (group_id, member_id.to_string());
                if !pending.contains(&entry) {
                    pending.push(entry);
                }
            }
            false
        }
    }
}

/// Deliver queued group keys to a member now that a handshake with
/// them has completed.
fn flush_pending_group_keys(state: &AppState, peer_id: &str) {
    let pending: Vec<(Uuid, String)> = match state.pending_group_keys.lock() {
        Ok(mut guard) => {
            let (ready, rest): (Vec<_>, Vec<_>) =
                guard.drain(..).partition(|(_, member)| member == peer_id);
            *guard = rest;
            ready
        }
        Err(_) => return,
    };
    for (group_id, member_id) in pending {
        if !distribute_group_key_best_effort(state, group_id, &member_id) {
            info!("group key for {member_id} still waiting for a session");
        }
    }
}

/// Create a group with the given members, and distribute the group
/// key to each member that already has a 1:1 session (the rest get
/// it when their handshake completes). The new group becomes the
/// current conversation.
///
/// # Errors
///
/// Returns an error when the title is empty, no members were
/// picked, or the group cannot be stored.
pub fn create_group(
    state: &AppState,
    title: &str,
    members: Vec<String>,
) -> anyhow::Result<Conversation> {
    let title = title.trim();
    if title.is_empty() {
        anyhow::bail!("enter a group name");
    }
    let mut members: Vec<String> = members
        .into_iter()
        .filter(|member| member != &state.local_peer_id)
        .collect();
    members.sort();
    members.dedup();
    if members.is_empty() {
        anyhow::bail!("pick at least one contact for the group");
    }
    let conversation = state.session.create_group(title, members.clone())?;
    for member in &members {
        if !state.session.has_session(member) {
            let _ = establish_peer_session(state, member);
        }
        distribute_group_key_best_effort(state, conversation.id, member);
    }
    if let Ok(mut current) = state.current_conversation.lock() {
        *current = Some(conversation.id);
    }
    info!("group created: {title} ({} members)", members.len() + 1);
    Ok(conversation)
}

/// Add a member to a group: the key rotates (so the new member
/// cannot read earlier messages) and the new key is distributed to
/// every member. Returns the new epoch.
///
/// # Errors
///
/// Returns an error when the group is unknown.
pub fn add_group_member(state: &AppState, group_id: Uuid, member_id: &str) -> anyhow::Result<u32> {
    let epoch = state.session.add_group_member(group_id, member_id)?;
    let members = state.session.group_members(group_id)?;
    sync_group_record_members(state, group_id, &members);
    if !state.session.has_session(member_id) {
        let _ = establish_peer_session(state, member_id);
    }
    for member in &members {
        if member != &state.local_peer_id {
            distribute_group_key_best_effort(state, group_id, member);
        }
    }
    Ok(epoch)
}

/// Remove a member from a group: the key rotates (so the removed
/// member cannot read later messages) and the new key is
/// distributed to the remaining members. Returns the new epoch.
///
/// # Errors
///
/// Returns an error when the group is unknown.
pub fn remove_group_member(
    state: &AppState,
    group_id: Uuid,
    member_id: &str,
) -> anyhow::Result<u32> {
    let epoch = state.session.remove_group_member(group_id, member_id)?;
    let members = state.session.group_members(group_id)?;
    sync_group_record_members(state, group_id, &members);
    for member in &members {
        if member != &state.local_peer_id {
            distribute_group_key_best_effort(state, group_id, member);
        }
    }
    Ok(epoch)
}

/// Handle an incoming group-key frame: store the shared key for
/// the group (creating the group conversation record when this is
/// the first we hear of it). Returns `true` when the UI should
/// refresh.
fn handle_group_key_frame(
    state: &AppState,
    peer: &iroh::EndpointId,
    frame: &GroupKeyFrame,
) -> bool {
    if frame.sender != peer.to_string() {
        warn!("group key frame sender does not match its peer");
        return false;
    }
    let Ok(group_id) = Uuid::parse_str(&frame.group_id) else {
        return false;
    };
    let Ok(key_bytes) = hex_decode(&frame.key_hex) else {
        return false;
    };
    if let Err(e) =
        state
            .session
            .receive_group_key(group_id, frame.epoch, &frame.sender, &key_bytes)
    {
        warn!("group key rejected: {e}");
        return false;
    }
    let mut members = frame.members.clone();
    if !members.contains(&state.local_peer_id) {
        members.push(state.local_peer_id.clone());
    }
    if conversation_record(state, group_id).is_none() {
        if let Err(e) = state.store.put_conversation(&ConversationRecord {
            id: group_id.to_string(),
            kind: "group".to_string(),
            title: frame.title.clone(),
            members,
            last_message_millis: 0,
            unread_count: 0,
            muted: false,
        }) {
            warn!("could not store group conversation: {e}");
            return false;
        }
    }
    info!(
        "received group key for {} from {}",
        frame.title, frame.sender
    );
    true
}

/// Handle an incoming group-message frame: decrypt it under the
/// group's shared key and persist it. Returns `true` when the UI
/// should refresh.
fn handle_group_message_frame(
    state: &AppState,
    peer: &iroh::EndpointId,
    frame: &GroupMessageFrame,
) -> bool {
    if frame.sender != peer.to_string() {
        warn!("group message sender does not match its peer");
        return false;
    }
    let Ok(group_id) = Uuid::parse_str(&frame.group_id) else {
        return false;
    };
    let Ok(ciphertext) = hex_decode(&frame.ciphertext_hex) else {
        return false;
    };
    let Ok(plaintext) = state
        .session
        .decrypt_group_message(group_id, frame.epoch, &ciphertext)
    else {
        warn!("group message failed to decrypt (no key, or wrong epoch)");
        return false;
    };
    let Ok(text) = String::from_utf8(plaintext) else {
        return false;
    };
    if conversation_record(state, group_id).is_none() {
        let short: String = group_id.to_string().chars().take(8).collect();
        if let Err(e) = state.store.put_conversation(&ConversationRecord {
            id: group_id.to_string(),
            kind: "group".to_string(),
            title: format!("Group {short}"),
            members: vec![state.local_peer_id.clone(), frame.sender.clone()],
            last_message_millis: 0,
            unread_count: 0,
            muted: false,
        }) {
            warn!("could not store group conversation: {e}");
            return false;
        }
    }
    if state
        .store
        .put_message(&MessageRecord {
            id: Uuid::now_v7().to_string(),
            conversation_id: group_id.to_string(),
            sender_id: frame.sender.clone(),
            kind: "text".to_string(),
            body: text,
            reply_to: None,
            media_id: None,
            sent_millis: now_millis(),
            status: "delivered".to_string(),
        })
        .is_err()
    {
        return false;
    }
    touch_conversation(state, group_id);
    true
}

// ---------------------------------------------------------------------------
// mDNS LAN discovery
// ---------------------------------------------------------------------------

/// Start the mDNS browser and advertise this node on the LAN with
/// its identity fingerprint, so nearby peers can discover it and
/// compute a real safety number. `endpoint_addr` is the node's
/// address from [`Node::addr`]: the advertised port comes from its
/// first IPv4 direct address, so LAN peers learn a dialable
/// `LAN_IP:port` (see [`advertise_port`]). Returns the discovery
/// handle (kept alive by the caller for the life of the app) and the
/// browse receiver the node task polls. Either is `None` when mDNS
/// is unavailable — discovery is best-effort and the app works
/// without it.
fn start_mdns(
    state: &Arc<AppState>,
    endpoint_addr: &iroh::EndpointAddr,
) -> (
    Option<MdnsDiscovery>,
    Option<tokio::sync::mpsc::Receiver<PeerInfo>>,
) {
    let Ok(endpoint_id) = state.local_peer_id.parse::<iroh::EndpointId>() else {
        warn!("mDNS discovery skipped: no node endpoint id");
        return (None, None);
    };
    let discovery = match MdnsDiscovery::new() {
        Ok(discovery) => discovery,
        Err(e) => {
            warn!("mDNS discovery unavailable: {e}");
            return (None, None);
        }
    };
    let port = advertise_port(endpoint_addr);
    if port == 0 {
        warn!(
            "mDNS advertising port 0: the endpoint has no IPv4 direct address yet — LAN peers will learn an undiallable address until the endpoint reports one"
        );
    }
    if let Err(e) = discovery.register_with_fingerprint(endpoint_id, port, Some(&state.fingerprint))
    {
        warn!("mDNS advertisement failed: {e}");
        return (None, None);
    }
    match discovery.browse() {
        Ok(receiver) => {
            if let Ok(mut available) = state.mdns_available.lock() {
                *available = true;
            }
            info!("mDNS browser started; advertising this node on the LAN");
            (Some(discovery), Some(receiver))
        }
        Err(e) => {
            warn!("mDNS browse failed: {e}");
            (None, None)
        }
    }
}

/// Merge one discovered LAN peer into state: remember its dialable
/// address and expected fingerprint, and fill in the safety number
/// of an existing contact when the fingerprint is new. Returns
/// `true` when the peer is newly discovered (the UI list changed).
fn merge_lan_peer(state: &AppState, peer: PeerInfo) -> bool {
    let peer_id = peer.id.to_string();
    if peer_id == state.local_peer_id {
        return false;
    }
    if let Some(fingerprint) = &peer.identity_fingerprint {
        record_expected_fingerprint(state, &peer_id, fingerprint);
        if let Ok(contacts) = state.store.list_contacts() {
            for mut contact in contacts {
                if contact.peer_id == peer_id && contact.safety_number.is_none() {
                    if let Some(number) =
                        safety_number_for_invite(&state.fingerprint, Some(fingerprint))
                    {
                        contact.safety_number = Some(number);
                        if let Err(e) = state.store.put_contact(&contact) {
                            warn!("could not store safety number: {e}");
                        }
                    }
                }
            }
        }
    }
    let mut addr = iroh::EndpointAddr::new(peer.id);
    for socket in &peer.direct_addresses {
        addr = addr.with_ip_addr(*socket);
    }
    if let Ok(mut known) = state.known_peers.lock() {
        known.insert(peer_id.clone(), addr);
    }
    match state.lan_peers.lock() {
        Ok(mut guard) => {
            let is_new = !guard.contains_key(&peer_id);
            guard.insert(peer_id, peer);
            is_new
        }
        Err(_) => false,
    }
}

/// Add a discovered LAN peer as a contact, through the same path as
/// a pasted invite: the invite is built from the discovered
/// address, with the fingerprint when the peer advertised one, so
/// a v2 invite (and its safety number) is what gets stored.
///
/// # Errors
///
/// Returns an error when the peer is no longer nearby or the
/// contact cannot be added.
fn add_lan_peer(state: &AppState, peer_id: &str) -> anyhow::Result<()> {
    let peer = state
        .lan_peers
        .lock()
        .ok()
        .and_then(|guard| guard.get(peer_id).cloned())
        .ok_or_else(|| anyhow::anyhow!("LAN peer {peer_id} is no longer nearby"))?;
    let mut addr = iroh::EndpointAddr::new(peer.id);
    for socket in &peer.direct_addresses {
        addr = addr.with_ip_addr(*socket);
    }
    let invite = KnownPeerCache::format_invite(&addr, peer.identity_fingerprint.as_deref());
    add_contact(state, &invite, "")
}

/// Display name for a peer id: the contact's display name, "Me"
/// for the local peer, or the first 12 hex chars.
fn display_name_for(state: &AppState, peer_id: &str) -> String {
    if peer_id == state.local_peer_id {
        return "Me".to_string();
    }
    state
        .store
        .list_contacts()
        .ok()
        .and_then(|contacts| {
            contacts
                .into_iter()
                .find(|contact| contact.peer_id == peer_id)
                .map(|contact| contact.display_name)
        })
        .unwrap_or_else(|| peer_id.chars().take(12).collect())
}

/// Refresh the "Nearby on LAN" list and its status line from the
/// discovered peers.
fn refresh_lan_peers(app: &AppWindow, state: &AppState) {
    let mut peers: Vec<PeerInfo> = state
        .lan_peers
        .lock()
        .map(|guard| guard.values().cloned().collect())
        .unwrap_or_default();
    peers.sort_by_key(|peer| peer.id.to_string());
    let items: Vec<LanPeerItem> = peers
        .iter()
        .map(|peer| {
            let id = peer.id.to_string();
            let name = peer
                .display_name
                .clone()
                .unwrap_or_else(|| format!("LAN peer {}", id.chars().take(12).collect::<String>()));
            let safety = peer
                .identity_fingerprint
                .as_deref()
                .and_then(|fingerprint| {
                    safety_number_for_invite(&state.fingerprint, Some(fingerprint))
                })
                .unwrap_or_else(|| {
                    "No safety number — peer did not share a fingerprint".to_string()
                });
            LanPeerItem {
                name: SharedString::from(name),
                peer_id: SharedString::from(id),
                safety_number: SharedString::from(safety),
            }
        })
        .collect();
    let count = items.len();
    app.set_lan_peers(ModelRc::new(VecModel::from(items)));
    let available = state.mdns_available.lock().is_ok_and(|guard| *guard);
    let status = if !available {
        "LAN discovery is unavailable on this device — add peers with an invite instead."
            .to_string()
    } else if count == 0 {
        "Searching the LAN for nearby yzchat peers… none found yet.".to_string()
    } else {
        format!("{count} nearby peer(s) on the LAN.")
    };
    app.set_lan_status(SharedString::from(status));
}

/// Refresh the Create Group screen: the member picker (contacts
/// with the draft selection) and the list of existing groups.
fn refresh_groups(app: &AppWindow, state: &AppState) {
    let draft: Vec<String> = state
        .group_draft_members
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    let contacts = state.store.list_contacts().unwrap_or_default();
    let member_items: Vec<GroupMemberItem> = contacts
        .into_iter()
        .map(|contact| {
            let selected = draft.contains(&contact.peer_id);
            GroupMemberItem {
                name: SharedString::from(contact.display_name),
                peer_id: SharedString::from(contact.peer_id),
                selected,
            }
        })
        .collect();
    app.set_group_members(ModelRc::new(VecModel::from(member_items)));
    let conversations = state.store.list_conversations().unwrap_or_default();
    let group_items: Vec<GroupItem> = conversations
        .into_iter()
        .filter(|conversation| conversation.kind == "group")
        .map(|conversation| {
            let members = conversation
                .members
                .iter()
                .map(|member| display_name_for(state, member))
                .collect::<Vec<_>>()
                .join(", ");
            GroupItem {
                id: SharedString::from(conversation.id),
                name: SharedString::from(conversation.title),
                members: SharedString::from(members),
            }
        })
        .collect();
    app.set_groups(ModelRc::new(VecModel::from(group_items)));
}

/// Wire the Create Group screen, the LAN peer list, and the group
/// member picker.
fn wire_groups(app: &AppWindow, state: &Arc<AppState>) {
    wire_group_form(app, state);
    wire_group_edit(app, state);
    wire_lan_peers(app, state);
}

/// Wire the Create Group form: create, member picker, edit, and
/// member updates.
fn wire_group_form(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_create_group(move |name| {
        let members: Vec<String> = state_clone
            .group_draft_members
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        match create_group(&state_clone, name.as_str(), members) {
            Ok(conversation) => {
                clear_error(&weak);
                if let Ok(mut draft) = state_clone.group_draft_members.lock() {
                    draft.clear();
                }
                if let Ok(mut draft_id) = state_clone.group_draft_id.lock() {
                    *draft_id = None;
                }
                if let Some(app) = weak.upgrade() {
                    app.set_group_name_input(SharedString::from(""));
                    app.set_group_editing_id(SharedString::from(""));
                    app.set_current_chat(SharedString::from(conversation.title));
                    refresh_chats(&app, &state_clone);
                    refresh_messages(&app, &state_clone);
                    refresh_groups(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_group_member(move |peer_id| {
        if let Ok(mut draft) = state_clone.group_draft_members.lock() {
            if let Some(position) = draft.iter().position(|id| id == peer_id.as_str()) {
                draft.remove(position);
            } else {
                draft.push(peer_id.to_string());
            }
        }
        if let Some(app) = weak.upgrade() {
            refresh_groups(&app, &state_clone);
        }
    });
}

/// Wire group editing: load a group into the form, and apply
/// member changes (adds and removes rotate the group key).
fn wire_group_edit(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_select_group_for_edit(move |group_id| {
        let Ok(id) = Uuid::parse_str(group_id.as_str()) else {
            show_error(&weak, "invalid group id");
            return;
        };
        let title = conversation_record(&state_clone, id)
            .map(|record| record.title)
            .unwrap_or_default();
        let members = state_clone.session.group_members(id).unwrap_or_else(|_| {
            conversation_record(&state_clone, id)
                .map(|record| record.members)
                .unwrap_or_default()
        });
        if let Ok(mut draft) = state_clone.group_draft_members.lock() {
            *draft = members
                .into_iter()
                .filter(|member| member != &state_clone.local_peer_id)
                .collect();
        }
        if let Ok(mut draft_id) = state_clone.group_draft_id.lock() {
            *draft_id = Some(id);
        }
        if let Some(app) = weak.upgrade() {
            clear_error(&weak);
            app.set_group_name_input(SharedString::from(title));
            app.set_group_editing_id(SharedString::from(group_id.as_str()));
            app.set_current_page(SharedString::from("groups"));
            refresh_groups(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_update_group_members(move |group_id| {
        let Ok(id) = Uuid::parse_str(group_id.as_str()) else {
            show_error(&weak, "invalid group id");
            return;
        };
        let draft: Vec<String> = state_clone
            .group_draft_members
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let current = state_clone.session.group_members(id).unwrap_or_default();
        let mut result: anyhow::Result<()> = Ok(());
        for member in current
            .iter()
            .filter(|member| *member != &state_clone.local_peer_id)
        {
            if !draft.contains(member) {
                if let Err(e) = remove_group_member(&state_clone, id, member) {
                    result = Err(e);
                    break;
                }
            }
        }
        if result.is_ok() {
            for member in &draft {
                if !current.contains(member) {
                    if let Err(e) = add_group_member(&state_clone, id, member) {
                        result = Err(e);
                        break;
                    }
                }
            }
        }
        match result {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_chats(&app, &state_clone);
                    refresh_groups(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

/// Wire the "Nearby on LAN" list: add a discovered peer, and
/// refresh the list.
fn wire_lan_peers(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_add_lan_peer(
        move |peer_id| match add_lan_peer(&state_clone, peer_id.as_str()) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_chats(&app, &state_clone);
                    refresh_messages(&app, &state_clone);
                    refresh_lan_peers(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        },
    );

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_refresh_lan_peers(move || {
        if let Some(app) = weak.upgrade() {
            refresh_lan_peers(&app, &state_clone);
        }
    });
}

/// Show an error in the UI and in the log.
fn show_error(weak: &Weak<AppWindow>, message: &str) {
    error!("{message}");
    if let Some(app) = weak.upgrade() {
        app.set_error_text(SharedString::from(message));
    }
}

/// Clear the error line in the UI.
fn clear_error(weak: &Weak<AppWindow>) {
    if let Some(app) = weak.upgrade() {
        app.set_error_text(SharedString::from(""));
    }
}

/// Display text for a stored message record.
fn display_text(record: &MessageRecord) -> String {
    match record.kind.as_str() {
        "text" => record.body.clone(),
        kind => format!("[{kind}: {}]", record.body),
    }
}

/// Refresh the chat list from the store.
fn refresh_chats(app: &AppWindow, state: &AppState) {
    let search = app.get_search_text().to_string();
    let search_lower = search.to_lowercase();
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    // Conversations whose messages match the search text, via the
    // store's word index.
    let mut matching_conversations: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    if !search.trim().is_empty() {
        if let Ok(matches) = state.session.search(&search) {
            for message in matches {
                matching_conversations.insert(message.conversation_id);
            }
        }
    }
    let mut items: Vec<ChatItem> = Vec::new();
    let mut chat_id = state
        .chat_id
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut chat_peer = state
        .chat_peer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for conversation in conversations {
        if !search_lower.is_empty()
            && !conversation.title.to_lowercase().contains(&search_lower)
            && !matching_conversations.contains(&conversation.id)
        {
            continue;
        }
        let last = state
            .store
            .list_messages_for(&conversation.id)
            .ok()
            .and_then(|messages| messages.into_iter().last());
        let (last_text, time) = match &last {
            Some(message) => (display_text(message), format_time(message.sent_millis)),
            None => (String::new(), String::new()),
        };
        let Ok(id) = Uuid::parse_str(&conversation.id) else {
            continue;
        };
        chat_id.insert(conversation.title.clone(), id);
        if let Some(peer) = conversation
            .members
            .iter()
            .find(|member| *member != &state.local_peer_id)
        {
            chat_peer.insert(conversation.title.clone(), peer.clone());
        }
        items.push(ChatItem {
            name: SharedString::from(conversation.title),
            last_message: SharedString::from(last_text),
            time: SharedString::from(time),
            unread: i32::try_from(conversation.unread_count).unwrap_or(0),
        });
    }
    drop(chat_id);
    drop(chat_peer);
    app.set_chats(ModelRc::new(VecModel::from(items)));
    let Ok(contacts) = state.store.list_contacts() else {
        return;
    };
    let contact_items: Vec<ContactItem> = contacts
        .into_iter()
        .map(|contact| {
            let safety_number = contact.safety_number.clone().unwrap_or_else(|| {
                // No stored number: a v2 invite or LAN advertisement
                // may still have supplied the fingerprint.
                state
                    .expected_fingerprint(&contact.peer_id)
                    .and_then(|fingerprint| {
                        safety_number_for_invite(&state.fingerprint, Some(&fingerprint))
                    })
                    .unwrap_or_else(|| {
                        "No safety number yet — no fingerprint exchanged".to_string()
                    })
            });
            ContactItem {
                name: SharedString::from(contact.display_name),
                peer_id: SharedString::from(contact.peer_id),
                safety_number: SharedString::from(safety_number),
            }
        })
        .collect();
    app.set_contacts(ModelRc::new(VecModel::from(contact_items)));
}

/// Refresh the message list for the current conversation.
fn refresh_messages(app: &AppWindow, state: &AppState) {
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        app.set_messages(ModelRc::new(VecModel::from(Vec::<MessageItem>::new())));
        return;
    };
    let Ok(records) = state.session.history(conversation_id) else {
        return;
    };
    let items: Vec<MessageItem> = records
        .into_iter()
        .map(|record| {
            let mut text = display_text(&record);
            if let Some(reply_to) = &record.reply_to {
                text = format!("Reply to {reply_to}: {text}");
            }
            if let Ok(message_id) = Uuid::parse_str(&record.id) {
                if let Ok(reactions) = state.session.list_reactions_for(message_id) {
                    if !reactions.is_empty() {
                        let emojis: Vec<&str> =
                            reactions.iter().map(|r| r.emoji.as_str()).collect();
                        text = format!("{text} [{}]", emojis.join(" "));
                    }
                }
            }
            let is_mine = record.sender_id == state.local_peer_id;
            MessageItem {
                id: SharedString::from(record.id),
                sender: SharedString::from(if is_mine {
                    "Me".to_string()
                } else {
                    record.sender_id.chars().take(12).collect()
                }),
                text: SharedString::from(text),
                is_mine,
                time: SharedString::from(format_time(record.sent_millis)),
                status: SharedString::from(record.status),
            }
        })
        .collect();
    app.set_messages(ModelRc::new(VecModel::from(items)));
}

/// Update the call screen from the live call session.
fn sync_call_ui(app: &AppWindow, state: &AppState) {
    let Some(call) = state.call.lock().ok().and_then(|guard| guard.clone()) else {
        app.set_call_state(SharedString::from("Idle"));
        return;
    };
    let state_text = match call.state {
        CallState::Idle => "Idle",
        CallState::Ringing => "Ringing",
        CallState::Connecting => "Connecting",
        CallState::Connected => "Connected",
        CallState::Ended => "Ended",
        CallState::Failed => "Failed",
    };
    app.set_call_state(SharedString::from(state_text));
    app.set_call_muted(call.muted);
    app.set_call_camera_off(call.camera_off);
    app.set_call_sharing(call.screen_sharing);
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

/// Find the latest own message in a conversation whose body matches.
fn latest_own_message(
    state: &AppState,
    conversation_id: Uuid,
    body: &str,
) -> Option<MessageRecord> {
    let records = state.session.history(conversation_id).ok()?;
    records
        .into_iter()
        .filter(|record| record.sender_id == state.local_peer_id && record.body == body)
        .max_by_key(|record| record.sent_millis)
}

/// Mark a stored message record with a new status.
fn set_message_status(state: &AppState, record: &MessageRecord, status: &str) {
    let mut updated = record.clone();
    updated.status = status.to_string();
    if let Err(e) = state.store.put_message(&updated) {
        warn!("could not update message status: {e}");
    }
}

/// Update a conversation's last-message timestamp.
fn touch_conversation(state: &AppState, conversation_id: Uuid) {
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    for mut conversation in conversations {
        if conversation.id == conversation_id.to_string() {
            conversation.last_message_millis = now_millis();
            if let Err(e) = state.store.put_conversation(&conversation) {
                warn!("could not update conversation: {e}");
            }
        }
    }
}

/// Send a text message in the current conversation: for a group
/// conversation the message goes out under the shared group key;
/// for a 1:1 conversation the ratchet session must exist first —
/// when it does not, the handshake / identity exchange is kicked
/// off and the message is kept locally as Queued instead of being
/// dropped. When no peer address or node is available, the message
/// is persisted and queued through the session instead.
///
/// # Errors
///
/// Returns an error when there is no current conversation, the
/// message is too large, the peer is unknown, or persistence fails.
pub fn send_text_message(state: &AppState, text: &str) -> anyhow::Result<()> {
    validate_text_message(text)?;
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        anyhow::bail!("add a contact first, then send a message");
    };
    if conversation_kind(state, conversation_id).as_deref() == Some("group") {
        let result = send_group_text_message(state, conversation_id, text);
        attach_reply(state, conversation_id, text);
        return result;
    }
    let Some(peer_id) = current_peer_id(state) else {
        anyhow::bail!("no peer for this conversation");
    };
    if !state.session.has_session(&peer_id) {
        // No ratchet session yet: start the handshake / identity
        // exchange and keep the message locally as Queued. The
        // ratchet does not exist, so `send_text` would fail before
        // persisting anything and the message would be lost.
        establish_peer_session(state, &peer_id)?;
        queue_text_locally(state, conversation_id, text);
        touch_conversation(state, conversation_id);
        attach_reply(state, conversation_id, text);
        info!("message queued locally; secure session with {peer_id} is being set up");
        return Ok(());
    }
    touch_conversation(state, conversation_id);
    if let Some(addr) = state.peer_addr(&peer_id) {
        let outcome = state.send_text_via_node(&addr, conversation_id, text);
        // The message is persisted by the send (Queued, then
        // Sent on success), so the reply reference can be
        // attached to it now.
        attach_reply(state, conversation_id, text);
        let sent = outcome.is_none();
        if let Some(error) = outcome {
            info!("message queued, send failed: {error}");
        } else {
            info!("message sent over P2P");
        }
        if let Some(record) = latest_own_message(state, conversation_id, text) {
            set_message_status(state, &record, if sent { "sent" } else { "queued" });
        }
    } else {
        // No dialable address: persist and queue locally. The
        // session key argument is ignored by the messaging layer.
        let _envelope = state.session.send_text(conversation_id, text, &[0u8; 32])?;
        attach_reply(state, conversation_id, text);
        info!("message queued ({} in queue)", state.session.queued_count());
    }
    Ok(())
}

/// Attach the pending reply reference to the message just sent.
fn attach_reply(state: &AppState, conversation_id: Uuid, text: &str) {
    let Some(reply_to) = state
        .reply_to
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
    else {
        return;
    };
    let Some(record) = latest_own_message(state, conversation_id, text) else {
        return;
    };
    let mut updated = record;
    updated.reply_to = Some(reply_to.to_string());
    if let Err(e) = state.store.put_message(&updated) {
        warn!("could not attach reply reference: {e}");
    }
    if let Ok(mut context) = state.reply_context.lock() {
        context.clear();
    }
}

/// Peer id of the current chat, resolved through the current
/// conversation id -> chat title -> peer mapping.
fn current_peer_id(state: &AppState) -> Option<String> {
    let conversation_id = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)?;
    let title = state.chat_id.lock().ok().and_then(|guard| {
        guard
            .iter()
            .find(|(_, id)| **id == conversation_id)
            .map(|(title, _)| title.clone())
    })?;
    state
        .chat_peer
        .lock()
        .ok()
        .and_then(|guard| guard.get(&title).cloned())
}

/// Media kind for a file extension.
fn kind_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_lowercase()
        .as_str()
    {
        "png" | "jpg" | "jpeg" | "webp" => "image",
        "mp4" | "mov" | "webm" | "mkv" => "video",
        "opus" | "ogg" | "wav" | "mp3" | "flac" | "m4a" => "voice",
        "gif" => "gif",
        _ => "file",
    }
}

/// Send a file, sticker or GIF: validate the size, store the media
/// record and message, then transfer the bytes in 64 KiB chunks
/// over P2P when the peer is reachable (each chunk is sent as a
/// framed `file-chunk` payload on its own stream).
///
/// # Errors
///
/// Returns an error when the file cannot be read, is too large, or
/// persistence fails.
pub fn send_media_message(state: &AppState, path: &Path, kind: &str) -> anyhow::Result<()> {
    let bytes = std::fs::read(path)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file")
        .to_string();
    send_media_bytes(
        state,
        &file_name,
        &bytes,
        kind,
        Some(path.to_string_lossy().into_owned()),
    )
}

/// Send already-read media bytes: validate the size, store the media
/// record and message, then transfer the bytes in 64 KiB chunks
/// over P2P when the peer is reachable.
///
/// `local_path` is recorded in the media record when the bytes came
/// from a file on disk; pass `None` for bytes with no on-disk path
/// (for example a sticker shipped inside the APK on Android).
///
/// # Errors
///
/// Returns an error when the bytes are too large or persistence fails.
pub fn send_media_bytes(
    state: &AppState,
    file_name: &str,
    bytes: &[u8],
    kind: &str,
    local_path: Option<String>,
) -> anyhow::Result<()> {
    validate_file_size(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
    let Some(conversation_id) = state
        .current_conversation
        .lock()
        .ok()
        .and_then(|guard| *guard)
    else {
        anyhow::bail!("add a contact first, then send media");
    };
    if conversation_kind(state, conversation_id).as_deref() == Some("group") {
        anyhow::bail!(
            "media messages in groups are not wired yet — send text, or share media in a 1:1 chat"
        );
    }
    let hash = yzchat_crypto::blake3_hex(bytes);
    let media_id = Uuid::now_v7().to_string();
    state.store.put_media(&MediaRecord {
        id: media_id.clone(),
        kind: kind.to_string(),
        file_name: Some(file_name.to_string()),
        mime_type: None,
        size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        blake3_hex: hash.clone(),
        local_path,
    })?;
    let total_chunks = chunk_count(bytes.len(), FILE_CHUNK_BYTES);
    let record = MessageRecord {
        id: Uuid::now_v7().to_string(),
        conversation_id: conversation_id.to_string(),
        sender_id: state.local_peer_id.clone(),
        kind: kind.to_string(),
        body: format!("{file_name} ({total_chunks} chunks)"),
        reply_to: None,
        media_id: Some(media_id),
        sent_millis: now_millis(),
        status: "queued".to_string(),
    };
    state.store.put_message(&record)?;
    touch_conversation(state, conversation_id);
    let sent = send_chunks(state, conversation_id, bytes, file_name, kind, &hash);
    set_message_status(state, &record, if sent { "sent" } else { "queued" });
    info!(
        "media {file_name} ({kind}) stored, {} chunks, sent={sent}",
        total_chunks
    );
    Ok(())
}

/// Send file bytes in 64 KiB chunks over P2P, using the messaging
/// layer's `FileTransfer` chunking. A JSON header frame goes first,
/// then one `Chunk` JSON frame per chunk. Returns `true` only when
/// every frame was accepted by the transport.
///
/// Media frames travel in clear over the QUIC transport (QUIC TLS):
/// unlike text, they are not ratchet-encrypted, because the
/// messaging layer has no media envelope type yet.
fn send_chunks(
    state: &AppState,
    conversation_id: Uuid,
    bytes: &[u8],
    file_name: &str,
    kind: &str,
    hash: &str,
) -> bool {
    let Some(peer) = current_peer_id(state) else {
        return false;
    };
    let Some(addr) = state.peer_addr(&peer) else {
        return false;
    };
    let chunks = FileTransfer::chunk(bytes);
    let transfer_id = chunks
        .first()
        .map_or_else(Uuid::now_v7, |chunk| chunk.transfer_id);
    let header = FileHeader {
        kind: "file-header".to_string(),
        transfer_id,
        file_name: file_name.to_string(),
        media_kind: kind.to_string(),
        conversation_id: conversation_id.to_string(),
        size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        total_chunks: u32::try_from(chunks.len()).unwrap_or(u32::MAX),
        blake3_hex: hash.to_string(),
    };
    let Ok(header_frame) = serde_json::to_vec(&header) else {
        return false;
    };
    if !state.send_envelope(&addr, &header_frame) {
        return false;
    }
    for chunk in chunks {
        let Ok(frame) = serde_json::to_vec(&chunk) else {
            return false;
        };
        if !state.send_envelope(&addr, &frame) {
            return false;
        }
    }
    true
}

/// Resolve an asset file under `assets/<subdir>/<name>`, rejecting
/// names that try to escape the directory.
///
/// # Errors
///
/// Returns an error when the name is unsafe or the file is missing.
pub fn asset_path(subdir: &str, name: &str) -> anyhow::Result<PathBuf> {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        anyhow::bail!("unsafe asset name: {name}");
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("assets").join(subdir).join(name);
    if path.exists() {
        return Ok(path);
    }
    let exe_dir = std::env::current_exe()?
        .parent()
        .map_or(PathBuf::new(), Path::to_path_buf);
    let fallback = exe_dir.join("assets").join(subdir).join(name);
    if fallback.exists() {
        return Ok(fallback);
    }
    anyhow::bail!("asset not found: {subdir}/{name}")
}

/// Read the bytes of a shipped asset under `assets/<subdir>/<name>`,
/// rejecting names that try to escape the directory. On Android the
/// bytes come from the APK's `assets/` through the NDK `AssetManager`
/// (see [`crate::android::read_asset_bytes`]); on desktop they are
/// read from the crate directory, the same place [`asset_path`]
/// resolves to.
///
/// # Errors
///
/// Returns an error when the name is unsafe or the asset cannot be read.
pub fn asset_bytes(subdir: &str, name: &str) -> anyhow::Result<Vec<u8>> {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        anyhow::bail!("unsafe asset name: {name}");
    }
    #[cfg(target_os = "android")]
    {
        if let Some(bytes) = crate::android::read_asset_bytes(&format!("{subdir}/{name}")) {
            return Ok(bytes);
        }
        // Fall through to the file-based path, which reports the
        // missing asset honestly instead of returning empty bytes.
    }
    let path = asset_path(subdir, name)?;
    Ok(std::fs::read(path)?)
}

/// List real asset file names under `assets/<subdir>` with the
/// given extension, sorted. On Android the names come from the APK's
/// `assets/` through the NDK `AssetManager` (the crate directory
/// does not exist on a device, so the on-disk listing would be
/// empty and the pickers would show nothing); on desktop they are
/// listed from the crate directory.
fn asset_names(subdir: &str, extension: &str) -> Vec<String> {
    #[cfg(target_os = "android")]
    {
        if let Some(names) = crate::android::list_asset_dir(subdir) {
            let mut names: Vec<String> = names
                .into_iter()
                .filter(|name| {
                    std::path::Path::new(name)
                        .extension()
                        .and_then(|ext| ext.to_str())
                        == Some(extension)
                })
                .collect();
            names.sort();
            return names;
        }
        // No published activity yet (for example a unit test): fall
        // through to the on-disk listing below.
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let dir = manifest_dir.join("assets").join(subdir);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(std::result::Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some(extension) {
                entry.file_name().to_str().map(str::to_string)
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

/// Everything `run_app` needs after the store, identity and node are up.
struct Startup {
    state: Arc<AppState>,
    status_text: String,
    invite_text: String,
    settings: SettingsRecord,
    /// The bound P2P node, handed to the node task in `run_app`.
    node: Option<Node>,
    /// Node-task request channel receiver, handed to the node task.
    node_rx: tokio::sync::mpsc::Receiver<NodeRequest>,
}

fn init_logging() {
    use tracing_subscriber::prelude::*;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let subscriber =
        tracing_subscriber::registry().with(tracing_subscriber::fmt::layer().with_filter(filter));
    let _ = tracing::subscriber::set_global_default(subscriber);
}

/// Bind the P2P node. When the relay is enabled and a custom relay
/// URL is set, the node binds through that relay (same endpoint id
/// as local mode, because the node secret is derived from the store
/// key); with the relay enabled and no custom URL it uses the opt-in
/// n0 relay; otherwise it binds local-only with no relay at all.
fn bind_node(
    runtime: &tokio::runtime::Runtime,
    settings: &SettingsRecord,
    relay_url: &str,
    store_key: &[u8; 32],
) -> (Option<Node>, String) {
    let node_secret = derive_key(store_key, b"yzchat node", b"yzchat node secret v1");
    let secret = iroh::SecretKey::from_bytes(&node_secret);
    if settings.use_n0_relay && !relay_url.trim().is_empty() {
        let relay_url = relay_url.trim().to_string();
        match runtime.block_on(async { Node::bind_with_relay_and_key(&relay_url, secret).await }) {
            Ok(node) => (
                Some(node),
                format!("Online — direct P2P via custom relay {relay_url}"),
            ),
            Err(e) => {
                warn!("custom relay {relay_url} failed ({e}); falling back to the opt-in n0 relay");
                match runtime.block_on(async { Node::bind_with_n0().await }) {
                    Ok(node) => (
                        Some(node),
                        "Online — direct P2P via opt-in relay (custom relay failed)".to_string(),
                    ),
                    Err(e) => {
                        warn!("P2P node failed to bind ({e}); running offline");
                        (
                            None,
                            "Offline — P2P bind failed, messages will queue".to_string(),
                        )
                    }
                }
            }
        }
    } else if settings.use_n0_relay {
        match runtime.block_on(async { Node::bind_with_n0().await }) {
            Ok(node) => (
                Some(node),
                "Online — direct P2P via opt-in relay".to_string(),
            ),
            Err(e) => {
                warn!("P2P node failed to bind ({e}); running offline");
                (
                    None,
                    "Offline — P2P bind failed, messages will queue".to_string(),
                )
            }
        }
    } else {
        match runtime.block_on(async { Node::bind_local_with_key(secret).await }) {
            Ok(node) => (Some(node), "Online — direct P2P, no server".to_string()),
            Err(e) => {
                warn!("P2P node failed to bind ({e}); running offline");
                (
                    None,
                    "Offline — P2P bind failed, messages will queue".to_string(),
                )
            }
        }
    }
}

fn load_or_create_identity(
    data_dir: &Path,
    store_key: &[u8; 32],
) -> anyhow::Result<PersistedIdentity> {
    if let Some(identity) = load_identity(data_dir, store_key)? {
        info!("identity loaded, fingerprint {}", identity.fingerprint());
        return Ok(identity);
    }
    let identity = PersistedIdentity::from_identity(&Identity::generate());
    save_identity(data_dir, store_key, &identity)?;
    info!(
        "new identity created, fingerprint {}",
        identity.fingerprint()
    );
    Ok(identity)
}

/// Open the store, identity, node and session; build shared state.
/// The node is bound before the session is created, because the
/// session's local peer id is the node endpoint id (the messaging
/// layer keys ratchets and senders by endpoint id).
///
/// # Errors
///
/// Returns an error when the data directory, store, identity or
/// runtime cannot be set up.
fn startup() -> anyhow::Result<Startup> {
    let data_dir = resolve_data_dir();
    std::fs::create_dir_all(&data_dir)?;
    let store_key = obtain_store_key(&data_dir)?;
    startup_with_key(data_dir, store_key)
}

/// [`startup`] with the store key supplied by the caller (the unlock
/// screen, which obtained it from a passphrase the user typed).
///
/// # Errors
///
/// Returns an error when the store, identity or runtime cannot be
/// set up.
fn startup_with_key(data_dir: PathBuf, store_key: [u8; 32]) -> anyhow::Result<Startup> {
    if let Some(config_dir) = dirs::config_dir() {
        info!("config dir: {}", config_dir.display());
    }
    info!("data dir: {}", data_dir.display());
    let db_path = data_dir.join("yzchat.redb");
    let store = Arc::new(Store::open(&db_path, store_key)?);
    let settings = store.settings()?;
    let identity = load_or_create_identity(&data_dir, &store_key)?;
    let fingerprint = identity.fingerprint();
    let extra = load_extra_settings(&data_dir)?;
    let known_peers_text = load_known_peers(&data_dir);
    let mut known_peers = HashMap::new();
    for (peer_id, invite) in &known_peers_text {
        if let Ok(addr) = KnownPeerCache::parse_invite(invite) {
            known_peers.insert(peer_id.clone(), addr);
        }
    }
    let peer_identities = load_peer_identities(&data_dir);
    let expected_fingerprints = load_expected_fingerprints(&data_dir, &known_peers_text);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let (node, status_text) = bind_node(&runtime, &settings, &extra.relay_url, &store_key);
    // Our own invite is v2: it carries our identity fingerprint,
    // so a peer adding us gets a real safety number right away.
    let invite_text = node.as_ref().map_or_else(String::new, |node| {
        KnownPeerCache::format_invite(&node.addr(), Some(&fingerprint))
    });
    // The session's local peer id is the node endpoint id. When the
    // node failed to bind, fall back to the fingerprint so messages
    // still queue locally.
    let local_peer_id = node
        .as_ref()
        .map_or_else(|| fingerprint.clone(), |node| node.addr().id.to_string());
    let session = Arc::new(MessagingSession::new(local_peer_id.clone(), store.clone()));
    // The handshake needs our key material: install the local
    // identity once, before any session is established.
    session.set_local_identity(&identity.identity()?)?;
    let (node_tx, node_rx) = tokio::sync::mpsc::channel(64);
    let state = Arc::new(AppState {
        store,
        session,
        node_tx,
        runtime,
        data_dir,
        store_key,
        identity,
        fingerprint,
        local_peer_id,
        current_conversation: Mutex::new(None),
        chat_peer: Mutex::new(HashMap::new()),
        chat_id: Mutex::new(HashMap::new()),
        reply_to: Mutex::new(None),
        reply_context: Mutex::new(String::new()),
        call: Mutex::new(None),
        peer_connection: Mutex::new(None),
        known_peers: Mutex::new(known_peers),
        peer_identities: Mutex::new(peer_identities),
        expected_fingerprints: Mutex::new(expected_fingerprints),
        lan_peers: Mutex::new(HashMap::new()),
        mdns_available: Mutex::new(false),
        pending_handshake_frames: Mutex::new(HashMap::new()),
        handshake_inflight: Mutex::new(HashSet::new()),
        pending_group_keys: Mutex::new(Vec::new()),
        group_draft_members: Mutex::new(Vec::new()),
        group_draft_id: Mutex::new(None),
        extra_settings: Mutex::new(extra),
        reassemblers: Mutex::new(HashMap::new()),
    });
    Ok(Startup {
        state,
        status_text,
        invite_text,
        settings,
        node,
        node_rx,
    })
}

/// Ensure a local conversation record exists for a conversation id
/// (a receiver must create one, because conversation ids are
/// created by the initiator and shared in the envelope header).
fn ensure_conversation(state: &AppState, conversation_id: &str, peer_id: &str) {
    let Ok(conversations) = state.store.list_conversations() else {
        return;
    };
    if conversations
        .iter()
        .any(|conversation| conversation.id == conversation_id)
    {
        return;
    }
    let title = state
        .store
        .list_contacts()
        .ok()
        .and_then(|contacts| {
            contacts
                .into_iter()
                .find(|contact| contact.peer_id == peer_id)
                .map(|contact| contact.display_name)
        })
        .unwrap_or_else(|| peer_id.chars().take(12).collect());
    let _ = state.store.put_conversation(&ConversationRecord {
        id: conversation_id.to_string(),
        kind: "direct".to_string(),
        title,
        members: vec![state.local_peer_id.clone(), peer_id.to_string()],
        last_message_millis: now_millis(),
        unread_count: 0,
        muted: false,
    });
}

/// Answer an incoming call offer: create a peer connection with
/// audio and video tracks, generate an SDP answer, send it back
/// over P2P, and forward gathered ICE candidates the same way.
/// Returns `true` when the call is now Connecting.
async fn answer_call_offer(
    state: &Arc<AppState>,
    peer_id: &str,
    addr: &iroh::EndpointAddr,
    offer: &yzchat_media::SdpOffer,
) -> bool {
    info!("incoming call offer from {peer_id}");
    let (signalling_tx, signalling_rx) = tokio::sync::mpsc::channel::<CallSignaling>(32);
    let setup = async {
        let pc = Box::pin(create_peer_connection(Some(signalling_tx))).await?;
        if let Err(e) = add_audio_track(&pc).await {
            warn!("audio track setup failed: {e}");
        }
        if let Err(e) = add_video_track(&pc).await {
            warn!("video track setup failed: {e}");
        }
        let answer = create_answer(&pc, offer).await?;
        Ok::<_, yzchat_media::MediaError>((pc, answer))
    }
    .await;
    let Ok((pc, answer)) = setup else {
        warn!("could not answer incoming call");
        return false;
    };
    if let Ok(mut stored) = state.peer_connection.lock() {
        *stored = Some(pc);
    }
    let mut call = CallSession::incoming(peer_id.to_string(), MediaKind::Video);
    if let Err(e) = call.connect() {
        warn!("incoming call could not move to Connecting: {e}");
    }
    if let Ok(mut guard) = state.call.lock() {
        *guard = Some(call);
    }
    send_signaling_async(state, addr, &CallSignaling::Answer(answer)).await;
    spawn_ice_forwarder(state, signalling_rx, addr.clone());
    true
}

/// Apply an incoming SDP answer to the stored peer connection.
async fn apply_call_answer(
    state: &Arc<AppState>,
    peer_id: &str,
    answer: &yzchat_media::SdpOffer,
) -> bool {
    let Some(pc) = state
        .peer_connection
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
    else {
        warn!("call answer received with no peer connection");
        return false;
    };
    match handle_answer(&pc, answer).await {
        Ok(()) => {
            if let Ok(mut guard) = state.call.lock() {
                if let Some(call) = guard.as_mut() {
                    let _ = call.connect();
                }
            }
            info!("call answer applied for {peer_id}");
            true
        }
        Err(e) => {
            warn!("could not apply call answer: {e}");
            false
        }
    }
}

/// Apply one incoming ICE candidate to the stored peer connection.
async fn apply_ice_candidate(state: &Arc<AppState>, json: &str) -> bool {
    let Some(pc) = state
        .peer_connection
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
    else {
        warn!("ICE candidate received with no peer connection");
        return false;
    };
    match handle_ice_candidate(&pc, json).await {
        Ok(()) => true,
        Err(e) => {
            warn!("could not apply ICE candidate: {e}");
            false
        }
    }
}

/// End the call when the peer hangs up.
fn end_call_from_peer(state: &Arc<AppState>, peer_id: &str) -> bool {
    if let Ok(mut guard) = state.call.lock() {
        if let Some(call) = guard.as_mut() {
            call.end();
        }
        *guard = None;
    }
    if let Ok(mut pc) = state.peer_connection.lock() {
        *pc = None;
    }
    info!("peer {peer_id} hung up");
    true
}

/// Handle one incoming call-signalling message (offer / answer /
/// ICE candidate / hangup). Returns `true` when the UI should
/// refresh.
async fn handle_call_signaling(
    state: &Arc<AppState>,
    peer: &iroh::EndpointId,
    signal: CallSignaling,
) -> bool {
    let peer_id = peer.to_string();
    let addr = state
        .peer_addr(&peer_id)
        .unwrap_or_else(|| iroh::EndpointAddr::new(*peer));
    match signal {
        CallSignaling::Offer(offer) => answer_call_offer(state, &peer_id, &addr, &offer).await,
        CallSignaling::Answer(answer) => apply_call_answer(state, &peer_id, &answer).await,
        CallSignaling::IceCandidate(json) => apply_ice_candidate(state, &json).await,
        CallSignaling::Hangup => end_call_from_peer(state, &peer_id),
    }
}

/// Handle one incoming P2P frame: try a media chunk first, then a
/// messaging envelope. Returns `true` when the UI should refresh.
async fn handle_incoming_frame(state: &Arc<AppState>, node: &Node, frame: IncomingFrame) -> bool {
    // Call-signalling frames are JSON `CallSignaling` objects.
    if let Ok(signal) = serde_json::from_slice::<CallSignaling>(&frame.payload) {
        return handle_call_signaling(state, &frame.peer, signal).await;
    }
    // Media chunk frames are JSON `Chunk` objects.
    if let Ok(chunk) = serde_json::from_slice::<Chunk>(&frame.payload) {
        return handle_chunk_frame(state, &frame.peer, chunk);
    }
    // Media header frames are JSON `FileHeader` objects.
    if let Ok(header) = serde_json::from_slice::<FileHeader>(&frame.payload) {
        if header.kind == "file-header" {
            let transfer_id = header.transfer_id;
            if let Ok(mut guard) = state.reassemblers.lock() {
                let entry = guard
                    .entry(transfer_id)
                    .or_insert_with(|| (Reassembler::new(transfer_id, header.total_chunks), None));
                entry.1 = Some(header);
            }
            return try_finalize_transfer(state, &frame.peer, transfer_id);
        }
    }
    // Handshake frames carry the KEM + Noise handshake: they need
    // the peer's public keys, so they go to the handshake handler
    // (which holds the frame when the keys have not arrived yet).
    if HandshakeFrame::is_handshake_frame(&frame.payload) {
        return handle_incoming_handshake(state, node, frame).await;
    }
    // App-layer JSON frames: public-identity exchange, group-key
    // distribution and group messages. These are tried after the
    // call / media JSON parses above, so a frame is never
    // misread as one of those.
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&frame.payload) {
        if let Some(kind) = value.get("kind").and_then(|kind| kind.as_str()) {
            match kind {
                "yzchat-public-identity-v1" => {
                    if let Ok(exchange) = serde_json::from_value::<IdentityExchangeFrame>(value) {
                        return handle_identity_exchange(state, node, &frame.peer, &exchange).await;
                    }
                }
                "yzchat-group-key-v1" => {
                    if let Ok(key_frame) = serde_json::from_value::<GroupKeyFrame>(value) {
                        return handle_group_key_frame(state, &frame.peer, &key_frame);
                    }
                }
                "yzchat-group-message-v1" => {
                    if let Ok(message_frame) = serde_json::from_value::<GroupMessageFrame>(value) {
                        return handle_group_message_frame(state, &frame.peer, &message_frame);
                    }
                }
                _ => {}
            }
        }
    }
    // Anything else must be a ratchet-encrypted envelope, which
    // needs an established session. Without one, ask the peer for
    // its public identity so a handshake can start, and drop the
    // frame: it cannot be decrypted yet, and the peer retries.
    let peer_id = frame.peer.to_string();
    if !state.session.has_session(&peer_id) {
        if let Some(addr) = state.peer_addr(&peer_id) {
            send_public_identity_async(state, &addr).await;
        }
        warn!("no session for {peer_id} yet; frame dropped, identity requested");
        return false;
    }
    match state.session.handle_frame(frame) {
        Ok(Some(message)) => {
            let peer = message.sender_id.clone();
            let conversation_id = message.conversation_id;
            ensure_conversation(state, &conversation_id.to_string(), &peer);
            touch_conversation(state, conversation_id);
            if state
                .store
                .settings()
                .is_ok_and(|settings| settings.read_receipts)
            {
                if let Some(addr) = state.peer_addr(&peer) {
                    let receipt = Receipt {
                        message_id: message.id,
                        peer_id: peer.clone(),
                        status: DeliveryStatus::Read,
                        created_millis: now_millis(),
                    };
                    if let Err(e) = state
                        .session
                        .send_receipt_via_node(node, addr, conversation_id, receipt)
                        .await
                    {
                        warn!("could not send read receipt: {e}");
                    }
                }
            }
            true
        }
        Ok(None) => true,
        Err(e) => {
            warn!("incoming frame rejected: {e}");
            false
        }
    }
}

/// Handle one incoming media chunk frame. Chunks that arrive
/// before their header are buffered; finalization waits for both.
fn handle_chunk_frame(state: &AppState, peer: &iroh::EndpointId, chunk: Chunk) -> bool {
    let transfer_id = chunk.transfer_id;
    let total = chunk.total;
    {
        let Ok(mut guard) = state.reassemblers.lock() else {
            return false;
        };
        let (reassembler, _) = guard
            .entry(transfer_id)
            .or_insert_with(|| (Reassembler::new(transfer_id, total), None));
        if reassembler.accept(chunk).is_err() {
            return false;
        }
    }
    try_finalize_transfer(state, peer, transfer_id)
}

/// Finalize an incoming transfer when all chunks and the header
/// have arrived: verify the hash, save the file, persist the media
/// and message records. Returns `true` when the UI should refresh.
fn try_finalize_transfer(state: &AppState, peer: &iroh::EndpointId, transfer_id: Uuid) -> bool {
    let (bytes, header) = {
        let Ok(mut guard) = state.reassemblers.lock() else {
            return false;
        };
        let Some((reassembler, header)) = guard.get_mut(&transfer_id) else {
            return false;
        };
        if !reassembler.is_complete() {
            return false;
        }
        let Some(header) = header.clone() else {
            // All chunks are in but the header has not arrived yet.
            return false;
        };
        let Ok(bytes) = reassembler.reassemble() else {
            guard.remove(&transfer_id);
            return false;
        };
        guard.remove(&transfer_id);
        (bytes, header)
    };
    if yzchat_crypto::blake3_hex(&bytes) != header.blake3_hex {
        warn!("file transfer {} failed hash check", header.transfer_id);
        return false;
    }
    let Ok(conversation_id) = Uuid::parse_str(&header.conversation_id) else {
        return false;
    };
    ensure_conversation(state, &header.conversation_id, &peer.to_string());
    let downloads = state.data_dir.join("downloads");
    if std::fs::create_dir_all(&downloads).is_err() {
        return false;
    }
    let local_path = downloads.join(&header.file_name);
    if std::fs::write(&local_path, &bytes).is_err() {
        return false;
    }
    let media_id = Uuid::now_v7().to_string();
    if state
        .store
        .put_media(&MediaRecord {
            id: media_id.clone(),
            kind: header.media_kind.clone(),
            file_name: Some(header.file_name.clone()),
            mime_type: None,
            size_bytes: header.size_bytes,
            blake3_hex: header.blake3_hex.clone(),
            local_path: Some(local_path.to_string_lossy().into_owned()),
        })
        .is_err()
    {
        return false;
    }
    let record = MessageRecord {
        id: Uuid::now_v7().to_string(),
        conversation_id: conversation_id.to_string(),
        sender_id: peer.to_string(),
        kind: header.media_kind.clone(),
        body: header.file_name.clone(),
        reply_to: None,
        media_id: Some(media_id),
        sent_millis: now_millis(),
        status: "delivered".to_string(),
    };
    if state.store.put_message(&record).is_err() {
        return false;
    }
    touch_conversation(state, conversation_id);
    info!("received file {} from {}", header.file_name, peer);
    true
}

/// The node task: owns the P2P node, polls for incoming frames and
/// serves send requests from the UI. The poll loop uses a short
/// timeout so send requests are served promptly without borrowing
/// the node twice at once.
async fn node_task(
    state: Arc<AppState>,
    mut node: Node,
    mut rx: tokio::sync::mpsc::Receiver<NodeRequest>,
    weak: Weak<AppWindow>,
    mut mdns_rx: Option<tokio::sync::mpsc::Receiver<PeerInfo>>,
) {
    loop {
        // Drain pending send requests first.
        while let Ok(request) = rx.try_recv() {
            match request {
                NodeRequest::Send {
                    addr,
                    payload,
                    done,
                } => {
                    let ok = node.send_to(addr, &payload).await.is_ok();
                    let _ = done.send(ok);
                }
                NodeRequest::SendText {
                    addr,
                    conversation_id,
                    text,
                    done,
                } => {
                    let outcome = state
                        .session
                        .send_via_node(&node, addr, conversation_id, &text)
                        .await
                        .map_err(|e| e.to_string())
                        .err();
                    let _ = done.send(outcome);
                }
                NodeRequest::SendHandshake { addr, frame } => {
                    // The handshake frame goes out over the node
                    // with an 8-second dial timeout. On a timeout
                    // or transport error the pending handshake
                    // stays in the session, the in-flight marker
                    // is cleared, and the next send retries with
                    // a fresh Initiate instead of hanging the UI.
                    let peer_id = addr.id.to_string();
                    let sent = tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        state.session.send_handshake_via_node(&node, addr, &frame),
                    )
                    .await
                    .is_ok_and(|result| result.is_ok());
                    if sent {
                        info!("handshake frame sent to {peer_id}");
                    } else {
                        warn!(
                            "handshake frame to {peer_id} timed out or failed; retry on next send"
                        );
                        state.clear_handshake_inflight(&peer_id);
                    }
                }
            }
        }
        // Poll the mDNS browser (non-blocking): newly discovered
        // LAN peers refresh the "Nearby on LAN" list.
        if let Some(receiver) = mdns_rx.as_mut() {
            let mut changed = false;
            while let Ok(peer) = receiver.try_recv() {
                if merge_lan_peer(&state, peer) {
                    changed = true;
                }
            }
            if changed {
                let weak = weak.clone();
                let state_clone = state.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        refresh_lan_peers(&app, &state_clone);
                        refresh_chats(&app, &state_clone);
                    }
                });
            }
        }
        match tokio::time::timeout(std::time::Duration::from_millis(50), node.next_frame()).await {
            Ok(Some(frame)) => {
                if handle_incoming_frame(&state, &node, frame).await {
                    let weak = weak.clone();
                    let state_clone = state.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = weak.upgrade() {
                            refresh_chats(&app, &state_clone);
                            refresh_messages(&app, &state_clone);
                            sync_call_ui(&app, &state_clone);
                        }
                    });
                }
            }
            Ok(None) => {
                info!("P2P node closed; node task ending");
                return;
            }
            Err(_) => {
                // Timeout: loop back and drain requests again.
            }
        }
    }
}

// ---------------------------------------------------------------------------
// UI wiring
// ---------------------------------------------------------------------------

fn wire_chat(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_send_message(move |text| {
        let text = text.trim().to_string();
        if text.is_empty() {
            return;
        }
        match send_text_message(&state_clone, &text) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_chats(&app, &state_clone);
                    refresh_messages(&app, &state_clone);
                    app.set_message_input(SharedString::from(""));
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_select_chat(move |name| {
        let name = name.to_string();
        let id = state_clone
            .chat_id
            .lock()
            .ok()
            .and_then(|guard| guard.get(&name).copied());
        if let Ok(mut current) = state_clone.current_conversation.lock() {
            *current = id;
        }
        if let Some(app) = weak.upgrade() {
            app.set_current_chat(SharedString::from(name));
            refresh_messages(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_add_contact(move |invite, name| {
        let invite = invite.trim().to_string();
        let name = name.trim().to_string();
        match add_contact(&state_clone, &invite, &name) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_chats(&app, &state_clone);
                    refresh_messages(&app, &state_clone);
                    app.set_invite_input(SharedString::from(""));
                    app.set_contact_name_input(SharedString::from(""));
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    wire_message_actions(app, state);
    wire_media_pick(app, state);
}

/// Toggle a reaction on a message: remove it when this peer
/// already reacted with that emoji, otherwise add it.
///
/// # Errors
///
/// Returns an error when the message id is invalid or the store fails.
pub fn toggle_reaction(state: &AppState, message_id: Uuid, emoji: &str) -> anyhow::Result<()> {
    let reactions = state.session.list_reactions_for(message_id)?;
    if reactions
        .iter()
        .any(|reaction| reaction.peer_id == state.local_peer_id && reaction.emoji == emoji)
    {
        state.session.remove_reaction(message_id, emoji)?;
    } else {
        state.session.add_reaction(message_id, emoji)?;
    }
    Ok(())
}

/// Wire reaction and reply callbacks.
fn wire_message_actions(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_react_to_message(move |id, emoji| {
        let Ok(message_id) = Uuid::parse_str(id.as_str()) else {
            show_error(&weak, "invalid message id for reaction");
            return;
        };
        match toggle_reaction(&state_clone, message_id, emoji.as_str()) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    refresh_messages(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_reply(move |id| {
        let Ok(message_id) = Uuid::parse_str(id.as_str()) else {
            show_error(&weak, "invalid message id for reply");
            return;
        };
        if let Ok(mut reply_to) = state_clone.reply_to.lock() {
            *reply_to = Some(message_id);
        }
        let context = format!("Replying to message {message_id}");
        if let Ok(mut stored) = state_clone.reply_context.lock() {
            stored.clone_from(&context);
        }
        if let Some(app) = weak.upgrade() {
            app.set_reply_context(SharedString::from(context));
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_clear_reply(move || {
        if let Ok(mut reply_to) = state_clone.reply_to.lock() {
            *reply_to = None;
        }
        if let Ok(mut context) = state_clone.reply_context.lock() {
            context.clear();
        }
        if let Some(app) = weak.upgrade() {
            app.set_reply_context(SharedString::from(""));
        }
    });
}

/// Wire media picking and sticker / GIF sending callbacks.
fn wire_media_pick(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_pick_media(move || {
        pick_and_send(&weak, &state_clone, None);
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_pick_voice(move || {
        pick_and_send(&weak, &state_clone, Some("voice"));
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_send_sticker(move |name| {
        send_asset(&weak, &state_clone, "stickers", name.as_str(), "sticker");
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_send_gif(move |name| {
        send_asset(&weak, &state_clone, "gifs", name.as_str(), "gif");
    });
}

/// Add a contact from an invite string and open a conversation.
/// A v2 invite carries the peer's identity fingerprint, so the
/// safety number is computed from it right away and stored with
/// the contact; a v1 invite has no fingerprint, so the number stays
/// unavailable until the fingerprint is exchanged (never faked).
/// The handshake starts in the background once the peer's public
/// identity arrives.
///
/// # Errors
///
/// Returns an error when the invite is malformed or the store fails.
fn add_contact(state: &AppState, invite: &str, name: &str) -> anyhow::Result<()> {
    let parsed = KnownPeerCache::parse_invite_full(invite)
        .map_err(|e| anyhow::anyhow!("invalid invite: {e}"))?;
    let safety_number = parsed.safety_number_against(&state.fingerprint);
    let addr = parsed.addr;
    let peer_id = addr.id.to_string();
    if let Some(fingerprint) = &parsed.identity_fingerprint {
        record_expected_fingerprint(state, &peer_id, fingerprint);
    }
    let display_name = if name.is_empty() {
        peer_id.chars().take(12).collect()
    } else {
        name.to_string()
    };
    state.store.put_contact(&ContactRecord {
        peer_id: peer_id.clone(),
        display_name: display_name.clone(),
        safety_number,
        verified: false,
        created_millis: now_millis(),
    })?;
    let conversation = state
        .session
        .create_direct_conversation(&peer_id, &display_name)?;
    if let Ok(mut current) = state.current_conversation.lock() {
        *current = Some(conversation.id);
    }
    if let Ok(mut peers) = state.known_peers.lock() {
        peers.insert(peer_id.clone(), addr);
        let text: HashMap<String, String> = peers
            .iter()
            .map(|(id, addr)| (id.clone(), invite_text_for(addr)))
            .collect();
        if let Err(e) = save_known_peers(&state.data_dir, &text) {
            warn!("could not persist known peers: {e}");
        }
    }
    // The address is recorded above, so the handshake (and the
    // identity exchange that precedes it) can start now.
    establish_peer_session(state, &peer_id)?;
    info!("contact added: {display_name} ({peer_id})");
    Ok(())
}

/// Bridge a callback-based robius picker call into a blocking one.
///
/// The picker dialog runs on its own thread (desktop) or activity
/// (Android) and its completion callback arrives on a background
/// thread, so blocking the caller here cannot deadlock the dialog:
/// on Android the result is delivered by the JVM main thread, which
/// is not the Slint UI thread. Returns the callback's value, or an
/// error when the picker could not be opened (e.g. another picker
/// is already open) or closed without answering.
fn run_picker_blocking<T: Send + 'static>(
    launch: impl FnOnce(std::sync::mpsc::Sender<anyhow::Result<T>>) -> robius_file_picker::Result<()>,
) -> anyhow::Result<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    launch(tx).map_err(|e| anyhow::anyhow!("could not open the file picker: {e}"))?;
    rx.recv()
        .map_err(|_| anyhow::anyhow!("the file picker closed without answering"))?
}

/// Map a picker completion to a local file: `Ok(None)` when the user
/// cancelled, `Err` when the picker failed, and otherwise the picked
/// file resolved to a real filesystem path. On Android the picked
/// file is a `content://` URI, so this streams it into a temp file
/// in the app's cache dir; the returned `LocalFile` owns that temp
/// copy and deletes it on drop, so callers must keep it alive until
/// they have read the bytes. On desktop the path is the real file
/// and nothing is copied.
fn local_file_from_picked(
    result: robius_file_picker::Result<Option<robius_file_picker::PickedFile>>,
) -> anyhow::Result<Option<robius_file_picker::LocalFile>> {
    match result {
        Ok(Some(picked)) => picked
            .into_local_file()
            .map(Some)
            .map_err(|e| anyhow::anyhow!("could not read the picked file: {e}")),
        Ok(None) => Ok(None),
        Err(e) => Err(anyhow::anyhow!("file picker failed: {e}")),
    }
}

/// Open the native file picker to choose one file to send, honouring
/// the audio filter for voice messages. Desktop shows the native
/// file dialog; Android shows the system document picker. Returns
/// `Ok(None)` when the user cancels.
fn pick_file_to_send(
    force_kind: Option<&str>,
) -> anyhow::Result<Option<robius_file_picker::LocalFile>> {
    let mut dialog = robius_file_picker::FileDialog::new();
    if force_kind == Some("voice") {
        dialog = dialog.add_filter("Audio", &["opus", "ogg", "wav", "mp3", "flac", "m4a"]);
    }
    run_picker_blocking(|tx| {
        dialog.pick_file(move |result| {
            let _ = tx.send(local_file_from_picked(result));
        })
    })
}

/// Open the native file picker to choose a backup file to import.
/// Returns `Ok(None)` when the user cancels; see
/// `local_file_from_picked` for what the returned file is.
fn pick_backup_file() -> anyhow::Result<Option<robius_file_picker::LocalFile>> {
    run_picker_blocking(|tx| {
        robius_file_picker::FileDialog::new().pick_file(move |result| {
            let _ = tx.send(local_file_from_picked(result));
        })
    })
}

/// Save backup bytes with the native save picker, suggesting the
/// default file name. Desktop shows the native save dialog; Android
/// 10+ saves straight to Downloads via `MediaStore`, Android 8/9
/// shows the document picker. Returns `Ok(true)` when the bytes
/// were saved and `Ok(false)` when the user cancelled.
fn save_backup_bytes(bytes: Vec<u8>) -> anyhow::Result<bool> {
    run_picker_blocking(|tx| {
        robius_file_picker::FileDialog::new()
            .set_file_name("yzchat-backup.yzbak")
            .save_data(bytes, move |result| {
                let saved = match result {
                    Ok(Some(_file)) => Ok(true),
                    Ok(None) => Ok(false),
                    Err(e) => Err(anyhow::anyhow!("could not save the backup: {e}")),
                };
                let _ = tx.send(saved);
            })
    })
}

/// Open a file dialog and send the chosen file as a media message.
fn pick_and_send(weak: &Weak<AppWindow>, state: &AppState, force_kind: Option<&str>) {
    let local = match pick_file_to_send(force_kind) {
        Ok(local) => local,
        Err(e) => {
            show_error(weak, &e.to_string());
            return;
        }
    };
    let Some(local) = local else {
        return;
    };
    // `local` stays alive until `send_media_message` has read the
    // bytes; on Android that is when the staged temp copy is
    // deleted.
    let path = local.path();
    let kind = force_kind.unwrap_or_else(|| kind_for_path(path));
    match send_media_message(state, path, kind) {
        Ok(()) => {
            clear_error(weak);
            if let Some(app) = weak.upgrade() {
                refresh_chats(&app, state);
                refresh_messages(&app, state);
            }
        }
        Err(e) => show_error(weak, &e.to_string()),
    }
}

/// Send a shipped sticker or GIF asset as a media message. The
/// bytes come from the APK's `assets/` on Android (see
/// [`asset_bytes`]) and from the crate directory on desktop.
fn send_asset(weak: &Weak<AppWindow>, state: &AppState, subdir: &str, name: &str, kind: &str) {
    let result = asset_bytes(subdir, name)
        .and_then(|bytes| send_media_bytes(state, name, &bytes, kind, None));
    match result {
        Ok(()) => {
            clear_error(weak);
            if let Some(app) = weak.upgrade() {
                refresh_chats(&app, state);
                refresh_messages(&app, state);
            }
        }
        Err(e) => show_error(weak, &e.to_string()),
    }
}

fn wire_calls(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_start_call(move |peer| {
        let peer = peer.to_string();
        start_call(&state_clone, &peer);
        clear_error(&weak);
        if let Some(app) = weak.upgrade() {
            app.set_call_peer(SharedString::from(peer));
            sync_call_ui(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_end_call(move || {
        if let Ok(mut call) = state_clone.call.lock() {
            if let Some(call) = call.as_mut() {
                if let Some(addr) = state_clone.peer_addr(&call.peer_id) {
                    send_signaling(&state_clone, &addr, &CallSignaling::Hangup);
                }
                call.end();
            }
            *call = None;
        }
        if let Ok(mut pc) = state_clone.peer_connection.lock() {
            *pc = None;
        }
        if let Some(app) = weak.upgrade() {
            sync_call_ui(&app, &state_clone);
        }
        info!("call ended");
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_mute(move || {
        if let Ok(mut call) = state_clone.call.lock() {
            if let Some(call) = call.as_mut() {
                call.toggle_mute();
            }
        }
        if let Some(app) = weak.upgrade() {
            sync_call_ui(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_camera(move || {
        if let Ok(mut call) = state_clone.call.lock() {
            if let Some(call) = call.as_mut() {
                call.toggle_camera();
            }
        }
        if let Some(app) = weak.upgrade() {
            sync_call_ui(&app, &state_clone);
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_toggle_screen_share(move || {
        let result = (|| -> anyhow::Result<()> {
            let mut guard = state_clone
                .call
                .lock()
                .map_err(|e| anyhow::anyhow!("call lock poisoned: {e}"))?;
            let Some(call) = guard.as_mut() else {
                anyhow::bail!("no call in progress");
            };
            call.toggle_screen_share()
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    sync_call_ui(&app, &state_clone);
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

/// Start a video call: create a real `CallSession` and a real
/// WebRTC peer connection with audio and video tracks, create an
/// SDP offer and send it to the peer over P2P, and forward gathered
/// ICE candidates to the peer as they arrive.
fn start_call(state: &Arc<AppState>, peer_name: &str) {
    let peer_id = state
        .chat_peer
        .lock()
        .ok()
        .and_then(|guard| guard.get(peer_name).cloned())
        .unwrap_or_else(|| peer_name.to_string());
    let peer_addr = state.peer_addr(&peer_id);
    let mut call = CallSession::outgoing(peer_id, MediaKind::Video);
    let (signalling_tx, signalling_rx) = tokio::sync::mpsc::channel::<CallSignaling>(32);
    let setup = state.runtime.block_on(async {
        let pc = Box::pin(create_peer_connection(Some(signalling_tx))).await?;
        if let Err(e) = add_audio_track(&pc).await {
            warn!("audio track setup failed: {e}");
        }
        if let Err(e) = add_video_track(&pc).await {
            warn!("video track setup failed: {e}");
        }
        let offer = create_offer(&pc).await?;
        Ok::<_, yzchat_media::MediaError>((pc, offer))
    });
    match setup {
        Ok((pc, offer)) => {
            info!("WebRTC offer created ({} SDP bytes)", offer.sdp.len());
            if let Ok(mut stored) = state.peer_connection.lock() {
                *stored = Some(pc);
            }
            if let Err(e) = call.connect() {
                warn!("call could not move to Connecting: {e}");
            }
            if let Some(addr) = &peer_addr {
                send_signaling(state, addr, &CallSignaling::Offer(offer));
                spawn_ice_forwarder(state, signalling_rx, addr.clone());
            } else {
                warn!("no peer address known: offer created but not sent");
            }
        }
        Err(e) => warn!("WebRTC peer connection failed: {e}; call stays Ringing"),
    }
    if let Ok(mut guard) = state.call.lock() {
        *guard = Some(call);
    }
    info!("call started with {peer_name}");
}

/// Send one signalling message to a peer over P2P as JSON.
fn send_signaling(state: &AppState, addr: &iroh::EndpointAddr, signal: &CallSignaling) {
    match serde_json::to_vec(signal) {
        Ok(bytes) => {
            state.send_envelope(addr, &bytes);
        }
        Err(e) => warn!("could not serialise signalling message: {e}"),
    }
}

/// Async version of `send_signaling`, for callers already running
/// on the runtime (the node task). The sync version would
/// `block_on` the runtime from inside itself and panic.
async fn send_signaling_async(state: &AppState, addr: &iroh::EndpointAddr, signal: &CallSignaling) {
    match serde_json::to_vec(signal) {
        Ok(bytes) => {
            state.send_envelope_async(addr, &bytes).await;
        }
        Err(e) => warn!("could not serialise signalling message: {e}"),
    }
}

/// Forward gathered ICE candidates to the peer until the channel
/// closes (call end drops the sender).
fn spawn_ice_forwarder(
    state: &Arc<AppState>,
    mut receiver: tokio::sync::mpsc::Receiver<CallSignaling>,
    addr: iroh::EndpointAddr,
) {
    let state = state.clone();
    let runtime = state.runtime.handle().clone();
    runtime.spawn(async move {
        while let Some(signal) = receiver.recv().await {
            let Ok(bytes) = serde_json::to_vec(&signal) else {
                continue;
            };
            state.send_envelope_async(&addr, &bytes).await;
        }
    });
}

fn wire_settings(app: &AppWindow, state: &Arc<AppState>) {
    app.set_store_passphrase_protected(store_is_passphrase_protected(&state.data_dir));
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_save_settings(
        move |display_name,
              notifications,
              read_receipts,
              typing_indicators,
              max_quality,
              relay_url,
              use_relay| {
            let result = save_settings(
                &state_clone,
                &SettingsForm {
                    display_name: display_name.as_str(),
                    notifications,
                    read_receipts,
                    typing_indicators,
                    max_quality: max_quality.as_str(),
                    relay_url: relay_url.as_str(),
                    use_relay,
                },
            );
            match result {
                Ok(()) => {
                    clear_error(&weak);
                    if let Some(app) = weak.upgrade() {
                        app.set_status_text(SharedString::from(
                            "Settings saved. Relay changes apply after a restart.",
                        ));
                    }
                }
                Err(e) => show_error(&weak, &e.to_string()),
            }
        },
    );

    wire_backup(app, state);
    wire_identity_actions(app, state);
    wire_identity_passphrase(app, state);

    app.on_open_settings(|| {
        info!("settings opened");
    });
    app.on_back_to_chats(|| {
        info!("back to chats");
    });
}

/// Wire the settings-page identity passphrase controls: the user
/// sets or changes the passphrase that protects the store (see
/// [`set_store_passphrase`]). A wrong current passphrase is shown
/// as an error and nothing is changed.
fn wire_identity_passphrase(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_set_identity_passphrase(move |current, new| {
        let current = current.to_string();
        let new = new.to_string();
        match set_store_passphrase(&state_clone, &current, &new) {
            Ok(()) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_identity_passphrase(SharedString::from(""));
                    app.set_identity_current_passphrase(SharedString::from(""));
                    app.set_store_passphrase_protected(true);
                    app.set_passphrase_status(SharedString::from(
                        "Passphrase set. It will be asked for on the next launch; \
                         your address and invite stay the same.",
                    ));
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

/// Wire backup export / import callbacks.
fn wire_backup(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_export_backup(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let passphrase = app.get_backup_passphrase().to_string();
        if passphrase.is_empty() {
            show_error(&weak, "enter a backup passphrase first");
            return;
        }
        let extra = state_clone
            .extra_settings
            .lock()
            .ok()
            .map_or(ExtraSettings::default(), |guard| guard.clone());
        // Build the encrypted bytes first: the native save picker
        // (`save_data`) takes bytes and writes them to the location
        // the user picks, so there is no path to hand it beforehand.
        let bytes = match export_backup_bytes(
            &state_clone.store,
            &state_clone.identity,
            &extra,
            &passphrase,
        ) {
            Ok(bytes) => bytes,
            Err(e) => {
                show_error(&weak, &e.to_string());
                return;
            }
        };
        match save_backup_bytes(bytes) {
            Ok(true) => {
                clear_error(&weak);
                if let Some(app) = weak.upgrade() {
                    app.set_status_text(SharedString::from("Backup exported."));
                }
            }
            Ok(false) => {}
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_import_backup(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        let passphrase = app.get_backup_passphrase().to_string();
        if passphrase.is_empty() {
            show_error(&weak, "enter the backup passphrase first");
            return;
        }
        let local = match pick_backup_file() {
            Ok(local) => local,
            Err(e) => {
                show_error(&weak, &e.to_string());
                return;
            }
        };
        let Some(local) = local else {
            return;
        };
        // `local` stays alive until `import_backup` has read the
        // bytes; on Android that is when the staged temp copy is
        // deleted.
        match import_backup(&state_clone.store, local.path(), &passphrase) {
            Ok(summary) => {
                let saved = save_identity(
                    &state_clone.data_dir,
                    &state_clone.store_key,
                    &summary.identity,
                );
                match saved {
                    Ok(()) => {
                        clear_error(&weak);
                        if let Some(app) = weak.upgrade() {
                            app.set_status_text(SharedString::from(format!(
                                "Backup imported: {} contacts, {} conversations, {} messages. Restart to use the restored identity.",
                                summary.contacts, summary.conversations, summary.messages
                            )));
                            refresh_chats(&app, &state_clone);
                            refresh_messages(&app, &state_clone);
                        }
                    }
                    Err(e) => show_error(&weak, &e.to_string()),
                }
            }
            Err(e) => show_error(&weak, &e.to_string()),
        }
    });
}

/// Wire copy-invite and safety-number callbacks.
fn wire_identity_actions(app: &AppWindow, state: &Arc<AppState>) {
    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_copy_invite(move || {
        let _ = &state_clone;
        if let Some(app) = weak.upgrade() {
            app.set_status_text(SharedString::from(
                "Invite text is shown in the field above — select and copy it to share.",
            ));
        }
    });

    let weak = app.as_weak();
    let state_clone = state.clone();
    app.on_verify_safety(move || {
        let Some(peer) = current_peer_id(&state_clone) else {
            show_error(&weak, "select a chat first to verify its safety number");
            return;
        };
        // A safety number is computed from two identity
        // fingerprints. A v2 invite (or an mDNS advertisement, or
        // the public-identity exchange) supplies the peer's
        // fingerprint, so the number is stored with the contact;
        // a v1 invite carries only the endpoint id, so the number
        // stays unavailable until the fingerprint is exchanged —
        // and is never invented. Show the stored number when one
        // was exchanged, and say so honestly otherwise.
        let stored = state_clone
            .store
            .list_contacts()
            .ok()
            .and_then(|contacts| {
                contacts
                    .into_iter()
                    .find(|contact| contact.peer_id == peer)
                    .and_then(|contact| contact.safety_number)
            })
            .or_else(|| {
                state_clone
                    .expected_fingerprint(&peer)
                    .and_then(|fingerprint| {
                        safety_number_for_invite(&state_clone.fingerprint, Some(&fingerprint))
                    })
            });
        let text = match stored {
            Some(number) => format!(
                "Safety number with {peer}: {number} — compare it out of band with the peer."
            ),
            None => format!(
                "No safety number stored for this peer yet: the invite carried only the peer's endpoint id, not its identity fingerprint, so the number cannot be computed until that fingerprint is exchanged. Our fingerprint is {}.",
                state_clone.fingerprint
            ),
        };
        if let Some(app) = weak.upgrade() {
            app.set_my_safety_number(SharedString::from(text));
        }
        info!("safety number shown for peer {peer}");
    });
}

/// Form values from the settings screen.
#[allow(clippy::struct_excessive_bools)]
// The four booleans are independent user settings, not a state
// machine; an enum per toggle would be noise.
pub struct SettingsForm<'a> {
    /// Display name for this identity.
    pub display_name: &'a str,
    /// Whether notifications are enabled.
    pub notifications: bool,
    /// Whether read receipts are enabled.
    pub read_receipts: bool,
    /// Whether typing indicators are enabled.
    pub typing_indicators: bool,
    /// Maximum video quality: "720p", "1080p" or "4k".
    pub max_quality: &'a str,
    /// Custom relay URL, if any.
    pub relay_url: &'a str,
    /// Whether the opt-in relay is enabled.
    pub use_relay: bool,
}

/// Persist settings from the settings screen.
///
/// # Errors
///
/// Returns an error when the video quality is unknown or the store
/// or settings file cannot be written.
fn save_settings(state: &AppState, form: &SettingsForm<'_>) -> anyhow::Result<()> {
    if !matches!(form.max_quality, "720p" | "1080p" | "4k") {
        anyhow::bail!("unknown video quality: {}", form.max_quality);
    }
    let mut settings = state.store.settings()?;
    settings.display_name = form.display_name.to_string();
    settings.read_receipts = form.read_receipts;
    settings.typing_indicators = form.typing_indicators;
    settings.max_video_quality = form.max_quality.to_string();
    settings.use_n0_relay = form.use_relay;
    state.store.put_settings(&settings)?;
    let extra = ExtraSettings {
        notifications: form.notifications,
        relay_url: form.relay_url.to_string(),
    };
    save_extra_settings(&state.data_dir, &extra)?;
    if let Ok(mut guard) = state.extra_settings.lock() {
        *guard = extra;
    }
    if !form.relay_url.is_empty() && form.use_relay {
        info!("custom relay URL saved; it takes effect on the next launch");
    }
    info!("settings saved");
    Ok(())
}

/// The app entry point, shared by the desktop binary (`src/main.rs`)
/// and by `android_main` on Android: one startup path for both, so
/// the APK runs exactly the same app as the desktop build.
///
/// # Errors
///
/// Returns an error when startup (store, identity, node, or UI)
/// fails.
pub fn run_app() -> anyhow::Result<()> {
    init_logging();
    let data_dir = resolve_data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    match startup() {
        Ok(startup) => {
            let app = AppWindow::new()?;
            init_app(&app, startup);
            app.run()?;
            Ok(())
        }
        Err(e) if store_needs_passphrase(&data_dir) => {
            // The store is passphrase-protected and no passphrase
            // was available (on Android there is no terminal for
            // the stdin prompt): ask for it in the UI instead of
            // exiting.
            warn!("store is locked ({e}); showing the unlock screen");
            run_unlock_flow(data_dir)
        }
        Err(e) => Err(e),
    }
}

/// Create the window's initial state, wire the callbacks and spawn
/// the node task; the caller runs the event loop. Split out of
/// `run_app` so the unlock flow can finish the same initialisation on
/// a window that is already running. Nothing here can fail: the
/// fallible setup (store, identity, node) already happened in
/// `startup` / `startup_with_key`.
fn init_app(app: &AppWindow, startup: Startup) {
    let state = startup.state;
    app.set_my_fingerprint(SharedString::from(state.fingerprint.clone()));
    app.set_my_safety_number(SharedString::from(
        "Add a peer to compare safety numbers out of band.",
    ));
    app.set_status_text(SharedString::from(startup.status_text));
    app.set_invite_text(SharedString::from(startup.invite_text));
    app.set_display_name(SharedString::from(startup.settings.display_name.clone()));
    app.set_read_receipts(startup.settings.read_receipts);
    app.set_typing_indicators(startup.settings.typing_indicators);
    app.set_max_video_quality(SharedString::from(
        startup.settings.max_video_quality.clone(),
    ));
    app.set_use_relay(startup.settings.use_n0_relay);
    let extra = state
        .extra_settings
        .lock()
        .ok()
        .map_or(ExtraSettings::default(), |guard| guard.clone());
    app.set_notifications(extra.notifications);
    app.set_relay_url(SharedString::from(extra.relay_url));
    app.set_sticker_names(ModelRc::new(VecModel::from(
        asset_names("stickers", "png")
            .into_iter()
            .map(SharedString::from)
            .collect::<Vec<_>>(),
    )));
    app.set_gif_names(ModelRc::new(VecModel::from(
        asset_names("gifs", "gif")
            .into_iter()
            .map(SharedString::from)
            .collect::<Vec<_>>(),
    )));
    refresh_chats(app, &state);
    refresh_messages(app, &state);
    refresh_groups(app, &state);
    refresh_lan_peers(app, &state);
    wire_chat(app, &state);
    wire_calls(app, &state);
    wire_settings(app, &state);
    wire_groups(app, &state);
    // Hand the node to its background task: it owns the node,
    // polls for incoming frames, and serves send requests from
    // the UI. Sessions for already-known peers are established
    // eagerly so the first message needs no setup round-trip.
    // The mDNS browser starts on the same runtime: it advertises
    // this node on the LAN and feeds discovered peers to the node
    // task, which polls the browse channel.
    if let Some(node) = startup.node {
        // The node's bound UDP port goes into the mDNS record so
        // LAN peers learn a dialable address; read it before the
        // node moves into its background task below.
        let endpoint_addr = node.addr();
        let (mdns_discovery, mdns_rx) = start_mdns(&state, &endpoint_addr);
        // The discovery handle must outlive the app: dropping it
        // unregisters the advertisement and stops browsing.
        let _mdns_discovery = mdns_discovery;
        let known: Vec<String> = state
            .known_peers
            .lock()
            .ok()
            .map(|guard| guard.keys().cloned().collect())
            .unwrap_or_default();
        for peer_id in known {
            if let Err(e) = establish_peer_session(&state, &peer_id) {
                warn!("could not establish session for {peer_id}: {e}");
            }
        }
        let state_clone = state.clone();
        let weak = app.as_weak();
        state
            .runtime
            .spawn(node_task(state_clone, node, startup.node_rx, weak, mdns_rx));
    }
}

/// Show the unlock screen: the store is passphrase-protected and no
/// passphrase was available at startup (Android has no terminal for
/// the stdin prompt). The user enters the passphrase; on success the
/// normal initialisation runs on the same window, on failure the
/// error stays on the unlock screen for a retry. The unlock attempt
/// runs on a worker thread (Argon2id + startup take seconds) and
/// the result is delivered back to the UI thread, so the window
/// never freezes.
///
/// # Errors
///
/// Returns an error when the window cannot be created or run.
fn run_unlock_flow(data_dir: PathBuf) -> anyhow::Result<()> {
    let app = AppWindow::new()?;
    app.set_locked(true);
    app.set_status_text(SharedString::from(
        "Locked — enter your passphrase to unlock.",
    ));
    let weak = app.as_weak();
    app.on_unlock(move |passphrase| {
        let passphrase = passphrase.to_string();
        let weak = weak.clone();
        let data_dir = data_dir.clone();
        std::thread::spawn(move || {
            let result = obtain_store_key_with(&data_dir, Some(passphrase.as_str()))
                .and_then(|store_key| startup_with_key(data_dir, store_key));
            let _ = slint::invoke_from_event_loop(move || match result {
                Ok(startup) => {
                    if let Some(app) = weak.upgrade() {
                        app.set_locked(false);
                        app.set_unlock_error(SharedString::from(""));
                        init_app(&app, startup);
                    }
                }
                Err(e) => {
                    if let Some(app) = weak.upgrade() {
                        app.set_unlock_error(SharedString::from(format!("{e}")));
                    }
                }
            });
        });
    });
    app.run()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use yzchat_store::records::{ConversationRecord, MessageRecord};

    fn temp_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn test_store(dir: &Path, name: &str) -> Arc<Store> {
        Arc::new(Store::open(dir.join(name), [7u8; 32]).unwrap())
    }

    #[test]
    fn hex_round_trip() {
        let bytes = [0u8, 1, 127, 255, 171];
        assert_eq!(hex_decode(&hex_encode(&bytes)).unwrap(), bytes);
        assert!(hex_decode("zz").is_err());
        assert!(hex_decode("abc").is_err());
    }

    #[test]
    fn argon2_key_is_deterministic_and_salt_sensitive() {
        let key_a = derive_store_key("correct horse", b"salt-one-1234567").unwrap();
        let key_b = derive_store_key("correct horse", b"salt-one-1234567").unwrap();
        let key_c = derive_store_key("correct horse", b"salt-two-1234567").unwrap();
        let key_d = derive_store_key("other passphrase", b"salt-one-1234567").unwrap();
        assert_eq!(key_a, key_b);
        assert_ne!(key_a, key_c);
        assert_ne!(key_a, key_d);
        assert_eq!(key_a.len(), 32);
    }

    #[test]
    fn text_and_file_limits() {
        assert!(validate_text_message("hello").is_ok());
        assert!(validate_text_message(&"x".repeat(MAX_TEXT_BYTES)).is_ok());
        assert!(validate_text_message(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        assert!(validate_file_size(100).is_ok());
        assert!(validate_file_size(MAX_FILE_BYTES).is_ok());
        assert!(validate_file_size(MAX_FILE_BYTES + 1).is_err());
    }

    #[test]
    fn chunking_counts_and_sizes() {
        assert_eq!(chunk_count(0, FILE_CHUNK_BYTES), 0);
        assert_eq!(chunk_count(1, FILE_CHUNK_BYTES), 1);
        assert_eq!(chunk_count(FILE_CHUNK_BYTES, FILE_CHUNK_BYTES), 1);
        assert_eq!(chunk_count(FILE_CHUNK_BYTES + 1, FILE_CHUNK_BYTES), 2);
        let data: Vec<u8> = (0..FILE_CHUNK_BYTES + 10)
            .map(|i| u8::try_from(i % 251).unwrap_or(u8::MAX))
            .collect();
        let chunks = split_chunks(&data, FILE_CHUNK_BYTES);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), FILE_CHUNK_BYTES);
        assert_eq!(chunks[1].len(), 10);
        assert_eq!(split_chunks(&data, 0).len(), 0);
    }

    #[test]
    fn identity_persists_with_stable_fingerprint() {
        let dir = temp_dir();
        let key = [9u8; 32];
        let identity = PersistedIdentity::from_identity(&Identity::generate());
        let fingerprint = identity.fingerprint();
        save_identity(dir.path(), &key, &identity).unwrap();
        let loaded = load_identity(dir.path(), &key).unwrap().unwrap();
        assert_eq!(loaded.fingerprint(), fingerprint);
        // The secrets survive the round trip, not just the fingerprint:
        // the restored identity signs and decapsulates like the original.
        let original = identity.identity().unwrap();
        let restored = loaded.identity().unwrap();
        assert_eq!(restored.fingerprint(), fingerprint);
        let signature = restored.sign(b"persisted identity check");
        assert!(yzchat_crypto::sig::HybridSigningKeypair::verify(
            &original.signing_public(),
            b"persisted identity check",
            &signature
        )
        .is_ok());
        let (secret, ciphertext) = Identity::encapsulate_to(&restored.kem_public()).unwrap();
        assert_eq!(original.decapsulate(&ciphertext).unwrap(), secret);
        assert_eq!(restored.decapsulate(&ciphertext).unwrap(), secret);
        assert!(load_identity(dir.path(), &[8u8; 32]).is_err());
        let missing = temp_dir();
        assert!(load_identity(missing.path(), &key).unwrap().is_none());
    }

    #[test]
    fn extra_settings_round_trip() {
        let dir = temp_dir();
        let settings = ExtraSettings {
            notifications: false,
            relay_url: "https://relay.example.invalid".to_string(),
        };
        save_extra_settings(dir.path(), &settings).unwrap();
        assert_eq!(load_extra_settings(dir.path()).unwrap(), settings);
        assert_eq!(
            load_extra_settings(temp_dir().path()).unwrap(),
            ExtraSettings::default()
        );
    }

    #[test]
    fn backup_round_trip_and_wrong_passphrase() {
        let dir = temp_dir();
        let store = test_store(dir.path(), "a.redb");
        let identity = PersistedIdentity::from_identity(&Identity::generate());
        let fingerprint = identity.fingerprint();
        store
            .put_contact(&ContactRecord {
                peer_id: "peer-1".into(),
                display_name: "Alice".into(),
                safety_number: None,
                verified: false,
                created_millis: 1,
            })
            .unwrap();
        store
            .put_conversation(&ConversationRecord {
                id: "conv-1".into(),
                kind: "direct".into(),
                title: "Alice".into(),
                members: vec!["peer-1".into()],
                last_message_millis: 2,
                unread_count: 0,
                muted: false,
            })
            .unwrap();
        store
            .put_message(&MessageRecord {
                id: "msg-1".into(),
                conversation_id: "conv-1".into(),
                sender_id: "peer-1".into(),
                kind: "text".into(),
                body: "hello".into(),
                reply_to: None,
                media_id: None,
                sent_millis: 3,
                status: "delivered".into(),
            })
            .unwrap();
        let path = dir.path().join("backup.yzbak");
        export_backup(
            &store,
            &identity,
            &ExtraSettings::default(),
            &path,
            "backup-pass",
        )
        .unwrap();
        assert!(path.exists());
        let store_b = test_store(dir.path(), "b.redb");
        let summary = import_backup(&store_b, &path, "backup-pass").unwrap();
        assert_eq!(summary.identity.fingerprint(), fingerprint);
        assert_eq!(summary.contacts, 1);
        assert_eq!(summary.conversations, 1);
        assert_eq!(summary.messages, 1);
        assert_eq!(store_b.list_contacts().unwrap().len(), 1);
        assert_eq!(store_b.list_messages_for("conv-1").unwrap().len(), 1);
        assert!(import_backup(&store_b, &path, "wrong-pass").is_err());
        let mut tampered = std::fs::read(&path).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let bad_path = dir.path().join("bad.yzbak");
        std::fs::write(&bad_path, tampered).unwrap();
        assert!(import_backup(&store_b, &bad_path, "backup-pass").is_err());
    }

    #[test]
    fn invite_round_trip() {
        let invite = format!("{}@127.0.0.1:12345", "00".repeat(32));
        let addr = KnownPeerCache::parse_invite(&invite).unwrap();
        assert_eq!(invite_text_for(&addr), invite);
        assert!(KnownPeerCache::parse_invite("not an invite").is_err());
    }

    #[test]
    fn data_dir_env_override() {
        std::env::set_var("YZCHAT_DATA_DIR", "/tmp/yzchat-test-data-dir");
        assert_eq!(
            resolve_data_dir(),
            PathBuf::from("/tmp/yzchat-test-data-dir")
        );
        std::env::remove_var("YZCHAT_DATA_DIR");
    }

    #[test]
    fn asset_bytes_returns_real_png_and_gif_bytes() {
        // The bytes path the Android pickers use (via `read_asset`)
        // must resolve the same shipped files the on-disk listing
        // finds: real PNG/GIF magic, not dummy bytes.
        let png = asset_bytes("stickers", "rocket.png").unwrap();
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]));
        let gif = asset_bytes("gifs", "bounce.gif").unwrap();
        assert!(gif.starts_with(b"GIF89a") || gif.starts_with(b"GIF87a"));
        assert!(asset_bytes("stickers", "../secret").is_err());
        assert!(asset_bytes("stickers", "missing.png").is_err());
    }

    #[test]
    fn store_key_wrap_round_trip_and_wrong_passphrase() {
        let dir = temp_dir();
        let key = [0x42u8; 32];
        wrap_store_key(dir.path(), &key, "correct horse battery").unwrap();
        assert!(store_is_passphrase_protected(dir.path()));
        assert!(store_needs_passphrase(dir.path()));
        let wrapped = std::fs::read(dir.path().join("key-wrap.bin")).unwrap();
        let back = unwrap_store_key(&wrapped, "correct horse battery").unwrap();
        assert_eq!(back, key);
        // A wrong passphrase is an honest AEAD failure, never a
        // silent re-key or a fallback to a generated key.
        assert!(unwrap_store_key(&wrapped, "wrong passphrase").is_err());
    }

    #[test]
    fn set_store_passphrase_rejects_wrong_current_and_short_new() {
        let dir = temp_dir();
        // `test_state` hardcodes `store_key: [3u8; 32]`, so the
        // wrap must protect that same key.
        let key = [3u8; 32];
        wrap_store_key(dir.path(), &key, "first passphrase").unwrap();
        let state = test_state(dir.path());
        // Wrong current passphrase: nothing changes.
        assert!(set_store_passphrase(&state, "not the passphrase", "new passphrase").is_err());
        let wrapped = std::fs::read(dir.path().join("key-wrap.bin")).unwrap();
        assert_eq!(unwrap_store_key(&wrapped, "first passphrase").unwrap(), key);
        // Too short: rejected before anything is written.
        assert!(set_store_passphrase(&state, "first passphrase", "short").is_err());
        // Correct current + long enough new: re-wraps under the new one.
        set_store_passphrase(&state, "first passphrase", "second passphrase").unwrap();
        let wrapped = std::fs::read(dir.path().join("key-wrap.bin")).unwrap();
        assert!(unwrap_store_key(&wrapped, "first passphrase").is_err());
        assert_eq!(
            unwrap_store_key(&wrapped, "second passphrase").unwrap(),
            key
        );
    }

    #[test]
    fn set_store_passphrase_first_time_needs_no_current() {
        // No wrap, no legacy salt: the store key exists only in
        // memory, so setting a passphrase is the first protection
        // and needs no current passphrase.
        let dir = temp_dir();
        let state = test_state(dir.path());
        set_store_passphrase(&state, "", "brand new passphrase").unwrap();
        let wrapped = std::fs::read(dir.path().join("key-wrap.bin")).unwrap();
        assert_eq!(
            unwrap_store_key(&wrapped, "brand new passphrase").unwrap(),
            [3u8; 32]
        );
        assert!(store_is_passphrase_protected(dir.path()));
    }

    #[test]
    fn sticker_and_gif_assets_are_real_files() {
        let stickers = asset_names("stickers", "png");
        assert!(
            stickers.len() >= 8,
            "expected 8 stickers, got {}",
            stickers.len()
        );
        for name in &stickers {
            let path = asset_path("stickers", name).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "{name} is not a PNG");
            assert!(bytes.len() > 100, "{name} is suspiciously small");
        }
        let gifs = asset_names("gifs", "gif");
        assert!(gifs.len() >= 2, "expected 2 GIFs, got {}", gifs.len());
        for name in &gifs {
            let path = asset_path("gifs", name).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                bytes.starts_with(b"GIF89a") || bytes.starts_with(b"GIF87a"),
                "{name} is not a GIF"
            );
        }
        assert!(asset_path("stickers", "../secret").is_err());
    }

    #[test]
    fn format_time_looks_right() {
        assert_eq!(format_time(0), "00:00");
        assert_eq!(format_time(3_661_000), "01:01");
    }

    #[test]
    fn public_identity_bytes_round_trip() {
        let identity = Identity::generate();
        let public = identity.to_public_identity();
        assert_eq!(
            PublicIdentity::from_bytes(&public_identity_bytes(&public)).unwrap(),
            public
        );
    }

    #[test]
    fn peer_identity_fingerprint_mismatch_is_rejected() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer = Identity::generate();
        let wrong = "00".repeat(32);
        record_expected_fingerprint(&state, "peer-x", &wrong);
        assert!(note_peer_identity(&state, "peer-x", &peer.to_public_identity()).is_err());
        assert!(state.peer_public_identity("peer-x").is_none());
        // The matching fingerprint is accepted, and the identity
        // round-trips through the persisted file.
        record_expected_fingerprint(&state, "peer-x", &peer.fingerprint());
        note_peer_identity(&state, "peer-x", &peer.to_public_identity()).unwrap();
        assert_eq!(
            state.peer_public_identity("peer-x").unwrap(),
            peer.to_public_identity()
        );
        let loaded = load_peer_identities(dir.path());
        assert_eq!(loaded.get("peer-x").unwrap(), &peer.to_public_identity());
    }

    /// Two app states with distinct endpoint ids and exchanged
    /// public identities, ready to handshake. The temp dirs are
    /// returned so the states' stores stay alive for the test.
    fn two_handshaking_states() -> (
        Arc<AppState>,
        String,
        Arc<AppState>,
        String,
        tempfile::TempDir,
        tempfile::TempDir,
    ) {
        let dir_a = temp_dir();
        let dir_b = temp_dir();
        let secret_a = iroh::SecretKey::generate();
        let secret_b = iroh::SecretKey::generate();
        let id_a = secret_a.public().to_string();
        let id_b = secret_b.public().to_string();
        let state_a = test_state_with_id(dir_a.path(), &id_a);
        let state_b = test_state_with_id(dir_b.path(), &id_b);
        let identity_a = state_a.identity.identity().unwrap().to_public_identity();
        let identity_b = state_b.identity.identity().unwrap().to_public_identity();
        note_peer_identity(&state_a, &id_b, &identity_b).unwrap();
        note_peer_identity(&state_b, &id_a, &identity_a).unwrap();
        (state_a, id_a, state_b, id_b, dir_a, dir_b)
    }

    #[test]
    fn handshake_via_exchanged_identities_completes_both_sides() {
        let (state_a, id_a, state_b, id_b, _dir_a, _dir_b) = two_handshaking_states();
        // No identity, no handshake: the initiator reports the
        // missing keys instead of inventing them.
        let dir_c = temp_dir();
        let state_c = test_state_with_id(dir_c.path(), &id_a);
        assert!(initiate_handshake(&state_c, &id_b).is_err());
        // Alice initiates; the frame is delivered in memory (the
        // same direct-delivery fallback the messaging e2e test uses
        // when a dial times out), Bob answers, Alice completes.
        let frame1 = initiate_handshake(&state_a, &id_b).unwrap();
        assert!(matches!(frame1, HandshakeFrame::Initiate(_)));
        let reply = handle_handshake_bytes(&state_b, &id_a, &frame1.to_bytes())
            .unwrap()
            .expect("initiate returns a respond frame");
        assert!(matches!(reply, HandshakeFrame::Respond(_)));
        assert!(state_b.session.has_session(&id_a));
        assert!(handle_handshake_bytes(&state_a, &id_b, &reply.to_bytes())
            .unwrap()
            .is_none());
        assert!(state_a.session.has_session(&id_b));
        // The safety number from the exchanged keys matches the
        // one from the identity fingerprint.
        let identity_b = state_a.peer_public_identity(&id_b).unwrap();
        assert_eq!(
            safety_number_from_public_identity(&state_a.fingerprint, &identity_b),
            state_a
                .identity
                .identity()
                .unwrap()
                .safety_number_against(&identity_b.fingerprint())
        );
    }

    #[test]
    fn v2_invite_stores_safety_number_and_v1_does_not() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer = Identity::generate();
        let peer_secret = iroh::SecretKey::generate();
        let peer_id = peer_secret.public();
        let addr =
            iroh::EndpointAddr::new(peer_id).with_ip_addr("127.0.0.1:12345".parse().unwrap());
        let invite = KnownPeerCache::format_invite(&addr, Some(&peer.fingerprint()));
        assert!(invite.starts_with("yzchat2:"));
        add_contact(&state, &invite, "Bob").unwrap();
        let contact = state
            .store
            .list_contacts()
            .unwrap()
            .into_iter()
            .find(|contact| contact.peer_id == peer_id.to_string())
            .unwrap();
        assert_eq!(
            contact.safety_number,
            safety_number_for_invite(&state.fingerprint, Some(&peer.fingerprint()))
        );
        // A v1 invite carries no fingerprint: the number stays
        // unavailable and is never faked.
        let carol_secret = iroh::SecretKey::generate();
        let carol_id = carol_secret.public();
        let invite_v1 = KnownPeerCache::format_invite(&iroh::EndpointAddr::new(carol_id), None);
        add_contact(&state, &invite_v1, "Carol").unwrap();
        let contact2 = state
            .store
            .list_contacts()
            .unwrap()
            .into_iter()
            .find(|contact| contact.peer_id == carol_id.to_string())
            .unwrap();
        assert!(contact2.safety_number.is_none());
    }

    #[test]
    fn group_create_add_remove_send_and_receive_frames() {
        let (state_a, id_a, state_b, id_b, _dir_a, _dir_b) = two_handshaking_states();
        // Handshake first, so the group key can travel over a
        // ratchet session.
        let frame1 = initiate_handshake(&state_a, &id_b).unwrap();
        let reply = handle_handshake_bytes(&state_b, &id_a, &frame1.to_bytes())
            .unwrap()
            .expect("initiate returns a respond frame");
        assert!(handle_handshake_bytes(&state_a, &id_b, &reply.to_bytes())
            .unwrap()
            .is_none());
        let group = create_group(&state_a, "Team", vec![id_b.clone()]).unwrap();
        assert!(state_a
            .session
            .group_members(group.id)
            .unwrap()
            .contains(&id_b));
        // The group key travels in the app-layer frame and Bob can
        // then read group messages.
        let peer_a: iroh::EndpointId = id_a.parse().unwrap();
        let (epoch, key_bytes) = state_a
            .session
            .distribute_group_key(group.id, &id_b)
            .unwrap();
        let key_frame = GroupKeyFrame {
            kind: "yzchat-group-key-v1".to_string(),
            group_id: group.id.to_string(),
            epoch,
            key_hex: hex_encode(&key_bytes),
            sender: id_a.clone(),
            title: "Team".to_string(),
            members: vec![id_a.clone(), id_b.clone()],
        };
        assert!(handle_group_key_frame(&state_b, &peer_a, &key_frame));
        // Alice sends a group text; her own copy is persisted, and
        // the wire frame decrypts on Bob's side.
        send_group_text_message(&state_a, group.id, "hello group").unwrap();
        let history = state_a.session.history(group.id).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].body, "hello group");
        let (epoch2, ciphertext) = state_a
            .session
            .encrypt_group_message(group.id, b"hello group")
            .unwrap();
        let message_frame = GroupMessageFrame {
            kind: "yzchat-group-message-v1".to_string(),
            group_id: group.id.to_string(),
            epoch: epoch2,
            ciphertext_hex: hex_encode(&ciphertext),
            sender: id_a.clone(),
        };
        assert!(handle_group_message_frame(
            &state_b,
            &peer_a,
            &message_frame
        ));
        let bob_history = state_b.session.history(group.id).unwrap();
        assert_eq!(bob_history.len(), 1);
        assert_eq!(bob_history[0].body, "hello group");
        assert_eq!(bob_history[0].sender_id, id_a);
        // Adding and removing a member rotates the key epoch.
        let epoch_after_add = add_group_member(&state_a, group.id, "carol-peer").unwrap();
        assert!(epoch_after_add > epoch);
        let epoch_after_remove = remove_group_member(&state_a, group.id, "carol-peer").unwrap();
        assert!(epoch_after_remove > epoch_after_add);
        assert!(!state_a
            .session
            .group_members(group.id)
            .unwrap()
            .contains(&"carol-peer".to_string()));
    }

    #[test]
    fn mdns_peer_merge_and_add() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer_identity = Identity::generate();
        let peer_secret = iroh::SecretKey::generate();
        let peer_id = peer_secret.public();
        let peer = PeerInfo {
            id: peer_id,
            direct_addresses: vec!["127.0.0.1:12345".parse().unwrap()],
            display_name: None,
            identity_fingerprint: Some(peer_identity.fingerprint()),
            last_seen_millis: 0,
        };
        assert!(merge_lan_peer(&state, peer.clone()));
        assert!(!merge_lan_peer(&state, peer.clone()));
        assert_eq!(
            state.expected_fingerprint(&peer_id.to_string()).as_deref(),
            Some(peer_identity.fingerprint().as_str())
        );
        assert!(state.peer_addr(&peer_id.to_string()).is_some());
        add_lan_peer(&state, &peer_id.to_string()).unwrap();
        let contact = state
            .store
            .list_contacts()
            .unwrap()
            .into_iter()
            .find(|contact| contact.peer_id == peer_id.to_string())
            .unwrap();
        assert_eq!(
            contact.safety_number,
            safety_number_for_invite(&state.fingerprint, Some(&peer_identity.fingerprint()))
        );
    }

    #[test]
    fn file_transfer_round_trip_out_of_order() {
        let data: Vec<u8> = (0..200_000)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let hash = yzchat_crypto::blake3_hex(&data);
        let chunks = FileTransfer::chunk(&data);
        assert_eq!(chunks.len(), 4);
        let transfer_id = chunks[0].transfer_id;
        let total = chunks[0].total;
        let mut reassembler = Reassembler::new(transfer_id, total);
        // Accept in reverse order; duplicates are ignored.
        for chunk in chunks.iter().rev().cloned() {
            reassembler.accept(chunk).unwrap();
        }
        assert!(reassembler.is_complete());
        assert_eq!(reassembler.received_count(), 4);
        assert_eq!(reassembler.reassemble().unwrap(), data);
        assert_eq!(
            yzchat_crypto::blake3_hex(&reassembler.reassemble().unwrap()),
            hash
        );
        // A chunk for another transfer is rejected.
        let mut other = FileTransfer::chunk(b"other");
        other[0].index = 0;
        assert!(reassembler.accept(other.remove(0)).is_err());
    }

    #[test]
    fn message_search_finds_matching_bodies() {
        let dir = temp_dir();
        let store = test_store(dir.path(), "search.redb");
        let session = MessagingSession::new("local-peer".to_string(), store.clone());
        let conversation_id = Uuid::now_v7();
        store
            .put_conversation(&ConversationRecord {
                id: conversation_id.to_string(),
                kind: "direct".to_string(),
                title: "chat".to_string(),
                members: vec!["local-peer".to_string(), "peer-b".to_string()],
                last_message_millis: 0,
                unread_count: 0,
                muted: false,
            })
            .unwrap();
        for (body, sender) in [
            ("hello world", "local-peer"),
            ("unrelated note", "peer-b"),
            ("say hello again", "peer-b"),
        ] {
            store
                .put_message(&MessageRecord {
                    id: Uuid::now_v7().to_string(),
                    conversation_id: conversation_id.to_string(),
                    sender_id: sender.to_string(),
                    kind: "text".to_string(),
                    body: body.to_string(),
                    reply_to: None,
                    media_id: None,
                    sent_millis: now_millis(),
                    status: "sent".to_string(),
                })
                .unwrap();
        }
        let found = session.search("hello").unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(session.search("zzz-no-match").unwrap().len(), 0);
    }

    fn test_state(dir: &Path) -> Arc<AppState> {
        test_state_with_id(dir, "local-peer")
    }

    fn test_state_with_id(dir: &Path, local_peer_id: &str) -> Arc<AppState> {
        let store = test_store(dir, "state.redb");
        let identity = PersistedIdentity::from_identity(&Identity::generate());
        let fingerprint = identity.fingerprint();
        let session = Arc::new(MessagingSession::new(
            local_peer_id.to_string(),
            store.clone(),
        ));
        session
            .set_local_identity(&identity.identity().unwrap())
            .unwrap();
        let (node_tx, _node_rx) = tokio::sync::mpsc::channel(8);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        Arc::new(AppState {
            store,
            session,
            node_tx,
            runtime,
            data_dir: dir.to_path_buf(),
            store_key: [3u8; 32],
            identity,
            fingerprint,
            local_peer_id: local_peer_id.to_string(),
            current_conversation: Mutex::new(None),
            chat_peer: Mutex::new(HashMap::new()),
            chat_id: Mutex::new(HashMap::new()),
            reply_to: Mutex::new(None),
            reply_context: Mutex::new(String::new()),
            call: Mutex::new(None),
            peer_connection: Mutex::new(None),
            known_peers: Mutex::new(HashMap::new()),
            peer_identities: Mutex::new(HashMap::new()),
            expected_fingerprints: Mutex::new(HashMap::new()),
            lan_peers: Mutex::new(HashMap::new()),
            mdns_available: Mutex::new(false),
            pending_handshake_frames: Mutex::new(HashMap::new()),
            handshake_inflight: Mutex::new(HashSet::new()),
            pending_group_keys: Mutex::new(Vec::new()),
            group_draft_members: Mutex::new(Vec::new()),
            group_draft_id: Mutex::new(None),
            extra_settings: Mutex::new(ExtraSettings::default()),
            reassemblers: Mutex::new(HashMap::new()),
        })
    }

    #[test]
    fn reaction_toggle_adds_then_removes() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let message_id = Uuid::now_v7();
        state
            .store
            .put_message(&MessageRecord {
                id: message_id.to_string(),
                conversation_id: Uuid::now_v7().to_string(),
                sender_id: "local-peer".to_string(),
                kind: "text".to_string(),
                body: "hi".to_string(),
                reply_to: None,
                media_id: None,
                sent_millis: now_millis(),
                status: "sent".to_string(),
            })
            .unwrap();
        toggle_reaction(&state, message_id, "♥").unwrap();
        let reactions = state.session.list_reactions_for(message_id).unwrap();
        assert_eq!(reactions.len(), 1);
        assert_eq!(reactions[0].emoji, "♥");
        assert_eq!(reactions[0].peer_id, "local-peer");
        toggle_reaction(&state, message_id, "♥").unwrap();
        assert_eq!(
            state.session.list_reactions_for(message_id).unwrap().len(),
            0
        );
    }

    #[test]
    fn chunked_media_receive_finalizes() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let data: Vec<u8> = (0..150_000)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let hash = yzchat_crypto::blake3_hex(&data);
        let chunks = FileTransfer::chunk(&data);
        let transfer_id = chunks[0].transfer_id;
        let total = chunks[0].total;
        let conversation_id = Uuid::now_v7();
        let peer_secret = iroh::SecretKey::generate();
        let peer = peer_secret.public();
        // Chunks arrive out of order, before the header.
        for chunk in chunks.into_iter().rev() {
            assert!(!handle_chunk_frame(&state, &peer, chunk));
        }
        // Header arrives last: attach it to the buffered transfer.
        {
            let mut guard = state.reassemblers.lock().unwrap();
            let entry = guard.get_mut(&transfer_id).unwrap();
            entry.1 = Some(FileHeader {
                kind: "file-header".to_string(),
                transfer_id,
                file_name: "test.bin".to_string(),
                media_kind: "file".to_string(),
                conversation_id: conversation_id.to_string(),
                size_bytes: u64::try_from(data.len()).unwrap(),
                total_chunks: total,
                blake3_hex: hash.clone(),
            });
        }
        assert!(try_finalize_transfer(&state, &peer, transfer_id));
        let saved = std::fs::read(dir.path().join("downloads").join("test.bin")).unwrap();
        assert_eq!(saved, data);
        let messages = state
            .store
            .list_messages_for(&conversation_id.to_string())
            .unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].kind, "file");
        assert_eq!(messages[0].sender_id, peer.to_string());
        assert!(messages[0].media_id.is_some());
        let media = state
            .store
            .list_media_for(&conversation_id.to_string())
            .unwrap();
        assert_eq!(media.len(), 1);
        assert_eq!(media[0].blake3_hex, hash);
    }

    #[test]
    fn incoming_call_offer_is_answered() {
        let dir = temp_dir();
        let state = test_state(dir.path());
        let peer_secret = iroh::SecretKey::generate();
        let peer = peer_secret.public();
        // Build a real offer from a separate initiator peer connection.
        let offer = state
            .runtime
            .block_on(async {
                let pc = Box::pin(create_peer_connection(None)).await.unwrap();
                add_audio_track(&pc).await.unwrap();
                create_offer(&pc).await
            })
            .unwrap();
        // The incoming offer is answered for real: a peer connection
        // is created, an answer is generated and sent (the test
        // node channel is dropped, so the send is a no-op), and the
        // call state moves to Connecting.
        let answered = state.runtime.block_on(handle_call_signaling(
            &state,
            &peer,
            CallSignaling::Offer(offer),
        ));
        assert!(answered);
        assert!(
            state.peer_connection.lock().unwrap().is_some(),
            "answering an offer must store a peer connection"
        );
        let call = state.call.lock().unwrap().clone().unwrap();
        assert_eq!(call.peer_id, peer.to_string());
        assert_eq!(call.state, CallState::Connecting);
        // Hangup clears both the call and the peer connection.
        assert!(state.runtime.block_on(handle_call_signaling(
            &state,
            &peer,
            CallSignaling::Hangup
        )));
        assert!(state.call.lock().unwrap().is_none());
        assert!(state.peer_connection.lock().unwrap().is_none());
    }
}
