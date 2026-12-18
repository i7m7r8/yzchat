//! Durable contact identity and per-device Noise-key trust for the experimental channel.
//!
//! Enrollment is explicit: callers must pass an [`OutOfBandIdentityPin`] made
//! only after independently verifying the contact identity. This store keeps
//! public keys in a versioned local file; it is not encrypted or authenticated
//! against an attacker who can modify the file, and restoring an older valid
//! copy cannot be detected without a platform anti-rollback facility.
//!
//! Every operation takes an OS-level exclusive lock on a persistent sidecar lock
//! file, so cooperating processes sharing this store serialize the full
//! read/modify/write operation. The lock is advisory and assumes the lock file
//! is not replaced or removed externally. Keep the store and lock in a stable,
//! private directory not writable by untrusted users; replacing the lock file
//! can split cooperating processes across different locks. Updates use a
//! same-directory temporary file and sync it before replacement. Atomic store
//! replacement is supported only on Unix; other platforms fail closed before
//! touching files. An error after replacement (including a directory-sync error)
//! is ambiguous: the new file may already be committed, so callers must reopen
//! and inspect before retrying. This does not defend against malicious file
//! edits or rollback to an older valid copy.

use crate::identity_binding::{
    BindingPinSet, BindingScope, OutOfBandIdentityPin, VerifiedNoisePeerPin,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const FORMAT_VERSION: u32 = 1;
const MAX_STORE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONTACTS: usize = 4096;
const MAX_DEVICES_PER_CONTACT: usize = 128;
const IDENTITY_KEY_LEN: usize = yzchat_crypto::sizes::HYBRID_SIGN_PUBLIC;
const NOISE_KEY_LEN: usize = 32;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Durable trust store for explicitly enrolled contacts. `open` never creates
/// or resets a missing file; use `create` only for deliberate first-time setup.
pub struct DurableContactTrustStore {
    path: PathBuf,
}

/// A peer pin produced only after identity binding validation against a contact
/// record persisted by [`DurableContactTrustStore`]. Channel setup accepts this
/// type rather than an in-memory-only pin.
pub struct PersistedVerifiedNoisePeerPin {
    contact_id: String,
    verified: VerifiedNoisePeerPin,
}

impl PersistedVerifiedNoisePeerPin {
    /// Stable local contact identifier whose durable record authorized the key.
    pub fn contact_id(&self) -> &str {
        &self.contact_id
    }

    /// The pinned static Noise public key validated for this channel.
    pub fn noise_static_public_key(&self) -> &[u8; NOISE_KEY_LEN] {
        self.verified.noise_static_public_key()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    format_version: u32,
    contacts: Vec<ContactRecord>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContactRecord {
    contact_id: String,
    identity_key_hex: String,
    devices: Vec<DeviceRecord>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeviceRecord {
    context: String,
    device: String,
    noise_static_hex: String,
}

impl DurableContactTrustStore {
    /// Create and durably initialize a new empty store. Refuses to overwrite any
    /// existing path, including a corrupt store.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        ensure_supported_platform()?;
        let path = normalize_path(path.as_ref())?;
        let _lock = acquire_store_lock(&path)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => bail!("contact trust store already exists; refusing to replace it"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("checking contact trust store path"),
        }
        let store = TrustFile {
            format_version: FORMAT_VERSION,
            contacts: Vec::new(),
        };
        persist_store(&path, &store)?;
        Ok(Self { path })
    }

    /// Open an existing store. Missing, corrupt, or unknown-version stores are
    /// errors; this operation never initializes empty trust implicitly.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        ensure_supported_platform()?;
        let path = normalize_path(path.as_ref())?;
        let _lock = acquire_store_lock(&path)?;
        read_store(&path)?;
        Ok(Self { path })
    }

    /// Explicitly enroll a contact using a separately verified identity pin and
    /// a valid signed device binding. Existing identity or device keys can never
    /// be replaced through enrollment. New devices require this same explicit
    /// out-of-band identity verification again.
    pub fn enroll_verified_binding(
        &self,
        contact_id: &str,
        binding: &[u8],
        identity_pin: &OutOfBandIdentityPin,
        scope: &BindingScope,
    ) -> Result<PersistedVerifiedNoisePeerPin> {
        validate_contact_id(contact_id)?;
        let verified = BindingPinSet::default().verify_and_pin(binding, identity_pin, scope)?;
        let identity_hex = hex::encode(identity_pin.public_key_bytes());
        let noise_hex = hex::encode(verified.noise_static_public_key());
        let _lock = acquire_store_lock(&self.path)?;
        let mut store = read_store(&self.path)?;

        if let Some(other) = store.contacts.iter().find(|record| {
            record.identity_key_hex == identity_hex && record.contact_id != contact_id
        }) {
            bail!(
                "verified identity is already enrolled as another contact ({})",
                other.contact_id
            );
        }

        let mut changed = false;
        match store
            .contacts
            .iter_mut()
            .find(|record| record.contact_id == contact_id)
        {
            Some(contact) => {
                ensure!(
                    contact.identity_key_hex == identity_hex,
                    "contact identity replacement rejected; explicit revocation is not supported"
                );
                match contact.devices.iter().find(|device| {
                    device.context == scope.context() && device.device == scope.device()
                }) {
                    Some(device) => ensure!(
                        device.noise_static_hex == noise_hex,
                        "conflicting Noise static key for enrolled contact device"
                    ),
                    None => {
                        ensure!(
                            contact.devices.len() < MAX_DEVICES_PER_CONTACT,
                            "contact exceeds device limit"
                        );
                        contact.devices.push(DeviceRecord {
                            context: scope.context().to_owned(),
                            device: scope.device().to_owned(),
                            noise_static_hex: noise_hex,
                        });
                        contact
                            .devices
                            .sort_by(|a, b| (&a.context, &a.device).cmp(&(&b.context, &b.device)));
                        changed = true;
                    }
                }
            }
            None => {
                ensure!(
                    store.contacts.len() < MAX_CONTACTS,
                    "contact trust store is full"
                );
                store.contacts.push(ContactRecord {
                    contact_id: contact_id.to_owned(),
                    identity_key_hex: identity_hex,
                    devices: vec![DeviceRecord {
                        context: scope.context().to_owned(),
                        device: scope.device().to_owned(),
                        noise_static_hex: noise_hex,
                    }],
                });
                store
                    .contacts
                    .sort_by(|a, b| a.contact_id.cmp(&b.contact_id));
                changed = true;
            }
        }
        if changed {
            persist_store(&self.path, &store)?;
        }
        Ok(PersistedVerifiedNoisePeerPin {
            contact_id: contact_id.to_owned(),
            verified,
        })
    }

    /// Verify a fresh signed binding against the persisted contact identity and
    /// exact per-device Noise key. It does not enroll or rotate any key.
    pub fn verify_binding(
        &self,
        contact_id: &str,
        binding: &[u8],
        expected_scope: &BindingScope,
    ) -> Result<PersistedVerifiedNoisePeerPin> {
        validate_contact_id(contact_id)?;
        let _lock = acquire_store_lock(&self.path)?;
        let store = read_store(&self.path)?;
        let contact = store
            .contacts
            .iter()
            .find(|record| record.contact_id == contact_id)
            .context("contact is not enrolled")?;
        let identity_bytes = decode_hex_exact(&contact.identity_key_hex, IDENTITY_KEY_LEN)?;
        let identity_pin = OutOfBandIdentityPin::from_verified_contact_key(&identity_bytes)?;
        let verified =
            BindingPinSet::default().verify_and_pin(binding, &identity_pin, expected_scope)?;
        let device = contact
            .devices
            .iter()
            .find(|record| {
                record.context == expected_scope.context()
                    && record.device == expected_scope.device()
            })
            .context("contact device is not enrolled")?;
        let persisted_noise = decode_hex_exact(&device.noise_static_hex, NOISE_KEY_LEN)?;
        ensure!(
            persisted_noise == verified.noise_static_public_key(),
            "binding Noise key differs from persisted device trust"
        );
        Ok(PersistedVerifiedNoisePeerPin {
            contact_id: contact_id.to_owned(),
            verified,
        })
    }
}

fn normalize_path(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .context("contact trust store path must name a file")?;
    let name_text = name.to_string_lossy();
    ensure!(
        !(name_text.starts_with('.') && name_text.ends_with(".yzchat-lock")),
        "contact trust store filename is in the reserved lock namespace"
    );
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .context("contact trust store parent directory must exist")?;
    Ok(parent.join(name))
}

#[cfg(unix)]
fn ensure_supported_platform() -> Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn ensure_supported_platform() -> Result<()> {
    bail!("durable contact trust storage is supported only on Unix platforms")
}

fn acquire_store_lock(path: &Path) -> Result<File> {
    let parent = path
        .parent()
        .context("contact trust store has no parent directory")?;
    let name = path
        .file_name()
        .context("contact trust store path must name a file")?;
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(name);
    lock_name.push(".yzchat-lock");
    let lock_path = parent.join(lock_name);

    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&lock_path)
        .context("opening contact trust OS lock file")?;
    ensure!(
        file.metadata()
            .context("reading contact trust lock metadata")?
            .file_type()
            .is_file(),
        "contact trust lock path must be a regular file"
    );
    file.lock()
        .context("locking contact trust store across processes")?;
    Ok(file)
}

fn read_store(path: &Path) -> Result<TrustFile> {
    let metadata =
        fs::symlink_metadata(path).context("contact trust store is missing or unreadable")?;
    ensure!(
        metadata.file_type().is_file(),
        "contact trust store must be a regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.nlink() == 1,
            "contact trust store must not have hard links"
        );
    }
    ensure!(
        metadata.len() <= MAX_STORE_BYTES,
        "contact trust store exceeds size limit"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)
        .context("opening contact trust store")?
        .take(MAX_STORE_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("reading contact trust store")?;
    ensure!(
        bytes.len() as u64 <= MAX_STORE_BYTES,
        "contact trust store exceeds size limit"
    );
    let store: TrustFile = serde_json::from_slice(&bytes).context("parsing contact trust store")?;
    validate_store(&store)?;
    Ok(store)
}

fn validate_store(store: &TrustFile) -> Result<()> {
    ensure!(
        store.format_version == FORMAT_VERSION,
        "unknown contact trust store schema version"
    );
    ensure!(
        store.contacts.len() <= MAX_CONTACTS,
        "contact trust store exceeds contact limit"
    );
    let mut previous_contact: Option<&str> = None;
    for contact in &store.contacts {
        validate_contact_id(&contact.contact_id)?;
        if let Some(previous) = previous_contact {
            ensure!(
                previous < contact.contact_id.as_str(),
                "duplicate or noncanonical contact ordering"
            );
        }
        previous_contact = Some(&contact.contact_id);
        let identity = decode_hex_exact(&contact.identity_key_hex, IDENTITY_KEY_LEN)?;
        OutOfBandIdentityPin::from_verified_contact_key(&identity)
            .context("invalid persisted contact identity key")?;
        ensure!(
            !contact.devices.is_empty(),
            "persisted contact has no devices"
        );
        ensure!(
            contact.devices.len() <= MAX_DEVICES_PER_CONTACT,
            "contact exceeds device limit"
        );
        let mut previous_device: Option<(&str, &str)> = None;
        for device in &contact.devices {
            let _validated_scope = BindingScope::new(&device.context, &device.device)
                .context("invalid persisted contact device scope")?;
            let pair = (device.context.as_str(), device.device.as_str());
            if let Some(previous) = previous_device {
                ensure!(previous < pair, "duplicate or noncanonical device ordering");
            }
            previous_device = Some(pair);
            let key = decode_hex_exact(&device.noise_static_hex, NOISE_KEY_LEN)?;
            ensure!(
                key.iter().any(|byte| *byte != 0),
                "invalid persisted all-zero Noise key"
            );
        }
    }
    for (index, contact) in store.contacts.iter().enumerate() {
        ensure!(
            !store.contacts[..index]
                .iter()
                .any(|prior| prior.identity_key_hex == contact.identity_key_hex),
            "persisted identity is assigned to multiple contacts"
        );
    }
    Ok(())
}

fn decode_hex_exact(encoded: &str, length: usize) -> Result<Vec<u8>> {
    ensure!(
        encoded.len() == length * 2,
        "persisted key has a noncanonical length"
    );
    let bytes = hex::decode(encoded).context("persisted key is not valid hex")?;
    ensure!(
        hex::encode(&bytes) == encoded,
        "persisted key hex is not canonical"
    );
    Ok(bytes)
}

fn validate_contact_id(contact_id: &str) -> Result<()> {
    ensure!(
        !contact_id.is_empty() && contact_id.len() <= 128,
        "contact ID length is invalid"
    );
    ensure!(
        contact_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte)),
        "contact ID must use canonical ASCII"
    );
    Ok(())
}

fn persist_store(path: &Path, store: &TrustFile) -> Result<()> {
    let bytes = serde_json::to_vec(store).context("serializing contact trust store")?;
    ensure!(
        bytes.len() as u64 <= MAX_STORE_BYTES,
        "contact trust store exceeds size limit"
    );
    let parent = path
        .parent()
        .context("contact trust store has no parent directory")?;
    loop {
        let suffix = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".yzchat-trust-{}-{suffix}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(mut file) => {
                let write_result = (|| -> Result<()> {
                    file.write_all(&bytes)
                        .context("writing contact trust temporary file")?;
                    file.sync_all()
                        .context("syncing contact trust temporary file")?;
                    drop(file);
                    replace_store_file(&candidate, path)?;
                    sync_parent_directory(parent)?;
                    Ok(())
                })();
                if write_result.is_err() {
                    let _ = fs::remove_file(&candidate);
                }
                write_result?;
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("creating contact trust temporary file"),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn replace_store_file(temp: &Path, path: &Path) -> Result<()> {
    fs::rename(temp, path).context("atomically replacing contact trust store")
}

#[cfg(not(unix))]
fn replace_store_file(temp: &Path, path: &Path) -> Result<()> {
    let _ = (temp, path);
    bail!("atomic contact trust store replacement is supported only on Unix")
}

#[cfg(unix)]
fn sync_parent_directory(parent: &Path) -> Result<()> {
    File::open(parent)
        .context("opening contact trust directory")?
        .sync_all()
        .context("syncing contact trust directory")
}

#[cfg(not(unix))]
fn sync_parent_directory(_parent: &Path) -> Result<()> {
    bail!("durable contact trust storage is supported only on Unix platforms")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_binding::{issue_binding, NOISE_IK_CONTEXT};
    use std::{
        fs,
        process::{Child, Command},
        sync::{Arc, Barrier},
        thread,
    };
    use yzchat_crypto::HybridSign;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "yzchat-contact-trust-{}-{}",
                std::process::id(),
                TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn store_path(&self) -> PathBuf {
            self.0.join("trust.json")
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scope(device: &str) -> BindingScope {
        BindingScope::new(NOISE_IK_CONTEXT, device).unwrap()
    }
    fn noise(seed: u8) -> [u8; 32] {
        [seed; 32]
    }
    fn pin(identity: &yzchat_crypto::HybridSignKeypair) -> OutOfBandIdentityPin {
        OutOfBandIdentityPin::from_verified_contact_key(&identity.verify_key_bytes()).unwrap()
    }
    fn binding(
        identity: &yzchat_crypto::HybridSignKeypair,
        device: &str,
        key: &[u8; 32],
    ) -> Vec<u8> {
        issue_binding(identity, &scope(device), key).unwrap()
    }

    fn spawn_test_child(test_name: &str, envs: &[(&str, &str)]) -> Child {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", test_name, "--nocapture"]);
        for (key, value) in envs {
            command.env(key, value);
        }
        command.spawn().unwrap()
    }

    #[test]
    fn subprocess_worker_enroll() {
        let (Ok(path), Ok(contact_id)) = (
            std::env::var("YZCHAT_TRUST_WORKER_PATH"),
            std::env::var("YZCHAT_TRUST_WORKER_CONTACT"),
        ) else {
            return;
        };
        let identity = HybridSign::generate().unwrap();
        let device = format!("device:{contact_id}");
        let proof = binding(&identity, &device, &noise(41));
        DurableContactTrustStore::open(path)
            .unwrap()
            .enroll_verified_binding(&contact_id, &proof, &pin(&identity), &scope(&device))
            .unwrap();
    }

    #[test]
    fn subprocess_worker_create() {
        let Ok(path) = std::env::var("YZCHAT_TRUST_CREATE_PATH") else {
            return;
        };
        if DurableContactTrustStore::create(&path).is_err() {
            // In a genuine create race, the loser must observe the completed
            // valid store rather than a missing or partially-written file.
            DurableContactTrustStore::open(path).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn created_store_and_lock_files_are_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestDir::new();
        let path = dir.store_path();
        let _store = DurableContactTrustStore::create(&path).unwrap();
        let lock_path = path.with_file_name(".trust.json.yzchat-lock".to_string());
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(lock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_hardlinked_store_files() {
        let dir = TestDir::new();
        let path = dir.store_path();
        let _store = DurableContactTrustStore::create(&path).unwrap();
        let alias = dir.0.join("trust-alias.json");
        fs::hard_link(&path, &alias).unwrap();

        let error = DurableContactTrustStore::open(&path).err().unwrap();
        assert!(error.to_string().contains("must not have hard links"));
        assert!(alias.exists());
    }

    #[test]
    fn rejects_reserved_lock_namespace_filenames() {
        let dir = TestDir::new();
        let path = dir.0.join(".trust.json.yzchat-lock");

        let error = DurableContactTrustStore::create(path).err().unwrap();
        assert!(error.to_string().contains("reserved lock namespace"));
    }

    #[test]
    fn separate_process_enrollments_do_not_lose_updates() {
        let dir = TestDir::new();
        let path = dir.store_path();
        DurableContactTrustStore::create(&path).unwrap();
        let path_string = path.to_str().unwrap();
        let mut children = Vec::new();
        for index in 0..6 {
            let contact_id = format!("process-{index}");
            children.push(spawn_test_child(
                "contact_trust::tests::subprocess_worker_enroll",
                &[
                    ("YZCHAT_TRUST_WORKER_PATH", path_string),
                    ("YZCHAT_TRUST_WORKER_CONTACT", &contact_id),
                ],
            ));
        }
        for child in children {
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "enroll worker failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let store = DurableContactTrustStore::open(&path).unwrap();
        let _held_lock = acquire_store_lock(&path).unwrap();
        assert_eq!(read_store(&path).unwrap().contacts.len(), 6);
        drop(store);
    }

    #[test]
    fn separate_process_create_race_leaves_one_valid_store() {
        let dir = TestDir::new();
        let path = dir.store_path();
        let path_string = path.to_str().unwrap();
        let mut children = Vec::new();
        for _ in 0..6 {
            children.push(spawn_test_child(
                "contact_trust::tests::subprocess_worker_create",
                &[("YZCHAT_TRUST_CREATE_PATH", path_string)],
            ));
        }
        for child in children {
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "create worker failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let _store = DurableContactTrustStore::open(&path).unwrap();
        assert_eq!(read_store(&path).unwrap().contacts.len(), 0);
    }

    #[test]
    fn enrollment_survives_restart_and_channel_pin_requires_durable_record() {
        let dir = TestDir::new();
        let store = DurableContactTrustStore::create(dir.store_path()).unwrap();
        let identity = HybridSign::generate().unwrap();
        let binding = binding(&identity, "device:phone", &noise(4));
        let enrolled = store
            .enroll_verified_binding("alice", &binding, &pin(&identity), &scope("device:phone"))
            .unwrap();
        assert_eq!(enrolled.contact_id(), "alice");
        drop(store);
        let reopened = DurableContactTrustStore::open(dir.store_path()).unwrap();
        let verified = reopened
            .verify_binding("alice", &binding, &scope("device:phone"))
            .unwrap();
        assert_eq!(verified.noise_static_public_key(), &noise(4));
        assert!(DurableContactTrustStore::open(dir.0.join("missing.json")).is_err());
    }

    #[test]
    fn rejects_wrong_identity_tampered_binding_and_contact_replacement() {
        let dir = TestDir::new();
        let store = DurableContactTrustStore::create(dir.store_path()).unwrap();
        let identity = HybridSign::generate().unwrap();
        let original_binding = binding(&identity, "device:phone", &noise(5));
        store
            .enroll_verified_binding(
                "alice",
                &original_binding,
                &pin(&identity),
                &scope("device:phone"),
            )
            .unwrap();
        let wrong = HybridSign::generate().unwrap();
        assert!(store
            .enroll_verified_binding(
                "alice",
                &original_binding,
                &pin(&wrong),
                &scope("device:phone"),
            )
            .is_err());
        assert!(store
            .verify_binding("alice", &original_binding, &scope("device:other"))
            .is_err());
        let mut tampered = original_binding.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(store
            .verify_binding("alice", &tampered, &scope("device:phone"))
            .is_err());
        let replacement = binding(&wrong, "device:phone", &noise(5));
        assert!(store
            .enroll_verified_binding("alice", &replacement, &pin(&wrong), &scope("device:phone"),)
            .is_err());
        assert!(store
            .verify_binding("alice", &original_binding, &scope("device:phone"))
            .is_ok());
    }

    #[test]
    fn rejects_device_key_replacement_even_after_reopen() {
        let dir = TestDir::new();
        let store = DurableContactTrustStore::create(dir.store_path()).unwrap();
        let identity = HybridSign::generate().unwrap();
        let first = binding(&identity, "device:phone", &noise(6));
        let replacement = binding(&identity, "device:phone", &noise(7));
        store
            .enroll_verified_binding("alice", &first, &pin(&identity), &scope("device:phone"))
            .unwrap();
        drop(store);
        let reopened = DurableContactTrustStore::open(dir.store_path()).unwrap();
        assert!(reopened
            .enroll_verified_binding(
                "alice",
                &replacement,
                &pin(&identity),
                &scope("device:phone"),
            )
            .is_err());
        assert!(reopened
            .verify_binding("alice", &first, &scope("device:phone"))
            .is_ok());
    }

    #[test]
    fn refuses_missing_corrupt_unknown_schema_and_overwrite() {
        let dir = TestDir::new();
        assert!(DurableContactTrustStore::open(dir.store_path()).is_err());
        let store = DurableContactTrustStore::create(dir.store_path()).unwrap();
        assert!(DurableContactTrustStore::create(dir.store_path()).is_err());
        drop(store);
        fs::write(dir.store_path(), b"{not-json").unwrap();
        assert!(DurableContactTrustStore::open(dir.store_path()).is_err());
        fs::write(dir.store_path(), br#"{"format_version":99,"contacts":[]}"#).unwrap();
        assert!(DurableContactTrustStore::open(dir.store_path()).is_err());
        fs::write(
            dir.store_path(),
            br#"{"format_version":1,"contacts":[],"unexpected":true}"#,
        )
        .unwrap();
        assert!(DurableContactTrustStore::open(dir.store_path()).is_err());
    }

    #[test]
    fn concurrent_store_handles_serialize_without_lost_contact_updates() {
        let dir = TestDir::new();
        let path = dir.store_path();
        let first_store = DurableContactTrustStore::create(&path).unwrap();
        let second_store = DurableContactTrustStore::open(&path).unwrap();
        let first_identity = HybridSign::generate().unwrap();
        let second_identity = HybridSign::generate().unwrap();
        let first_binding = binding(&first_identity, "device:a", &noise(8));
        let first_pin = pin(&first_identity);
        let second_binding = binding(&second_identity, "device:b", &noise(9));
        let second_pin = pin(&second_identity);
        let barrier = Arc::new(Barrier::new(3));
        let barrier_a = barrier.clone();
        let a = thread::spawn(move || {
            barrier_a.wait();
            first_store
                .enroll_verified_binding("alice", &first_binding, &first_pin, &scope("device:a"))
                .unwrap();
        });
        let barrier_b = barrier.clone();
        let b = thread::spawn(move || {
            barrier_b.wait();
            second_store
                .enroll_verified_binding("bob", &second_binding, &second_pin, &scope("device:b"))
                .unwrap();
        });
        barrier.wait();
        a.join().unwrap();
        b.join().unwrap();
        let reopened = DurableContactTrustStore::open(path).unwrap();
        assert!(reopened
            .verify_binding(
                "alice",
                &binding(&first_identity, "device:a", &noise(8)),
                &scope("device:a")
            )
            .is_ok());
        assert!(reopened
            .verify_binding(
                "bob",
                &binding(&second_identity, "device:b", &noise(9)),
                &scope("device:b")
            )
            .is_ok());
    }

    #[test]
    fn rejects_alias_identity_and_invalid_contact_ids() {
        let dir = TestDir::new();
        let store = DurableContactTrustStore::create(dir.store_path()).unwrap();
        let identity = HybridSign::generate().unwrap();
        let proof = binding(&identity, "device:phone", &noise(10));
        assert!(store
            .enroll_verified_binding("bad/id", &proof, &pin(&identity), &scope("device:phone"))
            .is_err());
        store
            .enroll_verified_binding("alice", &proof, &pin(&identity), &scope("device:phone"))
            .unwrap();
        assert!(store
            .enroll_verified_binding("alias", &proof, &pin(&identity), &scope("device:phone"))
            .is_err());
    }
}
