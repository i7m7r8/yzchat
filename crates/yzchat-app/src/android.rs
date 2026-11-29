//! Android entry point and platform support for the yzchat Slint app.
//!
//! Wiring (done by the coordinator, not here): add `mod android;` to
//! `main.rs` (no `cfg` on the declaration: this module gates its
//! Android-only items itself, and its host-visible helpers and tests
//! compile and run on desktop too), and add the cdylib library target
//! to `crates/yzchat-app/Cargo.toml`
//! (`[lib] crate-type = ["cdylib"]`, name `yzchat`, so the produced
//! library is `libyzchat.so` and matches `android.app.lib_name` in
//! `android/AndroidManifest.xml`). Once that is in place, `android_main`
//! below is the activity entry point and the app that runs is the real
//! yzchat app: `android_main` prepares the Android environment and then
//! calls the crate's `main`, which starts the store, identity, P2P node
//! and the Slint UI from `ui/app.slint` exactly as on desktop.
//!
//! What this module does, in order:
//! 1. Resolves the data directory to the app's private internal data
//!    directory (`AndroidApp::internal_data_path`) and publishes it as
//!    `YZCHAT_DATA_DIR`, which `main.rs` reads first when resolving its
//!    data directory. Nothing is stored on shared storage.
//! 2. Initialises the Slint Android backend
//!    (`slint::android::init`, `backend-android-activity-06` feature)
//!    before any Slint call. A second call (the activity can be
//!    re-created, see below) is tolerated: an already-installed
//!    backend is logged, not fatal.
//! 3. Requests the runtime permissions the app needs (camera,
//!    microphone, notifications, media) through the Java activity.
//!    `android_main` runs on android-activity's dedicated main-loop
//!    thread, not the Java UI thread, so the actual
//!    `requestPermissions` call is posted to the Java main thread with
//!    `AndroidApp::run_on_java_main_thread`; the grant check itself
//!    (`checkSelfPermission`) is a plain binder call and runs on any
//!    thread. The permission dialog is asynchronous and its result is
//!    delivered to the activity's `onRequestPermissionsResult`, which
//!    NativeActivity does not forward to Rust, so callers must re-check
//!    with `granted_runtime_permissions` when a call starts or media is
//!    picked. `request_runtime_permissions` returns the permissions it
//!    asked for, so the app knows what is still undecided.
//! 4. Reads files shipped in the APK (`assets/`, e.g. the sticker and
//!    GIF packs) through the NDK `AssetManager` (`read_asset`). The
//!    desktop code paths that read those files from the crate directory
//!    cannot work on a device, so the app layer uses this helper on
//!    Android.
//!
//! Store key and the OS keychain: the app's store key handling lives in
//! `main.rs` (`obtain_store_key`). It tries, in order, a local
//! `store-key.bin` file, the OS keychain, and a passphrase-derived key.
//! keyring 4.2 does declare an Android backend
//! (`android-native-keyring-store`, backed by the Android Keystore), but
//! it has never been exercised by this app on a device, so the app must
//! not depend on it. The path this module guarantees is the encrypted
//! file fallback the app already implements: when the keychain call
//! fails, `obtain_store_key` writes a fresh random 32-byte key to
//! `store-key.bin` with owner-only (0600) permissions and logs a clear
//! warning. On Android that file lives in the app-private internal data
//! directory resolved in step 1, never on shared storage; see
//! `store_key_fallback_path`. The store itself, the identity file and
//! backups stay ChaCha20-Poly1305 encrypted under keys derived from
//! that store key, exactly as on desktop.
//!
//! Lifecycle note: android-activity can call `android_main` more than
//! once over a process lifetime (the activity is destroyed and
//! re-created, e.g. on configuration changes the manifest does not
//! list in `android:configChanges`). The manifest lists the changes the
//! app handles itself, which avoids re-creation in practice, and the
//! Slint backend install tolerates a second call. A second full run of
//! the app body is a lifecycle hazard the app layer must guard when the
//! entry point is refactored into a shared `run_app()` function; this
//! module does not pretend to solve it.

use std::path::{Path, PathBuf};

/// Android package name, matching `android/AndroidManifest.xml`.
pub const PACKAGE_NAME: &str = "org.yzchat";
/// Minimum Android API level (Android 8.0).
pub const MIN_SDK_VERSION: i32 = 26;
/// Target Android API level, matching `android/AndroidManifest.xml`.
pub const TARGET_SDK_VERSION: i32 = 34;
/// Request code passed to `Activity.requestPermissions`, so the result
/// can be told apart from other requests.
pub const PERMISSION_REQUEST_CODE: i32 = 0x797a;
/// Every permission declared in `android/AndroidManifest.xml`.
pub const MANIFEST_PERMISSIONS: &[&str] = &[
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_EXTERNAL_STORAGE",
];
/// Runtime ("dangerous") permissions: declared in the manifest, but
/// Android only grants them after the user accepts a system dialog.
/// These are the permissions the app requests at startup; a denied one
/// disables only the feature that needs it (calls, notifications,
/// picking existing media), never messaging itself.
pub const RUNTIME_PERMISSIONS: &[&str] = &[
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
];
/// Permissions granted at install time; the app can rely on them from
/// first launch.
pub const INSTALL_TIME_PERMISSIONS: &[&str] = &[
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.FOREGROUND_SERVICE",
];
/// File name of the encrypted-file fallback for the store key, as used
/// by `obtain_store_key` in `main.rs`.
pub const STORE_KEY_FILE_NAME: &str = "store-key.bin";

/// Path of the encrypted-file fallback for the store key inside the
/// given data directory. On Android the data directory is the
/// app-private internal data directory, so this file is never on
/// shared storage.
#[must_use]
pub fn store_key_fallback_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STORE_KEY_FILE_NAME)
}

/// The Android data directory: the app's private internal data
/// directory itself, with no extra subdirectory. `dirs::data_dir`
/// cannot be relied on under Android, so `android_main` publishes
/// this path as `YZCHAT_DATA_DIR` and the shared `resolve_data_dir`
/// in `main.rs` picks it up. Returns `None` when the activity reports
/// no internal data path, in which case the caller leaves the
/// environment unset and the desktop fallback applies.
#[must_use]
pub fn android_data_dir(internal_data_path: Option<&Path>) -> Option<PathBuf> {
    internal_data_path.map(Path::to_path_buf)
}

/// Resolve the Android data directory from the activity.
#[cfg(target_os = "android")]
#[must_use]
pub fn resolve_android_data_dir(app: &slint::android::AndroidApp) -> Option<PathBuf> {
    android_data_dir(app.internal_data_path().as_deref())
}

/// Read a file shipped in the APK under `assets/` (for example
/// `"stickers/rocket.png"`), through the NDK `AssetManager`. Returns
/// `None` when the asset does not exist or cannot be read.
#[cfg(target_os = "android")]
#[must_use]
pub fn read_asset(app: &slint::android::AndroidApp, relative_path: &str) -> Option<Vec<u8>> {
    let path = std::ffi::CString::new(relative_path).ok()?;
    let manager = app.asset_manager();
    let mut asset = manager.open(&path)?;
    asset.buffer().ok().map(<[u8]>::to_vec)
}

/// The `AndroidApp` of the running activity, published by
/// `android_main` so code that runs after startup — for example the
/// sticker/GIF pickers, which run from the Slint UI thread, not from
/// `android_main` — can read APK assets. `AndroidApp` is `Send` +
/// `Sync` (reference-counted activity handle), so a process-wide
/// `OnceLock` is safe.
#[cfg(target_os = "android")]
static ANDROID_APP: std::sync::OnceLock<slint::android::AndroidApp> = std::sync::OnceLock::new();

/// Publish the activity's `AndroidApp` for later asset reads.
/// Called once from `android_main`; later calls are ignored.
#[cfg(target_os = "android")]
pub fn set_android_app(app: slint::android::AndroidApp) {
    let _ = ANDROID_APP.set(app);
}

/// The published `AndroidApp`, if `android_main` has run.
#[cfg(target_os = "android")]
#[must_use]
pub fn android_app() -> Option<slint::android::AndroidApp> {
    ANDROID_APP.get().cloned()
}

/// List the file names in an APK `assets/` directory (for example
/// `"stickers"`), sorted. Returns `None` when the activity has not
/// been published yet or the directory cannot be opened — callers
/// fall back to the on-disk listing, which reports nothing on a
/// device instead of failing.
#[cfg(target_os = "android")]
#[must_use]
pub fn list_asset_dir(dir: &str) -> Option<Vec<String>> {
    let app = android_app()?;
    let path = std::ffi::CString::new(dir).ok()?;
    let manager = app.asset_manager();
    let asset_dir = manager.open_dir(&path)?;
    let mut names: Vec<String> = asset_dir
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    names.sort();
    Some(names)
}

/// Read a file shipped in the APK under `assets/` through the
/// published `AndroidApp` (the per-call form is [`read_asset`]).
/// Returns `None` when the activity has not been published yet or
/// the asset cannot be read.
#[cfg(target_os = "android")]
#[must_use]
pub fn read_asset_bytes(relative_path: &str) -> Option<Vec<u8>> {
    let app = android_app()?;
    read_asset(&app, relative_path)
}

/// `PackageManager.PERMISSION_GRANTED`, the value
/// `Activity.checkSelfPermission` returns for a granted permission.
#[cfg(target_os = "android")]
const PERMISSION_GRANTED: i32 = 0;

/// The subset of [`RUNTIME_PERMISSIONS`] the user has already granted,
/// checked synchronously through `Activity.checkSelfPermission` over
/// JNI. This is a plain binder call, so it runs on any thread.
#[cfg(target_os = "android")]
#[must_use]
pub fn granted_runtime_permissions(app: &slint::android::AndroidApp) -> Vec<&'static str> {
    let Some(vm) = java_vm(app) else {
        return Vec::new();
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    RUNTIME_PERMISSIONS
        .iter()
        .copied()
        .filter(|permission| permission_granted(&vm, activity_raw, permission))
        .collect()
}

/// Request every not-yet-granted runtime permission.
///
/// The grant check runs here, on the calling thread; the actual
/// `Activity.requestPermissions` call must run on the Java UI thread,
/// so it is posted there with `run_on_java_main_thread`. Returns the
/// permissions that were missing (and therefore requested). The
/// dialog's result is asynchronous and is not forwarded to Rust, so
/// the returned list means "asked, outcome still pending", not
/// "granted": callers re-check with `granted_runtime_permissions`
/// before starting a call or picking media. Returns an empty list
/// when everything is already granted.
#[cfg(target_os = "android")]
#[must_use]
pub fn request_runtime_permissions(app: &slint::android::AndroidApp) -> Vec<&'static str> {
    let granted = granted_runtime_permissions(app);
    let missing: Vec<&'static str> = RUNTIME_PERMISSIONS
        .iter()
        .copied()
        .filter(|permission| !granted.contains(permission))
        .collect();
    if missing.is_empty() {
        return missing;
    }
    let vm = java_vm(app);
    // The closure runs on the Java UI thread, so it must only capture
    // `Send` values. A raw activity pointer is not `Send`; capture a
    // clone of the `AndroidApp` instead and read the pointer back on
    // the UI thread. The clone keeps the activity alive until the
    // request has run.
    let app_for_request = app.clone();
    let request = missing.clone();
    app.run_on_java_main_thread(Box::new(move || {
        let Some(vm) = vm else {
            eprintln!("yzchat: no JavaVM, cannot request Android permissions");
            return;
        };
        let activity_raw = app_for_request.activity_as_ptr() as jni::sys::jobject;
        request_permissions_on_ui_thread(&vm, activity_raw, &request);
    }));
    missing
}

/// Wrap the activity's `JavaVM` pointer as a `jni::JavaVM`. The
/// pointer comes from android-activity and is valid while the
/// `AndroidApp` is alive; `JavaVM::from_raw` keeps a process-wide
/// singleton, so repeated calls return the same VM.
#[cfg(target_os = "android")]
fn java_vm(app: &slint::android::AndroidApp) -> Option<jni::JavaVM> {
    let ptr = app.vm_as_ptr().cast::<jni::sys::JavaVM>();
    if ptr.is_null() {
        return None;
    }
    // Safety: the pointer is the live JavaVM handed out by
    // android-activity for this activity, and it is non-null (checked
    // above). The VM outlives this call.
    Some(unsafe { jni::JavaVM::from_raw(ptr) })
}

/// Check one permission with `Activity.checkSelfPermission`.
///
/// # Safety
///
/// `activity_raw` must be the activity's JNI object reference from
/// `AndroidApp::activity_as_ptr`, valid on the calling thread for the
/// duration of the call. The reference is borrowed, never owned or
/// deleted here.
#[cfg(target_os = "android")]
fn permission_granted(vm: &jni::JavaVM, activity_raw: jni::sys::jobject, permission: &str) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: `activity_raw` is the live activity reference, and
        // the wrapper is a non-owning borrow tied to this JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let name = env.new_string(permission)?;
        let result = env.call_method(
            &activity,
            jni::jni_str!("checkSelfPermission"),
            jni::jni_sig!("(Ljava/lang/String;)I"),
            &[jni::objects::JValue::Object(name.as_ref())],
        )?;
        Ok(result.i()? == PERMISSION_GRANTED)
    });
    outcome.unwrap_or(false)
}

/// Call `Activity.requestPermissions` for the given permissions. This
/// must run on the Java UI thread: it shows the system permission
/// dialog. Errors are logged; the app keeps working with the
/// permissions it already has.
///
/// # Safety
///
/// `activity_raw` must be the activity's JNI object reference from
/// `AndroidApp::activity_as_ptr`, valid on the calling thread for the
/// duration of the call. The reference is borrowed, never owned or
/// deleted here.
#[cfg(target_os = "android")]
fn request_permissions_on_ui_thread(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    permissions: &[&str],
) {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference, and
        // the wrapper is a non-owning borrow tied to this JNI frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let string_class = env.find_class(jni::jni_str!("java/lang/String"))?;
        // Create the initial element first: `Env` cannot be borrowed
        // mutably twice, so it cannot be built inline as an argument
        // to `new_object_array`.
        let empty = env.new_string("")?;
        let names = env.new_object_array(
            i32::try_from(permissions.len()).unwrap_or(0),
            &string_class,
            empty,
        )?;
        for (index, permission) in permissions.iter().enumerate() {
            let name = env.new_string(permission)?;
            names.set_element(env, index, &name)?;
        }
        env.call_method(
            &activity,
            jni::jni_str!("requestPermissions"),
            jni::jni_sig!("([Ljava/lang/String;I)V"),
            &[
                jni::objects::JValue::Object(names.as_ref()),
                jni::objects::JValue::Int(PERMISSION_REQUEST_CODE),
            ],
        )?
        .v()?;
        Ok(())
    });
    if let Err(error) = outcome {
        eprintln!("yzchat: requesting Android permissions failed: {error}");
    }
}

/// Android activity entry point.
///
/// Prepares the Android environment (data directory, Slint backend,
/// runtime permissions) and then runs the real yzchat app through the
/// crate's `main`, which starts the store, identity, P2P node and the
/// Slint UI from `ui/app.slint`. There is no separate Android app: the
/// APK contains this same app.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub fn android_main(app: slint::android::AndroidApp) {
    // Publish the activity handle first: asset reads (sticker/GIF
    // pickers) run after startup, from the UI thread.
    set_android_app(app.clone());
    match resolve_android_data_dir(&app) {
        Some(data_dir) => {
            std::env::set_var("YZCHAT_DATA_DIR", &data_dir);
            eprintln!("yzchat: Android data directory {}", data_dir.display());
        }
        None => {
            eprintln!(
                "yzchat: activity reported no internal data directory; \
                 falling back to the shared data directory resolution"
            );
        }
    }
    // The Slint backend must be installed before any Slint call. A
    // second entry (activity re-created) finds the backend already
    // installed; that is logged and tolerated, not fatal.
    if let Err(error) = slint::android::init(app.clone()) {
        eprintln!("yzchat: Slint Android backend already installed ({error}); continuing");
    }
    let missing = request_runtime_permissions(&app);
    if !missing.is_empty() {
        eprintln!(
            "yzchat: requested Android runtime permissions: {}",
            missing.join(", ")
        );
    }
    if let Err(error) = crate::main() {
        eprintln!("yzchat: app exited with error: {error:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_permissions_are_all_declared_in_the_manifest() {
        for permission in RUNTIME_PERMISSIONS {
            assert!(
                MANIFEST_PERMISSIONS.contains(permission),
                "{permission} is requested at runtime but not declared in the manifest list"
            );
        }
    }

    #[test]
    fn install_time_permissions_are_all_declared_in_the_manifest() {
        for permission in INSTALL_TIME_PERMISSIONS {
            assert!(
                MANIFEST_PERMISSIONS.contains(permission),
                "{permission} is relied on at install time but not declared in the manifest list"
            );
        }
    }

    #[test]
    fn manifest_permissions_have_no_duplicates() {
        let mut seen = std::collections::HashSet::new();
        for permission in MANIFEST_PERMISSIONS {
            assert!(seen.insert(permission), "duplicate permission {permission}");
        }
    }

    #[test]
    fn android_data_dir_is_the_internal_path_itself() {
        let internal = Path::new("/data/user/0/org.yzchat/files");
        assert_eq!(
            android_data_dir(Some(internal)),
            Some(PathBuf::from("/data/user/0/org.yzchat/files"))
        );
        assert_eq!(android_data_dir(None), None);
    }

    #[test]
    fn store_key_fallback_lives_in_the_data_dir() {
        let data_dir = Path::new("/data/user/0/org.yzchat/files");
        assert_eq!(
            store_key_fallback_path(data_dir),
            PathBuf::from("/data/user/0/org.yzchat/files/store-key.bin")
        );
    }

    #[test]
    fn sdk_levels_match_the_manifest() {
        assert_eq!(MIN_SDK_VERSION, 26);
        assert_eq!(TARGET_SDK_VERSION, 34);
        assert_eq!(PACKAGE_NAME, "org.yzchat");
    }
}
