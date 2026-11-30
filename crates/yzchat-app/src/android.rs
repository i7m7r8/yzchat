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
//!    `requestPermissions` call is posted to the Java main thread
//!    with `AndroidApp::run_on_java_main_thread`; the grant check itself
//!    (`checkSelfPermission`) is a plain binder call and runs on any
//!    thread. The permission dialog is asynchronous and its result is
//!    delivered to the activity's `onRequestPermissionsResult`, which
//!    NativeActivity does not forward to Rust, so callers must re-check
//!    with `granted_runtime_permissions` when a call starts or media is
//!    picked — `call_permissions_granted` is the call-site check.
//!    `request_runtime_permissions` returns the permissions it
//!    asked for, so the app knows what is still undecided. The
//!    legacy `READ_EXTERNAL_STORAGE` permission is only requested
//!    on API 32 and below (see `runtime_permissions_for_sdk`).
//! 4. Reads files shipped in the APK (`assets/`, e.g. the sticker and
//!    GIF packs) through the NDK `AssetManager` (`read_asset`). The
//!    desktop code paths that read those files from the crate directory
//!    cannot work on a device, so the app layer uses this helper on
//!    Android.
//! 5. Platform services the call flow needs, all over JNI from Rust
//!    (no Kotlin/Gradle layer): the system clipboard
//!    (`copy_text_to_clipboard`, for the invite link), the Wi-Fi
//!    multicast lock mDNS needs (`acquire_multicast_lock` /
//!    `release_multicast_lock`), the foreground call service
//!    (`start_call_service` / `stop_call_service`, backed by the
//!    Java `org.yzchat.CallService` declared in the manifest), and
//!    the MediaProjection screen-share bridge
//!    (`start_android_screen_capture` /
//!    `stop_android_screen_capture`, backed by the Java
//!    `org.yzchat.ScreenCaptureActivity`). The JNI helpers that do
//!    the work take a `&JavaVM` and an activity pointer, so they can
//!    be type-checked for the Android target without an activity
//!    (see the scratch check in `android/README.md`).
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
//! the shared `run_app()` entry point is a lifecycle hazard the app
//! layer must guard; this module does not pretend to solve it.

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
    "android.permission.CHANGE_WIFI_MULTICAST_STATE",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_MICROPHONE",
    "android.permission.FOREGROUND_SERVICE_CAMERA",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_EXTERNAL_STORAGE",
];
/// Legacy storage permission, only meaningful on API 32 and below
/// (Android 8-12): on API 33+ it is superseded by the
/// `READ_MEDIA_*` permissions, so
/// [`runtime_permissions_for_sdk`] only includes it up to 32.
/// It is declared in the manifest with `maxSdkVersion="32"`.
pub const LEGACY_STORAGE_PERMISSION: &str = "android.permission.READ_EXTERNAL_STORAGE";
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
    "android.permission.READ_EXTERNAL_STORAGE",
];
/// Permissions granted at install time; the app can rely on them from
/// first launch.
pub const INSTALL_TIME_PERMISSIONS: &[&str] = &[
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.CHANGE_WIFI_MULTICAST_STATE",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_MICROPHONE",
    "android.permission.FOREGROUND_SERVICE_CAMERA",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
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

/// Runtime permissions to request on a device at this SDK level:
/// [`RUNTIME_PERMISSIONS`], except the legacy storage permission
/// is only included on API 32 and below (Android 8-12), where
/// file picking still needs it. On API 33+ it is superseded by
/// the `READ_MEDIA_*` permissions and requesting it is ignored
/// by the system, so it is left out rather than asked for on
/// every launch and denied forever.
#[must_use]
pub fn runtime_permissions_for_sdk(sdk_int: i32) -> Vec<&'static str> {
    RUNTIME_PERMISSIONS
        .iter()
        .copied()
        .filter(|permission| *permission != LEGACY_STORAGE_PERMISSION || sdk_int <= 32)
        .collect()
}

/// The device's SDK level (`android.os.Build.VERSION.SDK_INT`),
/// read over JNI. Falls back to [`TARGET_SDK_VERSION`] when the
/// read fails, so a failure never asks for the legacy storage
/// permission by mistake.
#[cfg(target_os = "android")]
#[must_use]
pub fn android_sdk_int(app: &slint::android::AndroidApp) -> i32 {
    let Some(vm) = java_vm(app) else {
        return TARGET_SDK_VERSION;
    };
    sdk_int_via_vm(&vm)
}

/// Read `Build.VERSION.SDK_INT` over JNI.
#[cfg(target_os = "android")]
fn sdk_int_via_vm(vm: &jni::JavaVM) -> i32 {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<i32> {
        let version_class = env.find_class(jni::jni_str!("android/os/Build$VERSION"))?;
        // `get_static_field` needs a `FieldSignature`, not a bare
        // string: "I" with the `Int` primitive type.
        // Safety: the signature string "I" and the `Int` type
        // agree (SDK_INT is an `int` field).
        let sig = unsafe {
            jni::signature::FieldSignature::from_raw_parts(
                jni::jni_str!("I"),
                jni::signature::JavaType::Primitive(jni::signature::Primitive::Int),
            )
        };
        let value = env.get_static_field(version_class, jni::jni_str!("SDK_INT"), sig)?;
        value.i()
    });
    outcome.unwrap_or(TARGET_SDK_VERSION)
}

/// The subset of runtime permissions (for this device's SDK level)
/// the user has already granted, checked synchronously through
/// `Activity.checkSelfPermission` over JNI. This is a plain binder
/// call, so it runs on any thread.
#[cfg(target_os = "android")]
#[must_use]
pub fn granted_runtime_permissions(app: &slint::android::AndroidApp) -> Vec<&'static str> {
    let Some(vm) = java_vm(app) else {
        return Vec::new();
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let sdk = android_sdk_int(app);
    runtime_permissions_for_sdk(sdk)
        .into_iter()
        .filter(|permission| permission_granted(&vm, activity_raw, permission))
        .collect()
}

/// Check whether one runtime permission is granted right now (for
/// a call or a media pick), without requesting anything. Returns
/// `false` when the activity is not published yet or the JNI call
/// fails: callers treat that as "not granted" and surface a clear
/// error instead of starting the call.
#[cfg(target_os = "android")]
#[must_use]
pub fn runtime_permission_granted(app: &slint::android::AndroidApp, permission: &str) -> bool {
    let Some(vm) = java_vm(app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    permission_granted(&vm, activity_raw, permission)
}

/// The runtime permissions an audio-only call needs, and whether
/// they are all granted right now: only the microphone. An audio
/// call must not demand the camera — a user who granted the mic
/// but not the camera could otherwise never call at all. (Video
/// calls use [`call_permissions_granted`], which needs both.)
#[cfg(target_os = "android")]
#[must_use]
pub fn audio_permissions_granted(app: &slint::android::AndroidApp) -> bool {
    runtime_permission_granted(app, "android.permission.RECORD_AUDIO")
}

/// The runtime permissions a call needs, and whether they are all
/// granted right now. The app calls this before starting a call
/// (or a screen share) and refuses with a clear error when one is
/// missing, instead of starting a call that cannot capture.
#[cfg(target_os = "android")]
#[must_use]
pub fn call_permissions_granted(app: &slint::android::AndroidApp) -> bool {
    runtime_permission_granted(app, "android.permission.CAMERA")
        && runtime_permission_granted(app, "android.permission.RECORD_AUDIO")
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
    let sdk = android_sdk_int(app);
    let missing: Vec<&'static str> = runtime_permissions_for_sdk(sdk)
        .into_iter()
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

/// Copy text to the system clipboard (`ClipboardManager`), for
/// example the invite link. Uses the published `AndroidApp`, so
/// the Slint UI thread can call it without threading the activity
/// through. Returns `false` when the activity is not published
/// yet or the JNI call fails; callers keep the status text as the
/// fallback and say the copy failed.
#[cfg(target_os = "android")]
#[must_use]
pub fn copy_text_to_clipboard(text: &str) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    copy_text_to_clipboard_via_vm(&vm, activity_raw, text)
}

/// Copy text to the clipboard over JNI. Split out from
/// [`copy_text_to_clipboard`] so the JNI calls can be checked
/// without an activity (see the scratch typecheck in the
/// android README).
#[cfg(target_os = "android")]
fn copy_text_to_clipboard_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    text: &str,
) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("clipboard")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        let label = env.new_string("yzchat")?;
        let body = env.new_string(text)?;
        let clip_data_class = env.find_class(jni::jni_str!("android/content/ClipData"))?;
        let clip = env
            .call_static_method(
                clip_data_class,
                jni::jni_str!("newPlainText"),
                jni::jni_sig!(
                    "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;"
                ),
                &[
                    jni::objects::JValue::Object(label.as_ref()),
                    jni::objects::JValue::Object(body.as_ref()),
                ],
            )?
            .l()?;
        env.call_method(
            &manager,
            jni::jni_str!("setPrimaryClip"),
            jni::jni_sig!("(Landroid/content/ClipData;)V"),
            &[jni::objects::JValue::Object(clip.as_ref())],
        )?
        .v()?;
        Ok(())
    });
    match outcome {
        Ok(()) => true,
        Err(error) => {
            eprintln!("yzchat: copy to clipboard failed: {error}");
            false
        }
    }
}

/// The `WifiManager.MulticastLock` held while mDNS discovery runs,
/// as a global reference so it survives the JNI frame that created
/// it. `None` means no lock is held. mDNS multicast packets are
/// dropped by Android's Wi-Fi stack without a lock, so LAN
/// discovery silently finds nothing; the lock is acquired when
/// mDNS starts and released when the app stops.
#[cfg(target_os = "android")]
static MULTICAST_LOCK: std::sync::Mutex<
    Option<jni::objects::Global<jni::objects::JObject<'static>>>,
> = std::sync::Mutex::new(None);

/// Whether the Wi-Fi multicast lock is currently held (see
/// [`acquire_multicast_lock`]). The app reports this alongside the
/// mDNS daemon status (`yzchat_p2p::discovery::MdnsStatus`): the
/// daemon can be up and joined while the lock is missing, and on
/// Android that combination discovers nothing — the Wi-Fi stack
/// drops every multicast packet without the lock, with no error
/// anywhere. Returns `false` on a poisoned lock mutex (treated as
/// "not held").
#[cfg(target_os = "android")]
#[must_use]
pub fn multicast_lock_held() -> bool {
    MULTICAST_LOCK.lock().is_ok_and(|guard| guard.is_some())
}

/// Acquire the Wi-Fi multicast lock for mDNS discovery. Returns
/// `true` when the lock is held afterwards (including when it was
/// already held). Returns `false` when the activity is not
/// published yet or the JNI call fails; mDNS still runs, but LAN
/// discovery may find nothing on that device.
#[cfg(target_os = "android")]
#[must_use]
pub fn acquire_multicast_lock() -> bool {
    if let Ok(guard) = MULTICAST_LOCK.lock() {
        if guard.is_some() {
            return true;
        }
    }
    let Some(app) = android_app() else {
        eprintln!(
            "yzchat: cannot acquire multicast lock: Android app not published yet \
             (set_android_app was not called before mDNS started)"
        );
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        eprintln!("yzchat: cannot acquire multicast lock: no JavaVM available");
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    acquire_multicast_lock_via_vm(&vm, activity_raw)
}

/// Acquire the multicast lock over JNI (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
#[cfg(target_os = "android")]
fn acquire_multicast_lock_via_vm(vm: &jni::JavaVM, activity_raw: jni::sys::jobject) -> bool {
    let outcome = vm.attach_current_thread(
        |env| -> jni::errors::Result<jni::objects::Global<jni::objects::JObject<'static>>> {
            // Safety: `activity_raw` is the live activity
            // reference, and the wrapper is a non-owning borrow
            // tied to this JNI frame.
            let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
            let service_name = env.new_string("wifi")?;
            let wifi = env
                .call_method(
                    &activity,
                    jni::jni_str!("getSystemService"),
                    jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                    &[jni::objects::JValue::Object(service_name.as_ref())],
                )?
                .l()?;
            let tag = env.new_string("yzchat-mdns")?;
            let lock = env
                .call_method(
                    &wifi,
                    jni::jni_str!("createMulticastLock"),
                    jni::jni_sig!(
                        "(Ljava/lang/String;)Landroid/net/wifi/WifiManager$MulticastLock;"
                    ),
                    &[jni::objects::JValue::Object(tag.as_ref())],
                )?
                .l()?;
            env.call_method(
                &lock,
                jni::jni_str!("setReferenceCounted"),
                jni::jni_sig!("(Z)V"),
                &[jni::objects::JValue::Bool(false)],
            )?
            .v()?;
            env.call_method(&lock, jni::jni_str!("acquire"), jni::jni_sig!("()V"), &[])?
                .v()?;
            env.new_global_ref(&lock)
        },
    );
    match outcome {
        Ok(global) => {
            if let Ok(mut guard) = MULTICAST_LOCK.lock() {
                *guard = Some(global);
            }
            true
        }
        Err(error) => {
            eprintln!("yzchat: acquiring multicast lock failed: {error}");
            false
        }
    }
}

/// Release the Wi-Fi multicast lock, if one is held. Safe to call
/// when no lock is held. The global reference is dropped, which
/// deletes it; if the activity is gone by now the `release()` call
/// is skipped and the lock stays held until the process exits,
/// which is the best that can be done without an activity.
#[cfg(target_os = "android")]
pub fn release_multicast_lock() {
    let taken = MULTICAST_LOCK
        .lock()
        .ok()
        .and_then(|mut guard| guard.take());
    let Some(lock) = taken else {
        return;
    };
    let Some(app) = android_app() else {
        return;
    };
    let Some(vm) = java_vm(&app) else {
        return;
    };
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        env.call_method(
            lock.as_obj(),
            jni::jni_str!("release"),
            jni::jni_sig!("()V"),
            &[],
        )?
        .v()?;
        Ok(())
    });
    if let Err(error) = outcome {
        eprintln!("yzchat: releasing multicast lock failed: {error}");
    }
}

/// Start the foreground service for an active call
/// (`org.yzchat.CallService`, declared in the manifest with
/// `foregroundServiceType="microphone|camera"`). The service
/// holds a partial wake lock and a call notification, so a call
/// survives the app being backgrounded. Returns `false` when the
/// activity is not published yet or the JNI call fails.
#[cfg(target_os = "android")]
#[must_use]
pub fn start_call_service() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    call_service_via_vm(&vm, activity_raw, true)
}

/// Stop the foreground call service. Returns `false` when the
/// activity is not published yet or the JNI call fails.
#[cfg(target_os = "android")]
#[must_use]
pub fn stop_call_service() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    call_service_via_vm(&vm, activity_raw, false)
}

/// Start or stop `org.yzchat.CallService` over JNI (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
#[cfg(target_os = "android")]
fn call_service_via_vm(vm: &jni::JavaVM, activity_raw: jni::sys::jobject, start: bool) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_class = env.find_class(jni::jni_str!("org/yzchat/CallService"))?;
        let intent = env.new_object(
            jni::jni_str!("android/content/Intent"),
            jni::jni_sig!("(Landroid/content/Context;Ljava/lang/Class;)V"),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Object(service_class.as_ref()),
            ],
        )?;
        if start {
            env.call_method(
                &activity,
                jni::jni_str!("startForegroundService"),
                jni::jni_sig!("(Landroid/content/Intent;)Landroid/content/ComponentName;"),
                &[jni::objects::JValue::Object(intent.as_ref())],
            )?
            .l()?;
            Ok(true)
        } else {
            let stopped = env
                .call_method(
                    &activity,
                    jni::jni_str!("stopService"),
                    jni::jni_sig!("(Landroid/content/Intent;)Z"),
                    &[jni::objects::JValue::Object(intent.as_ref())],
                )?
                .z()?;
            Ok(stopped)
        }
    });
    match outcome {
        Ok(done) => done,
        Err(error) => {
            eprintln!(
                "yzchat: {} call service failed: {error}",
                if start { "starting" } else { "stopping" }
            );
            false
        }
    }
}

/// `AudioManager` mode for an active voice/video call, and the
/// idle mode to restore when the call ends. Values from
/// `android.media.AudioManager` (`MODE_IN_COMMUNICATION` = 3,
/// `MODE_NORMAL` = 2); stable since API 1 / 11, so they are
/// written out rather than read over JNI.
#[cfg(target_os = "android")]
const AUDIO_MODE_IN_COMMUNICATION: i32 = 3;
#[cfg(target_os = "android")]
const AUDIO_MODE_NORMAL: i32 = 2;

/// `AudioDeviceInfo` types for the built-in earpiece and
/// loudspeaker (`TYPE_BUILTIN_EARPIECE` = 1,
/// `TYPE_BUILTIN_SPEAKER` = 2, API 23+), used by the API 31+
/// speakerphone path (`setCommunicationDevice`).
#[cfg(target_os = "android")]
const AUDIO_DEVICE_TYPE_BUILTIN_EARPIECE: i32 = 1;
#[cfg(target_os = "android")]
const AUDIO_DEVICE_TYPE_BUILTIN_SPEAKER: i32 = 2;

/// The SDK level at which `AudioManager.setSpeakerphoneOn` was
/// deprecated in favour of `setCommunicationDevice` (Android
/// 12). On API 31+ the legacy call is ignored on many devices,
/// so the speakerphone toggle uses the communication-device
/// API there and the legacy call below it.
#[cfg(target_os = "android")]
const COMMUNICATION_DEVICE_MIN_SDK: i32 = 31;

/// Put the device's audio stack into call mode
/// (`AudioManager.setMode(MODE_IN_COMMUNICATION)`) when a call
/// starts. Call mode routes the mic through the voice-call
/// path (echo cancellation, voice-call stream) instead of the
/// AAudio default (Media usage, loudspeaker, no echo
/// cancellation); the loudspeaker itself is set separately by
/// [`set_speakerphone`], because call mode alone routes output
/// to the earpiece. Needs `MODIFY_AUDIO_SETTINGS` (manifest).
/// Returns `false` when the activity is not published yet or
/// the JNI call fails; callers warn and keep the call going.
#[cfg(target_os = "android")]
#[must_use]
pub fn set_call_audio_mode() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    set_audio_mode_via_vm(&vm, activity_raw, AUDIO_MODE_IN_COMMUNICATION)
}

/// Restore normal audio mode (`MODE_NORMAL`) when a call ends,
/// and clear any explicit communication device set by
/// [`set_speakerphone`] on API 31+, so the next media playback
/// (or the next call) starts from the system default instead of
/// inheriting the call's routing. Safe to call when no call
/// ever set the mode. Returns `false` when the activity is not
/// published yet or the JNI call fails.
#[cfg(target_os = "android")]
#[must_use]
pub fn restore_audio_mode() -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let sdk = android_sdk_int(&app);
    restore_audio_mode_via_vm(&vm, activity_raw, sdk)
}

/// Turn the loudspeaker route for the live call on or off. On
/// API 31+ this uses `AudioManager.setCommunicationDevice`
/// with the built-in speaker (on) or earpiece (off), because
/// `setSpeakerphoneOn` is deprecated there and ignored on many
/// devices; below API 31 it uses `setSpeakerphoneOn`. When no
/// matching communication device is listed on API 31+, it
/// falls back to the legacy call (on) or clears the explicit
/// device (off, returning routing to the system default).
/// Needs `MODIFY_AUDIO_SETTINGS` (manifest). Returns `false`
/// when the activity is not published yet or the JNI call
/// fails; callers keep the previous route.
#[cfg(target_os = "android")]
#[must_use]
pub fn set_speakerphone(on: bool) -> bool {
    let Some(app) = android_app() else {
        return false;
    };
    let Some(vm) = java_vm(&app) else {
        return false;
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    let sdk = android_sdk_int(&app);
    set_speakerphone_via_vm(&vm, activity_raw, sdk, on)
}

/// Set the `AudioManager` mode over JNI (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
#[cfg(target_os = "android")]
fn set_audio_mode_via_vm(vm: &jni::JavaVM, activity_raw: jni::sys::jobject, mode: i32) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("audio")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        env.call_method(
            &manager,
            jni::jni_str!("setMode"),
            jni::jni_sig!("(I)V"),
            &[jni::objects::JValue::Int(mode)],
        )?
        .v()?;
        Ok(())
    });
    match outcome {
        Ok(()) => true,
        Err(error) => {
            eprintln!("yzchat: setting Android audio mode failed: {error}");
            false
        }
    }
}

/// Restore normal audio mode over JNI, clearing the explicit
/// communication device on API 31+ (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
/// The mode is restored first, so a failure clearing the
/// device cannot lose the mode restore.
#[cfg(target_os = "android")]
fn restore_audio_mode_via_vm(vm: &jni::JavaVM, activity_raw: jni::sys::jobject, sdk: i32) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("audio")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        env.call_method(
            &manager,
            jni::jni_str!("setMode"),
            jni::jni_sig!("(I)V"),
            &[jni::objects::JValue::Int(AUDIO_MODE_NORMAL)],
        )?
        .v()?;
        if sdk >= COMMUNICATION_DEVICE_MIN_SDK {
            // Best effort after the mode restore: a failure here
            // is logged, not fatal.
            match env.call_method(
                &manager,
                jni::jni_str!("clearCommunicationDevice"),
                jni::jni_sig!("()Z"),
                &[],
            ) {
                Ok(_) => {}
                Err(error) => {
                    eprintln!("yzchat: clearing Android communication device failed: {error}");
                }
            }
        }
        Ok(())
    });
    match outcome {
        Ok(()) => true,
        Err(error) => {
            eprintln!("yzchat: restoring Android audio mode failed: {error}");
            false
        }
    }
}

/// Turn the loudspeaker route on or off over JNI (see
/// [`copy_text_to_clipboard_via_vm`] for why this is split out).
#[cfg(target_os = "android")]
fn set_speakerphone_via_vm(
    vm: &jni::JavaVM,
    activity_raw: jni::sys::jobject,
    sdk: i32,
    on: bool,
) -> bool {
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<bool> {
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        let service_name = env.new_string("audio")?;
        let manager = env
            .call_method(
                &activity,
                jni::jni_str!("getSystemService"),
                jni::jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[jni::objects::JValue::Object(service_name.as_ref())],
            )?
            .l()?;
        if sdk >= COMMUNICATION_DEVICE_MIN_SDK {
            // API 31+: pick the built-in speaker / earpiece from
            // the available communication devices and select it
            // explicitly.
            let target = if on {
                AUDIO_DEVICE_TYPE_BUILTIN_SPEAKER
            } else {
                AUDIO_DEVICE_TYPE_BUILTIN_EARPIECE
            };
            let devices = env
                .call_method(
                    &manager,
                    jni::jni_str!("getAvailableCommunicationDevices"),
                    jni::jni_sig!("()Ljava/util/List;"),
                    &[],
                )?
                .l()?;
            let count = env
                .call_method(&devices, jni::jni_str!("size"), jni::jni_sig!("()I"), &[])?
                .i()?;
            let mut chosen: Option<jni::objects::JObject<'_>> = None;
            let mut index = 0;
            while index < count {
                let device = env
                    .call_method(
                        &devices,
                        jni::jni_str!("get"),
                        jni::jni_sig!("(I)Ljava/lang/Object;"),
                        &[jni::objects::JValue::Int(index)],
                    )?
                    .l()?;
                let device_type = env
                    .call_method(&device, jni::jni_str!("getType"), jni::jni_sig!("()I"), &[])?
                    .i()?;
                if device_type == target {
                    chosen = Some(device);
                    break;
                }
                index += 1;
            }
            if let Some(device) = chosen {
                let selected = env
                    .call_method(
                        &manager,
                        jni::jni_str!("setCommunicationDevice"),
                        jni::jni_sig!("(Landroid/media/AudioDeviceInfo;)Z"),
                        &[jni::objects::JValue::Object(device.as_ref())],
                    )?
                    .z()?;
                return Ok(selected);
            }
            if !on {
                // No earpiece listed: clear the explicit device
                // and let the system pick its default route.
                let cleared = env
                    .call_method(
                        &manager,
                        jni::jni_str!("clearCommunicationDevice"),
                        jni::jni_sig!("()Z"),
                        &[],
                    )?
                    .z()?;
                return Ok(cleared);
            }
            // No speaker listed: fall through to the legacy call
            // below as a best effort.
        }
        env.call_method(
            &manager,
            jni::jni_str!("setSpeakerphoneOn"),
            jni::jni_sig!("(Z)V"),
            &[jni::objects::JValue::Bool(on)],
        )?
        .v()?;
        Ok(true)
    });
    match outcome {
        Ok(done) => done,
        Err(error) => {
            eprintln!("yzchat: setting Android speakerphone failed: {error}");
            false
        }
    }
}

/// Frames arriving from the MediaProjection screen capture
/// activity, as RGBA `VideoFrame`s. The sender is stored here so
/// the native `onFrame` callback (a static method on
/// `ScreenCaptureActivity`, registered by
/// [`start_android_screen_capture`]) can forward frames without
/// owning the channel. Newest-wins, bound 2: a slow consumer
/// drops frames instead of growing a queue.
#[cfg(target_os = "android")]
static SCREEN_TX: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<yzchat_media::VideoFrame>>> =
    std::sync::Mutex::new(None);

/// Start screen capture through the MediaProjection permission
/// flow (`org.yzchat.ScreenCaptureActivity`, a transparent
/// activity declared in the manifest).
///
/// The activity asks the user for the capture permission
/// (`MediaProjectionManager.createScreenCaptureIntent`); once
/// granted it creates a `VirtualDisplay` backed by an
/// `ImageReader`, and forwards each frame to the native
/// `onFrame` method registered here as tightly-packed Y/U/V
/// planes (I420 layout). The native callback converts them to
/// RGBA with `yzchat_media::yuv420_to_rgba` and sends them on
/// the returned channel, which the call pipeline feeds into a
/// [`yzchat_media::ChannelScreenCapture`].
///
/// Returns the receiver on success; the error is a plain string
/// because the failure is reported to the user as status text.
/// Call [`stop_android_screen_capture`] when the share ends.
/// This only starts the flow: the user can still decline the
/// system dialog, in which case no frames ever arrive and the
/// caller times out on the receiver.
#[cfg(target_os = "android")]
pub fn start_android_screen_capture(
    width: u32,
    height: u32,
) -> std::result::Result<std::sync::mpsc::Receiver<yzchat_media::VideoFrame>, String> {
    let Some(app) = android_app() else {
        return Err("Android app not published yet".to_string());
    };
    let Some(vm) = java_vm(&app) else {
        return Err("no JavaVM available".to_string());
    };
    let activity_raw = app.activity_as_ptr() as jni::sys::jobject;
    // Create the channel first, so no frame is lost between the
    // activity starting and the receiver being handed out.
    let (tx, rx) = std::sync::mpsc::sync_channel(2);
    if let Ok(mut guard) = SCREEN_TX.lock() {
        *guard = Some(tx);
    }
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        let class = env.find_class(jni::jni_str!("org/yzchat/ScreenCaptureActivity"))?;
        // Safety: `screen_frame_native` matches the declared
        // signature `(II[B[B[B)V` exactly (see its docs), and
        // the method is registered on the class it belongs to.
        let methods = [unsafe {
            jni::NativeMethod::from_raw_parts(
                jni::jni_str!("onFrame"),
                jni::jni_str!("(II[B[B[B)V"),
                screen_frame_native as *mut std::ffi::c_void,
            )
        }];
        unsafe {
            env.register_native_methods(class, &methods)?;
        }
        let class = env.find_class(jni::jni_str!("org/yzchat/ScreenCaptureActivity"))?;
        // Safety: `activity_raw` is the live activity reference,
        // and the wrapper is a non-owning borrow tied to this JNI
        // frame.
        let activity = unsafe { jni::objects::JObject::from_raw(env, activity_raw) };
        env.call_static_method(
            class,
            jni::jni_str!("requestCapture"),
            jni::jni_sig!("(Landroid/app/Activity;II)V"),
            &[
                jni::objects::JValue::Object(activity.as_ref()),
                jni::objects::JValue::Int(i32::try_from(width).unwrap_or(0)),
                jni::objects::JValue::Int(i32::try_from(height).unwrap_or(0)),
            ],
        )?
        .v()?;
        Ok(())
    });
    match outcome {
        Ok(()) => Ok(rx),
        Err(error) => {
            if let Ok(mut guard) = SCREEN_TX.lock() {
                *guard = None;
            }
            Err(format!("starting screen capture failed: {error}"))
        }
    }
}

/// Stop screen capture: drop the frame channel (later frames are
/// discarded by the native callback) and tell the capture
/// activity to release its `MediaProjection` / `VirtualDisplay`.
/// Safe to call when no capture is running.
#[cfg(target_os = "android")]
pub fn stop_android_screen_capture() {
    if let Ok(mut guard) = SCREEN_TX.lock() {
        *guard = None;
    }
    let Some(app) = android_app() else {
        return;
    };
    let Some(vm) = java_vm(&app) else {
        return;
    };
    let outcome = vm.attach_current_thread(|env| -> jni::errors::Result<()> {
        let class = env.find_class(jni::jni_str!("org/yzchat/ScreenCaptureActivity"))?;
        env.call_static_method(
            class,
            jni::jni_str!("stopCapture"),
            jni::jni_sig!("()V"),
            &[],
        )?
        .v()?;
        Ok(())
    });
    if let Err(error) = outcome {
        eprintln!("yzchat: stopping screen capture failed: {error}");
    }
}

/// Native callback for `ScreenCaptureActivity.onFrame(int, int,
/// byte[], byte[], byte[])`: one screen frame as tightly-packed
/// Y, U and V planes (I420 layout, strides `width` and
/// `width / 2`). Converts to RGBA and forwards it to the
/// receiver from [`start_android_screen_capture`]; frames that
/// arrive with no receiver, or that fail conversion, are dropped
/// silently — screen sharing degrades to a frozen frame rather
/// than crashing the call.
///
/// This is a static native method, so the first two arguments are
/// the unowned `Env` and the class, not a `this` object. It must
/// never panic: `with_env` catches panics, and errors are logged
/// instead of thrown, because the caller is the Java capture
/// loop.
#[cfg(target_os = "android")]
extern "system" fn screen_frame_native(
    mut env: jni::EnvUnowned<'_>,
    _class: jni::objects::JClass<'_>,
    width: jni::sys::jint,
    height: jni::sys::jint,
    y: jni::objects::JByteArray<'_>,
    u: jni::objects::JByteArray<'_>,
    v: jni::objects::JByteArray<'_>,
) {
    env.with_env(|env| -> jni::errors::Result<()> {
        let y_bytes = env.convert_byte_array(&y)?;
        let u_bytes = env.convert_byte_array(&u)?;
        let v_bytes = env.convert_byte_array(&v)?;
        let (Ok(width), Ok(height)) = (usize::try_from(width), usize::try_from(height)) else {
            return Ok(());
        };
        let Some(rgba) = yzchat_media::yuv420_to_rgba(
            yzchat_media::YuvPlane {
                data: &y_bytes,
                row_stride: width,
                pixel_stride: 1,
            },
            yzchat_media::YuvPlane {
                data: &u_bytes,
                row_stride: width / 2,
                pixel_stride: 1,
            },
            yzchat_media::YuvPlane {
                data: &v_bytes,
                row_stride: width / 2,
                pixel_stride: 1,
            },
            width,
            height,
        ) else {
            return Ok(());
        };
        let frame = yzchat_media::VideoFrame {
            width: u32::try_from(width).unwrap_or(0),
            height: u32::try_from(height).unwrap_or(0),
            format: "RGBA".to_string(),
            data: rgba,
        };
        if let Ok(guard) = SCREEN_TX.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.try_send(frame);
            }
        }
        Ok(())
    })
    .resolve::<jni::errors::LogErrorAndDefault>();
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
    if let Err(error) = crate::run_app() {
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

    #[test]
    fn runtime_permissions_for_sdk_legacy_storage_only_up_to_32() {
        // Android 8-12 (API 26-32): file picking still needs the
        // legacy storage permission.
        for sdk in [26, 30, 32] {
            assert!(
                runtime_permissions_for_sdk(sdk).contains(&LEGACY_STORAGE_PERMISSION),
                "SDK {sdk} must include the legacy storage permission"
            );
        }
        // API 33+: superseded by READ_MEDIA_*, never requested.
        for sdk in [33, 34] {
            assert!(
                !runtime_permissions_for_sdk(sdk).contains(&LEGACY_STORAGE_PERMISSION),
                "SDK {sdk} must not include the legacy storage permission"
            );
            assert_eq!(
                runtime_permissions_for_sdk(sdk).len(),
                RUNTIME_PERMISSIONS.len() - 1
            );
        }
    }

    #[test]
    fn sdk_aware_permissions_are_all_declared_and_unique() {
        for sdk in [26, 32, 33, 34] {
            let permissions = runtime_permissions_for_sdk(sdk);
            let mut seen = std::collections::HashSet::new();
            for permission in permissions {
                assert!(
                    MANIFEST_PERMISSIONS.contains(&permission),
                    "{permission} (SDK {sdk}) is requested but not declared in the manifest list"
                );
                assert!(seen.insert(permission), "duplicate permission {permission}");
            }
        }
    }

    #[test]
    fn foreground_service_types_are_install_time() {
        for permission in [
            "android.permission.FOREGROUND_SERVICE_MICROPHONE",
            "android.permission.FOREGROUND_SERVICE_CAMERA",
            "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
            "android.permission.CHANGE_WIFI_MULTICAST_STATE",
        ] {
            assert!(
                INSTALL_TIME_PERMISSIONS.contains(&permission),
                "{permission} must be install-time so it is granted from first launch"
            );
        }
    }
}
