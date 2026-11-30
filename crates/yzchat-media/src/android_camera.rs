//! Android camera via the native Camera2 NDK API (`ndk-sys`
//! `ACameraManager` / `AImageReader`): the `VideoCapture` backend
//! used on Android, where `nokhwa` ships no bindings at all
//! (Linux/macOS/Windows only) and the `ndk` 0.9 crate has no
//! camera module — only the raw `ndk-sys` FFI does.
//!
//! The pipeline is entirely native, no Java class involved:
//! `ACameraManager_openCamera` opens the camera, an
//! `AImageReader` in `YUV_420_888` receives frames through a C
//! `onImageAvailable` callback, and each frame is converted to
//! RGBA8888 in Rust (BT.601 limited-range) before it is handed
//! to the caller as a `VideoFrame`.
//!
//! Camera choice: index 0 is the front-facing camera when the
//! device has one (the self-view camera a call wants), otherwise
//! the first camera; higher indexes select by sorted camera id.
//! Frames are delivered at the size `start` requested, or the
//! closest the reader was created with — the NDK reader takes
//! the exact size, and the camera scales to it.
//!
//! This module is Android-only (`#[cfg(target_os = "android")]`
//! in `lib.rs`); it cannot be exercised on a host build, and
//! every failure is reported as `CaptureError::Unavailable` with
//! the NDK status instead of a fake frame.

use std::ffi::{c_int, c_void, CStr, CString};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use ndk_sys as ffi;

use crate::capture::{CaptureError, VideoCapture};
use crate::video::VideoFrame;

// `ndk-sys` 0.6 declares the `ACameraManager_*` / `AImageReader_*`
// FFI functions but never links their libraries: its `lib.rs` has
// `#[link]` attributes for `android`, `nativewindow`, `mediandk`
// (feature `media`), `jnigraphics`, `aaudio` (feature `audio`) and
// `sync` — and no `camera2ndk` link at all, under any feature.
// The Android NDK linker allows undefined symbols in a shared
// library, so the build succeeds, but the loader then fails at
// `dlopen` with `cannot locate symbol "ACameraManager_create"`
// (run #155's 14 MB APK crashed exactly this way on launch).
// Link the two libraries explicitly here so `libyzchat.so` carries
// `DT_NEEDED libcamera2ndk.so` and `libmediandk.so`. (`libaaudio.so`
// is already linked via the `ndk` crate's `audio` feature.)
#[cfg(target_os = "android")]
#[link(name = "camera2ndk")]
extern "C" {}

#[cfg(target_os = "android")]
#[link(name = "mediandk")]
extern "C" {}

/// NDK status "OK" (`ACAMERA_OK` / `AMEDIA_OK` are both 0).
/// `camera_status_t` and `media_status_t` are distinct newtypes
/// around `c_int`, so one trait covers both.
trait NdkStatus {
    /// The raw numeric status code.
    fn code(self) -> i32;
}

impl NdkStatus for ffi::camera_status_t {
    fn code(self) -> i32 {
        self.0
    }
}

impl NdkStatus for ffi::media_status_t {
    fn code(self) -> i32 {
        self.0
    }
}

/// Whether an NDK camera/media call succeeded (status `0`).
fn status_ok(status: impl NdkStatus) -> bool {
    status.code() == 0
}

/// Shared state between the C callbacks and the Rust owner.
/// The callbacks only touch this `Arc`; they never touch the
/// `AndroidCamera` struct itself.
struct Shared {
    /// Frames, newest-wins (bound 2; a slow consumer drops
    /// frames instead of growing a queue).
    frames_tx: Mutex<mpsc::SyncSender<VideoFrame>>,
    /// Last device/session error, if any.
    device_error: Mutex<Option<String>>,
    /// Set by the capture-session `onReady` callback.
    session_ready: AtomicBool,
}

impl Shared {
    /// Borrow the shared state from a callback context pointer.
    ///
    /// # Safety
    ///
    /// `context` must be the `Arc::into_raw` pointer handed to
    /// the callbacks by `AndroidCamera::new`, valid for the
    /// camera's lifetime.
    unsafe fn from_raw<'a>(context: *mut c_void) -> Option<&'a Shared> {
        if context.is_null() {
            None
        } else {
            // Safety: the pointer is the live `Arc<Shared>` the
            // camera leaked for exactly this purpose.
            Some(unsafe { &*(context.cast::<Shared>()) })
        }
    }
}

/// Camera device disconnected (or errored): record it so the
/// next `next_frame` can report it instead of hanging.
unsafe extern "C" fn on_device_disconnected(
    context: *mut c_void,
    _device: *mut ffi::ACameraDevice,
) {
    // Safety: the context is the shared state (see `Shared::from_raw`).
    if let Some(shared) = unsafe { Shared::from_raw(context) } {
        if let Ok(mut error) = shared.device_error.lock() {
            *error = Some("camera disconnected".to_string());
        }
    }
}

/// Camera device error: record the NDK error code.
unsafe extern "C" fn on_device_error(
    context: *mut c_void,
    _device: *mut ffi::ACameraDevice,
    error: c_int,
) {
    // Safety: the context is the shared state (see `Shared::from_raw`).
    if let Some(shared) = unsafe { Shared::from_raw(context) } {
        if let Ok(mut stored) = shared.device_error.lock() {
            *stored = Some(format!("camera error {error}"));
        }
    }
}

/// Capture session became ready: the repeating request may be set.
unsafe extern "C" fn on_session_ready(
    context: *mut c_void,
    _session: *mut ffi::ACameraCaptureSession,
) {
    // Safety: the context is the shared state (see `Shared::from_raw`).
    if let Some(shared) = unsafe { Shared::from_raw(context) } {
        shared.session_ready.store(true, Ordering::Release);
    }
}

/// A frame is available in the image reader: drain the reader,
/// keep only the newest image, convert it to RGBA and send it.
/// Runs on a binder thread owned by the camera service; it must
/// never block, so a full frame channel drops the frame.
unsafe extern "C" fn on_image_available(context: *mut c_void, reader: *mut ffi::AImageReader) {
    // Safety: the context is the shared state (see `Shared::from_raw`).
    let Some(shared) = (unsafe { Shared::from_raw(context) }) else {
        return;
    };
    if reader.is_null() {
        return;
    }
    // Drain every queued image, keeping only the newest: the
    // reader holds up to 4, and stale frames are pure latency.
    let mut latest: *mut ffi::AImage = ptr::null_mut();
    loop {
        let mut image: *mut ffi::AImage = ptr::null_mut();
        // Safety: `reader` is the live reader that fired this
        // callback; `acquireNextImage` returns null when empty.
        let status = unsafe { ffi::AImageReader_acquireNextImage(reader, &mut image) };
        if !status_ok(status) || image.is_null() {
            break;
        }
        if !latest.is_null() {
            // Safety: `latest` came from `acquireNextImage` above.
            unsafe { ffi::AImage_delete(latest) };
        }
        latest = image;
    }
    if latest.is_null() {
        return;
    }
    if let Some(frame) = image_to_frame(latest) {
        if let Ok(tx) = shared.frames_tx.lock() {
            let _ = tx.try_send(frame);
        }
    }
    // Safety: `latest` came from `acquireNextImage` above.
    unsafe { ffi::AImage_delete(latest) };
}

/// Convert one `YUV_420_888` image to an RGBA `VideoFrame`.
/// Returns `None` when the image cannot be read (wrong plane
/// count, bad strides). The conversion itself is
/// [`crate::video::yuv420_to_rgba`] (BT.601 limited-range).
fn image_to_frame(image: *mut ffi::AImage) -> Option<VideoFrame> {
    // Safety: all reads below are from the live image pointer
    // handed to this function by the `onImageAvailable`
    // callback, which owns the image until it deletes it.
    unsafe {
        let mut width = 0i32;
        let mut height = 0i32;
        if !status_ok(ffi::AImage_getWidth(image, &mut width))
            || !status_ok(ffi::AImage_getHeight(image, &mut height))
            || width <= 0
            || height <= 0
        {
            return None;
        }
        let mut planes = 0i32;
        if !status_ok(ffi::AImage_getNumberOfPlanes(image, &mut planes)) || planes < 3 {
            return None;
        }
        let (y_data, y_len, y_stride) = plane_data(image, 0)?;
        let (u_data, u_len, u_stride) = plane_data(image, 1)?;
        let (v_data, v_len, v_stride) = plane_data(image, 2)?;
        let mut u_pixel_stride = 1i32;
        let mut v_pixel_stride = 1i32;
        let _ = ffi::AImage_getPlanePixelStride(image, 1, &mut u_pixel_stride);
        let _ = ffi::AImage_getPlanePixelStride(image, 2, &mut v_pixel_stride);
        let y_plane = std::slice::from_raw_parts(y_data, y_len);
        let u_plane = std::slice::from_raw_parts(u_data, u_len);
        let v_plane = std::slice::from_raw_parts(v_data, v_len);
        let rgba = crate::video::yuv420_to_rgba(
            crate::video::YuvPlane {
                data: y_plane,
                row_stride: usize::try_from(y_stride).unwrap_or(0),
                pixel_stride: 1,
            },
            crate::video::YuvPlane {
                data: u_plane,
                row_stride: usize::try_from(u_stride).unwrap_or(0),
                pixel_stride: usize::try_from(u_pixel_stride.max(1)).unwrap_or(1),
            },
            crate::video::YuvPlane {
                data: v_plane,
                row_stride: usize::try_from(v_stride).unwrap_or(0),
                pixel_stride: usize::try_from(v_pixel_stride.max(1)).unwrap_or(1),
            },
            usize::try_from(width).unwrap_or(0),
            usize::try_from(height).unwrap_or(0),
        )?;
        Some(VideoFrame {
            width: u32::try_from(width).unwrap_or(0),
            height: u32::try_from(height).unwrap_or(0),
            format: "RGBA".to_string(),
            data: rgba,
        })
    }
}

/// Read one plane's data pointer, length and row stride.
fn plane_data(image: *mut ffi::AImage, plane: c_int) -> Option<(*const u8, usize, c_int)> {
    // Safety: `image` is the live image from the callback.
    unsafe {
        let mut data: *mut u8 = ptr::null_mut();
        let mut len = 0i32;
        if !status_ok(ffi::AImage_getPlaneData(image, plane, &mut data, &mut len))
            || data.is_null()
            || len <= 0
        {
            return None;
        }
        let mut stride = 0i32;
        if !status_ok(ffi::AImage_getPlaneRowStride(image, plane, &mut stride)) {
            return None;
        }
        Some((data as *const u8, usize::try_from(len).unwrap_or(0), stride))
    }
}

/// Lens facing of one camera id, from its characteristics.
/// `None` when the characteristics cannot be read.
fn camera_facing(manager: *mut ffi::ACameraManager, camera_id: &CStr) -> Option<u8> {
    // Safety: `manager` is the live manager; the metadata is
    // freed before this function returns.
    unsafe {
        let mut metadata: *mut ffi::ACameraMetadata = ptr::null_mut();
        if !status_ok(ffi::ACameraManager_getCameraCharacteristics(
            manager,
            camera_id.as_ptr(),
            &mut metadata,
        )) || metadata.is_null()
        {
            return None;
        }
        let mut entry = std::mem::zeroed::<ffi::ACameraMetadata_const_entry>();
        let facing = if status_ok(ffi::ACameraMetadata_getConstEntry(
            metadata,
            ffi::acamera_metadata_tag::ACAMERA_LENS_FACING.0,
            &mut entry,
        )) && entry.count >= 1
            && !entry.data.u8_.is_null()
        {
            // Safety: `getConstEntry` filled `entry` and its
            // `u8_` pointer points at `count` bytes.
            Some(*entry.data.u8_)
        } else {
            None
        };
        ffi::ACameraMetadata_free(metadata);
        facing
    }
}

/// List camera ids in sorted order, with their lens facing.
fn list_cameras_with_facing(manager: *mut ffi::ACameraManager) -> Vec<(String, Option<u8>)> {
    // Safety: `manager` is the live manager; the id list is
    // freed before this function returns.
    unsafe {
        let mut list: *mut ffi::ACameraIdList = ptr::null_mut();
        if !status_ok(ffi::ACameraManager_getCameraIdList(manager, &mut list)) || list.is_null() {
            return Vec::new();
        }
        let count = (*list).numCameras;
        let mut ids: Vec<(String, Option<u8>)> = Vec::new();
        if count > 0 && !(*list).cameraIds.is_null() {
            let raw =
                std::slice::from_raw_parts((*list).cameraIds, usize::try_from(count).unwrap_or(0));
            for id_ptr in raw {
                if id_ptr.is_null() {
                    continue;
                }
                let id = CStr::from_ptr(*id_ptr).to_string_lossy().into_owned();
                let c_id = CString::new(id.clone()).unwrap_or_default();
                let facing = camera_facing(manager, &c_id);
                ids.push((id, facing));
            }
        }
        ffi::ACameraManager_deleteCameraIdList(list);
        ids.sort();
        ids
    }
}

/// Names of the cameras the device reports, in selection order.
/// Empty when there are none; enumeration never fails.
#[must_use]
pub fn android_list_cameras() -> Vec<String> {
    // Safety: the manager is created and deleted in this scope.
    unsafe {
        let manager = ffi::ACameraManager_create();
        if manager.is_null() {
            return Vec::new();
        }
        let cameras = list_cameras_with_facing(manager);
        ffi::ACameraManager_delete(manager);
        cameras
            .into_iter()
            .enumerate()
            .map(|(index, (id, facing))| {
                let facing = match facing {
                    Some(f) if f == ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_FRONT.0 as u8 => "front",
                    Some(f) if f == ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_BACK.0 as u8 => "back",
                    Some(_) => "external",
                    None => "unknown",
                };
                format!("{index} ({facing}): {id}")
            })
            .collect()
    }
}

/// Real camera capture via the Camera2 NDK API.
pub struct AndroidCamera {
    index: u32,
    camera_id: String,
    manager: *mut ffi::ACameraManager,
    shared: Arc<Shared>,
    /// `Arc::into_raw` pointer for the C callbacks; recovered in
    /// `Drop`. Never dereferenced from Rust except through
    /// `Shared::from_raw` inside the callbacks.
    shared_raw: *mut c_void,
    device: *mut ffi::ACameraDevice,
    session: *mut ffi::ACameraCaptureSession,
    reader: *mut ffi::AImageReader,
    request: *mut ffi::ACaptureRequest,
    output_container: *mut ffi::ACaptureSessionOutputContainer,
    output: *mut ffi::ACaptureSessionOutput,
    /// Target created from the reader's window and attached to
    /// the capture request (`ACaptureRequest_addTarget` takes a
    /// target, not the window directly).
    output_target: *mut ffi::ACameraOutputTarget,
    device_callbacks: Box<ffi::ACameraDevice_StateCallbacks>,
    session_callbacks: Box<ffi::ACameraCaptureSession_stateCallbacks>,
    image_listener: Box<ffi::AImageReader_ImageListener>,
    frames_rx: mpsc::Receiver<VideoFrame>,
    started: bool,
    width: u32,
    height: u32,
}

impl std::fmt::Debug for AndroidCamera {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AndroidCamera")
            .field("index", &self.index)
            .field("camera_id", &self.camera_id)
            .field("started", &self.started)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

// Safety: the raw pointers are all owned by this struct and only
// ever touched from the thread that owns the camera (the call
// pipeline's capture thread); the C callbacks only touch the
// `Arc<Shared>` through `shared_raw`, never this struct. The
// NDK camera objects are thread-safe to close from the owning
// thread, which is where `stop`/`Drop` run.
unsafe impl Send for AndroidCamera {}

impl AndroidCamera {
    /// Open the camera at `index` (0 = front-facing when the
    /// device has one, else the first camera). This opens the
    /// manager and resolves the id but does not start streaming;
    /// call `start` to open the device and begin.
    ///
    /// # Errors
    ///
    /// Returns `CaptureError::Unavailable` when the camera
    /// manager cannot be created or no camera exists at that
    /// index.
    pub fn new(index: u32) -> Result<Self, CaptureError> {
        Self::open_selected(|cameras| {
            if index == 0 {
                Some(
                    cameras
                        .iter()
                        .find(|(_, facing)| {
                            *facing
                                == Some(
                                    ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_FRONT
                                        .0 as u8,
                                )
                        })
                        .map(|(id, _)| id.clone())
                        .unwrap_or_else(|| cameras[0].0.clone()),
                )
            } else {
                cameras
                    .get(usize::try_from(index).unwrap_or(usize::MAX))
                    .map(|(id, _)| id.clone())
            }
        })
    }

    /// Open the back-facing camera — the one a QR scanner points
    /// at another phone's screen (and the one a call does *not*
    /// want: calls use [`AndroidCamera::new`] index 0, the front
    /// camera). Falls back to the first camera when the device
    /// reports no back-facing camera. This exists because
    /// [`AndroidCamera::new`] hardwires index 0 to the front
    /// camera, so on a typical phone (id "0" = back, "1" = front)
    /// there is no index that selects the back camera at all.
    ///
    /// # Errors
    ///
    /// Returns `CaptureError::Unavailable` when the camera
    /// manager cannot be created or the device reports no
    /// cameras.
    pub fn new_back() -> Result<Self, CaptureError> {
        Self::open_selected(|cameras| {
            Some(
                cameras
                    .iter()
                    .find(|(_, facing)| {
                        *facing
                            == Some(
                                ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_BACK
                                    .0 as u8,
                            )
                    })
                    .map(|(id, _)| id.clone())
                    .unwrap_or_else(|| cameras[0].0.clone()),
            )
        })
    }

    /// Create the manager, list the cameras, pick one with
    /// `select`, and build the (not yet streaming) camera for it.
    /// A `None` selection means the requested camera did not exist.
    fn open_selected(
        select: impl FnOnce(&[(String, Option<u8>)]) -> Option<String>,
    ) -> Result<Self, CaptureError> {
        // Safety: the manager is created here and deleted in
        // `Drop`; the id list is freed before returning.
        unsafe {
            let manager = ffi::ACameraManager_create();
            if manager.is_null() {
                return Err(CaptureError::Unavailable(
                    "ACameraManager_create returned null".to_string(),
                ));
            }
            let cameras = list_cameras_with_facing(manager);
            if cameras.is_empty() {
                ffi::ACameraManager_delete(manager);
                return Err(CaptureError::Unavailable(
                    "device reports no cameras".to_string(),
                ));
            }
            let Some(camera_id) = select(&cameras) else {
                ffi::ACameraManager_delete(manager);
                return Err(CaptureError::Unavailable(format!(
                    "no camera at that index (device has {})",
                    cameras.len()
                )));
            };
            let index = u32::try_from(
                cameras
                    .iter()
                    .position(|(id, _)| *id == camera_id)
                    .unwrap_or(0),
            )
            .unwrap_or(0);
            Self::open(manager, camera_id, index)
        }
    }

    /// Build the camera struct for an already-resolved camera id
    /// and a live manager (owned from here on; deleted in `Drop`).
    ///
    /// # Safety
    ///
    /// `manager` must be a live `ACameraManager` created by
    /// `ACameraManager_create`, not owned by anyone else.
    unsafe fn open(
        manager: *mut ffi::ACameraManager,
        camera_id: String,
        index: u32,
    ) -> Result<Self, CaptureError> {
        // Safety: the caller hands over a live manager; the
        // shared state is leaked for the C callbacks exactly as
        // `new` did before this refactor, and recovered in `Drop`.
        unsafe {
            let (frames_tx, frames_rx) = mpsc::sync_channel(2);
            let shared = Arc::new(Shared {
                frames_tx: Mutex::new(frames_tx),
                device_error: Mutex::new(None),
                session_ready: AtomicBool::new(false),
            });
            let shared_raw = Arc::into_raw(Arc::clone(&shared))
                .cast_mut()
                .cast::<c_void>();
            Ok(Self {
                index,
                camera_id,
                manager,
                shared,
                shared_raw,
                device: ptr::null_mut(),
                session: ptr::null_mut(),
                reader: ptr::null_mut(),
                request: ptr::null_mut(),
                output_container: ptr::null_mut(),
                output: ptr::null_mut(),
                output_target: ptr::null_mut(),
                device_callbacks: Box::new(ffi::ACameraDevice_StateCallbacks {
                    context: shared_raw,
                    onDisconnected: Some(on_device_disconnected),
                    onError: Some(on_device_error),
                }),
                session_callbacks: Box::new(ffi::ACameraCaptureSession_stateCallbacks {
                    context: shared_raw,
                    onClosed: None,
                    onReady: Some(on_session_ready),
                    onActive: None,
                }),
                image_listener: Box::new(ffi::AImageReader_ImageListener {
                    context: shared_raw,
                    onImageAvailable: Some(on_image_available),
                }),
                frames_rx,
                started: false,
                width: 0,
                height: 0,
            })
        }
    }

    /// The camera id this instance was opened with.
    #[must_use]
    pub fn camera_id(&self) -> &str {
        &self.camera_id
    }

    /// Tear down the capture session, device and reader, if any.
    fn teardown(&mut self) {
        // Safety: every pointer here is either null or a live
        // NDK object created by this struct; each is closed at
        // most once because it is nulled right after closing.
        unsafe {
            if !self.request.is_null() {
                ffi::ACaptureRequest_free(self.request);
                self.request = ptr::null_mut();
            }
            if !self.output_target.is_null() {
                ffi::ACameraOutputTarget_free(self.output_target);
                self.output_target = ptr::null_mut();
            }
            if !self.session.is_null() {
                let _ = ffi::ACameraCaptureSession_stopRepeating(self.session);
                ffi::ACameraCaptureSession_close(self.session);
                self.session = ptr::null_mut();
            }
            if !self.device.is_null() {
                let _ = ffi::ACameraDevice_close(self.device);
                self.device = ptr::null_mut();
            }
            if !self.output.is_null() {
                ffi::ACaptureSessionOutput_free(self.output);
                self.output = ptr::null_mut();
            }
            if !self.output_container.is_null() {
                ffi::ACaptureSessionOutputContainer_free(self.output_container);
                self.output_container = ptr::null_mut();
            }
            if !self.reader.is_null() {
                ffi::AImageReader_delete(self.reader);
                self.reader = ptr::null_mut();
            }
        }
        self.started = false;
        self.shared.session_ready.store(false, Ordering::Release);
    }
}

impl VideoCapture for AndroidCamera {
    fn start(&mut self, width: u32, height: u32, _fps: u32) -> Result<(), CaptureError> {
        if self.started {
            self.teardown();
        }
        // Drain stale frames from a previous run.
        while self.frames_rx.try_recv().is_ok() {}
        if let Ok(mut error) = self.shared.device_error.lock() {
            *error = None;
        }
        // Safety: the manager, callbacks and id are live for the
        // whole call; every out-pointer is checked before use.
        unsafe {
            let camera_id = CString::new(self.camera_id.clone()).map_err(|_| {
                CaptureError::Unavailable("camera id contains a NUL byte".to_string())
            })?;
            let mut device: *mut ffi::ACameraDevice = ptr::null_mut();
            let status = ffi::ACameraManager_openCamera(
                self.manager,
                camera_id.as_ptr(),
                &mut *self.device_callbacks,
                &mut device,
            );
            let code = status.0;
            if !status_ok(status) || device.is_null() {
                return Err(CaptureError::Unavailable(format!(
                    "ACameraManager_openCamera failed for {}: status {code}",
                    self.camera_id
                )));
            }
            self.device = device;
            let mut reader: *mut ffi::AImageReader = ptr::null_mut();
            let status = ffi::AImageReader_new(
                i32::try_from(width).unwrap_or(0),
                i32::try_from(height).unwrap_or(0),
                ffi::AIMAGE_FORMATS::AIMAGE_FORMAT_YUV_420_888.0 as i32,
                4,
                &mut reader,
            );
            let code = status.0;
            if !status_ok(status) || reader.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "AImageReader_new failed: status {code}"
                )));
            }
            self.reader = reader;
            let status = ffi::AImageReader_setImageListener(self.reader, &mut *self.image_listener);
            let code = status.0;
            if !status_ok(status) {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "AImageReader_setImageListener failed: status {code}"
                )));
            }
            let mut window: *mut ffi::ANativeWindow = ptr::null_mut();
            let status = ffi::AImageReader_getWindow(self.reader, &mut window);
            let code = status.0;
            if !status_ok(status) || window.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "AImageReader_getWindow failed: status {code}"
                )));
            }
            let mut container: *mut ffi::ACaptureSessionOutputContainer = ptr::null_mut();
            let status = ffi::ACaptureSessionOutputContainer_create(&mut container);
            let code = status.0;
            if !status_ok(status) || container.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACaptureSessionOutputContainer_create failed: status {code}"
                )));
            }
            self.output_container = container;
            let mut output: *mut ffi::ACaptureSessionOutput = ptr::null_mut();
            let status = ffi::ACaptureSessionOutput_create(window, &mut output);
            let code = status.0;
            if !status_ok(status) || output.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACaptureSessionOutput_create failed: status {code}"
                )));
            }
            self.output = output;
            let status =
                ffi::ACaptureSessionOutputContainer_add(self.output_container, self.output);
            let code = status.0;
            if !status_ok(status) {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACaptureSessionOutputContainer_add failed: status {code}"
                )));
            }
            let mut session: *mut ffi::ACameraCaptureSession = ptr::null_mut();
            let status = ffi::ACameraDevice_createCaptureSession(
                self.device,
                self.output_container,
                &*self.session_callbacks,
                &mut session,
            );
            let code = status.0;
            if !status_ok(status) || session.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACameraDevice_createCaptureSession failed: status {code}"
                )));
            }
            self.session = session;
            // The session is configured asynchronously: wait up
            // to 2 s for its `onReady` callback before issuing
            // the repeating request.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while !self.shared.session_ready.load(Ordering::Acquire) {
                if std::time::Instant::now() >= deadline {
                    self.teardown();
                    return Err(CaptureError::Unavailable(
                        "capture session never became ready".to_string(),
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let mut request: *mut ffi::ACaptureRequest = ptr::null_mut();
            let status = ffi::ACameraDevice_createCaptureRequest(
                self.device,
                ffi::ACameraDevice_request_template::TEMPLATE_PREVIEW,
                &mut request,
            );
            let code = status.0;
            if !status_ok(status) || request.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACameraDevice_createCaptureRequest failed: status {code}"
                )));
            }
            self.request = request;
            // The request takes an output *target* created from
            // the window, not the window itself.
            let mut target: *mut ffi::ACameraOutputTarget = ptr::null_mut();
            let status = ffi::ACameraOutputTarget_create(window, &mut target);
            let code = status.0;
            if !status_ok(status) || target.is_null() {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACameraOutputTarget_create failed: status {code}"
                )));
            }
            self.output_target = target;
            let status = ffi::ACaptureRequest_addTarget(self.request, target);
            let code = status.0;
            if !status_ok(status) {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACaptureRequest_addTarget failed: status {code}"
                )));
            }
            let mut sequence_id = 0i32;
            let status = ffi::ACameraCaptureSession_setRepeatingRequest(
                self.session,
                ptr::null_mut(),
                1,
                &mut self.request,
                &mut sequence_id,
            );
            let code = status.0;
            if !status_ok(status) {
                self.teardown();
                return Err(CaptureError::Unavailable(format!(
                    "ACameraCaptureSession_setRepeatingRequest failed: status {code}"
                )));
            }
        }
        self.width = width;
        self.height = height;
        self.started = true;
        Ok(())
    }

    fn next_frame(&mut self) -> Result<Option<VideoFrame>, CaptureError> {
        if !self.started {
            return Ok(None);
        }
        if let Ok(error) = self.shared.device_error.lock() {
            if let Some(error) = error.as_ref() {
                return Err(CaptureError::Device(error.clone()));
            }
        }
        match self.frames_rx.try_recv() {
            Ok(frame) => Ok(Some(frame)),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => Err(CaptureError::Device(
                "camera frame channel closed".to_string(),
            )),
        }
    }

    fn stop(&mut self) {
        self.teardown();
    }
}

impl Drop for AndroidCamera {
    fn drop(&mut self) {
        self.teardown();
        // Safety: the manager was created by `new` and is closed
        // at most once (this `Drop` runs once); the shared pointer
        // is the `Arc::into_raw` from `new` and is recovered
        // exactly once here.
        unsafe {
            if !self.manager.is_null() {
                ffi::ACameraManager_delete(self.manager);
                self.manager = ptr::null_mut();
            }
            if !self.shared_raw.is_null() {
                let _ = Arc::from_raw(self.shared_raw.cast::<Shared>());
                self.shared_raw = ptr::null_mut();
            }
        }
    }
}
