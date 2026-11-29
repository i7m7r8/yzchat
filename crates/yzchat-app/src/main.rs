//! Desktop binary entry point: a thin shim over the `yzchat` library
//! (`src/lib.rs`, built as cdylib + rlib — the rlib is what this
//! binary links). The library also builds as the Android cdylib
//! (`libyzchat.so`), so the app has exactly one startup path —
//! `yzchat::run_app()` — shared by the desktop binary and by
//! `android_main` on Android.
//!
//! The binary used to share `src/main.rs` with the cdylib library
//! target. That dual-target layout broke cargo-apk2's packaging
//! step (run #119: "Bin is not compatible with Cdylib"), so the
//! library now lives in `src/lib.rs` and this file is only the
//! desktop entry point.

fn main() -> anyhow::Result<()> {
    yzchat::run_app()
}
