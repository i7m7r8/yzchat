//! Desktop binary entry point: a thin shim over the `yzchat` library
//! (`yzchat-app`, built as cdylib + rlib — the rlib is what this
//! binary links). The library also builds as the Android cdylib
//! (`libyzchat.so`), so the app has exactly one startup path —
//! `yzchat::run_app()` — shared by the desktop binary and by
//! `android_main` on Android.
//!
//! This binary lives in its own package on purpose, not in
//! `yzchat-app`: `cargo apk2 build` iterates *every* artifact in the
//! app package and resolves each one as a cdylib
//! (`cargo-subcommand` `Artifact::file_name(CrateType::Cdylib, …)`
//! panics with "Bin is not compatible with Cdylib" on a bin
//! artifact). Runs #119 and #125 both died that way — the first APK
//! was even signed before the second, bin-artifact pass panicked.
//! Keeping the bin out of the package means cargo-apk2 only ever
//! sees the lib. (`cargo apk2 build --lib` would also scope the
//! iteration, but the separate package makes the layout correct for
//! every invocation.)

fn main() -> anyhow::Result<()> {
    yzchat::run_app()
}
