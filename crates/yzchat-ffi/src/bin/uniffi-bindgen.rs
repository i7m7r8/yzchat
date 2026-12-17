//! `UniFFI` bindings generator CLI.
//!
//! The published `uniffi`/`uniffi_bindgen` crates ship no binary,
//! so CI builds this thin wrapper instead:
//! `cargo run -p yzchat-ffi --features bindgen-cli --bin uniffi-bindgen -- generate --library <libyzchat_ffi.so> --language kotlin --out-dir <dir>`

fn main() {
    uniffi::uniffi_bindgen_main();
}
