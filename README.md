# yzchat

## Current status

**yzchat is an early-development prototype, not a usable messenger. Do not use it for real or sensitive conversations.** The Android app contains UI screens; the transport, message delivery, calls, and end-to-end security are not implemented as an integrated product.

What the current source establishes:

- **Messaging:** the chat screen is wired to a callback that returns `false`; no connected send/receive path or chat history is provided.
- **Peer-to-peer:** `crates/yzchat-p2p` is a stub. `connect` and `send` return errors, and its random local ID is not a routable address.
- **Calls and media:** Android call actions are placeholders. Rust has Opus encode/decode helpers; the video type only stores dimensions. There is no call transport, media capture/playback pipeline, or working video encoder.
- **Cryptography:** experimental Rust components exist, but they are not integrated into message delivery or verified as an end-to-end protocol. No quantum-resistant or confidentiality guarantee is established.
- **FFI:** the reviewed Rust FFI exposes a version function and KEM public-key generation only; the latter currently converts generation errors into an empty vector.

The project's longer-term goals include open-source, serverless peer-to-peer messaging and stronger cryptography. Those are goals, not shipped capabilities. This repository has no verified production release.

## Repository layout

- `crates/yzchat-crypto` — experimental cryptographic components
- `crates/yzchat-p2p` — fail-closed transport stub
- `crates/yzchat-media` — audio codec helpers and video data types
- `crates/yzchat-ffi` — small Rust/Kotlin FFI surface
- `crates/yzchat-ui` — Rust UI crate
- `yzchat-android` — Android application and Compose screens
- `.github/workflows/ci.yml` — current CI workflow

## Development checks

Use Rust stable and the Android toolchain versions configured in the CI workflow. The CI job is the source of truth for native Android library preparation and build prerequisites.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
```

The Android module uses Gradle's wrapper. See [the CI workflow](.github/workflows/ci.yml) for the full Android build sequence, including Rust native libraries. A successful build only confirms that the code compiles; it does not establish working messaging, transport, calls, or security.

## Licensing

See [`LICENSE`](LICENSE) for the license text. Package and distribution metadata still need a consistent licensing review; do not infer that all dependencies and bundled assets have been audited.

## Contributing

Please distinguish implemented and tested behavior from proposals in code, issues, pull requests, and user-facing copy. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`ARCHITECTURE.md`](ARCHITECTURE.md).
