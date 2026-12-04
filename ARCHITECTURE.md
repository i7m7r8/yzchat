# yzchat implementation status

This document describes the repository as implemented, not a target architecture. **yzchat is an early prototype, not a working or security-reviewed messenger. Do not use it for real or sensitive communication.**

## What exists today

### Android

The Android app contains Jetpack Compose onboarding, welcome, chat, call, and settings screens. The navigation graph passes `false` from the chat send callback and no-op handlers to call controls. These screens demonstrate UI only; they are not connected to a functioning messaging or call service.

### Rust workspace

The workspace contains `yzchat-crypto`, `yzchat-p2p`, `yzchat-media`, `yzchat-ui`, and `yzchat-ffi` crates.

- **P2P:** `yzchat-p2p` explicitly has no transport. `connect` and `send` fail with errors; the generated local identifier is not a peer address. There is no Iroh, QUIC, DHT, or discovery implementation in this crate.
- **Media:** `yzchat-media` wraps Opus audio encoding/decoding and defines audio/video frame data types. `VideoEncoder` stores width and height only. There is no video codec, capture/render pipeline, call signaling, or transport here.
- **Cryptography:** the crypto crate contains experimental primitives and protocol-related code. Presence of a primitive or a test is not proof of an integrated, interoperable, end-to-end protocol, forward secrecy, post-compromise security, or post-quantum protection. No independent security audit is claimed.
- **FFI:** `yzchat-ffi` exports a version function and KEM public-key generation. It does not expose the chat, P2P, media, or storage managers described in older design text. KEM generation currently returns an empty vector on error, so callers cannot treat that return as a verified success.

## Explicitly not implemented or established

- Message transport, delivery acknowledgements, or a connected receive path
- Working peer discovery, routable node identities, or serverless connectivity
- Voice/video calls, screen sharing, file transfer, or media encryption
- An Android integration of the Rust cryptographic components for messaging
- A complete, reviewed security protocol or a claim of NIST-standardized hybrid protection
- Production readiness, release reproducibility, or a completed dependency/license audit

## Development goals

Serverless P2P messaging, usable cross-platform clients, privacy, and strong cryptography remain project goals. They must be described as planned until the relevant end-to-end behavior is implemented, tested across devices, and independently reviewed where security is claimed. Do not treat the older protocol, performance, group-size, storage, or deployment tables as implemented specifications.

## Validation

The repository's current CI workflow is [`.github/workflows/ci.yml`](.github/workflows/ci.yml). Rust and Android build/test checks are useful compilation and regression checks; passing CI does not validate network interoperability, security properties, privacy claims, F-Droid readiness, or production suitability.
