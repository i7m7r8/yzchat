# yzchat — Pure P2P Messenger (Rust rewrite)

> **Quantum-resistant • Zero infrastructure • 4K video • Crystal audio • Signal-like UI**
>
> Pure Rust, backend + frontend + API, Slint UI, cross-platform.
> No accounts, no phone number, no message server, no call server.

This is a **complete rewrite from scratch** of the old yzchat (Kotlin +
Rust FFI + Gradle). The old stack is not used here: no Kotlin, no
Gradle, no Java, no UniFFI, no Android-only build.

## What this is

A peer-to-peer messenger where:

- Your identity **is** your public key. No username, no phone number,
  no account to create, no server that knows who you are.
- Messages and calls go **directly peer to peer** over iroh QUIC.
  A relay is used only if *you* opt in, and only to forward encrypted
  packets for NAT traversal — it cannot read anything.
- Encryption is hybrid post-quantum: **ML-KEM-768 + X25519** for key
  agreement, **ML-DSA-65 + Ed25519** for signatures, Double Ratchet
  for forward secrecy, Noise IK for the handshake, ChaCha20-Poly1305
  for messages, BLAKE3 for fingerprints.
- Storage is local-first and encrypted (`redb` + ChaCha20-Poly1305).
  The store key is derived from your passphrase with Argon2id.
- UI is Slint, dark and Signal-like, on desktop today and
  cross-platform by design.

## What works now

- **Crypto** — hybrid KEM / signatures, AEAD, Double Ratchet and
  Noise IK handshake, all with round-trip tests (`cargo test -p yzchat-crypto`).
- **P2P** — iroh endpoint binding in local-only mode with a stable
  endpoint id (the node secret is derived from the store key),
  length-prefixed frames, invite parsing, known-peer cache.
- **Store** — encrypted redb store: contacts, conversations, messages,
  groups, settings, media index, with a test that the file on disk
  contains no plaintext.
- **Messaging** — message types (text, image, video, voice, file, GIF,
  sticker, replies, reactions), envelopes, offline queue, receipts
  and typing types, session that persists messages.
- **Media** — Opus 48 kHz audio (real encode/decode test), call state
  machine, video config up to 4K, WebRTC peer-connection creation
  with the `webrtc` 0.21 API, signalling types over P2P.
- **App** — Slint UI wired end to end to the store, messaging
  session, P2P node and call session:
  - Identity is created once and persisted encrypted
    (`identity.bin`) with its secrets, so the same fingerprint
    appears on every launch and the restored identity can sign
    and decapsulate after a restart. Backups store the same
    full identity.
  - Chat list, messages, and contacts load from the encrypted
    store; empty states are real (no sample chats).
  - Add Contact from a real invite (endpoint id + direct
    addresses), parsed by the P2P known-peer cache.
  - Send text (ratchet-encrypted through the messaging session
    and sent over P2P when the peer address is known, queued when
    the peer is unreachable), replies, toggleable reactions, and
    full-text search across stored messages. Incoming frames are
    handled by a background node task that owns the P2P node.
  - Voice, file, image and video sending through a real file
    dialog; files over 100 MiB are rejected in the UI and files
    are transferred in 64 KiB chunks.
  - A shipped sticker pack (8 PNGs) and GIF pack (2 GIFs) under
    `crates/yzchat-app/assets/`; sending one sends the real file
    bytes as a media message.
  - Call screen with working mute / camera / screen-share toggles
    on a real `CallSession`, plus real WebRTC peer-connection and
    offer creation; incoming offers are answered from the receive
    path (answer + ICE + hangup), and End Call ends it.
  - Settings screen with editable display name, notifications,
    read receipts, typing indicators, max video quality, relay URL
    and opt-in relay — all persisted. A custom relay URL is used
    at startup (next launch) via `bind_with_relay_and_key`, with
    fallback to the opt-in n0 relay. Backup export / import
    (Argon2 + ChaCha20-Poly1305, versioned) and safety-number
    verification for the selected peer (shows the stored number
    when one was exchanged; an invite alone does not carry the
    peer's identity fingerprint, so the number cannot be computed
    from it and the app says so).

## Honest limits

- **4K video** depends on the camera and network: the configuration
  supports up to 4K60, but a device that cannot capture or encode 4K
  will negotiate lower.
- **Groups** are gossip/fan-out based: the sender sends one copy per
  member. Group key agreement is implemented in the messaging layer
  (`GroupSession` + `MessagingSession::create_group` /
  `distribute_group_key` / `receive_group_key` /
  `encrypt_group_message`, with rekey on member add/remove, tested
  including removal blocking the old key). Group creation from the
  app UI is not wired yet, so groups can only be used through the
  messaging layer today. Tested size is small groups (2–3 members
  in tests); larger groups need a relay fan-out design that is not
  built yet.
- **Per-conversation key agreement**: Double Ratchet sessions are
  established for real — the app derives both sides' shared secret
  from a static Diffie-Hellman exchange over the peers' endpoint
  keys (with opposite initiator roles decided by comparing
  endpoint ids), and messages are ratchet-encrypted through
  `send_via_node`. That is an adapter, not a full handshake: a
  real KEM + Noise handshake exchanging fresh DH keys is the step
  that replaces it. Live P2P dials are not tested in this sandbox
  (UDP is blocked here), so end-to-end tests fall back to direct
  frame delivery.
- **Call signalling**: the peer connection and SDP offer are
  created for real, the offer is sent over P2P as
  `CallSignaling::Offer`, and gathered ICE candidates are
  forwarded over P2P the same way. Incoming offers are answered
  from the receive path (`handle_call_signaling`: answer + ICE
  forwarding + hangup), and the call screen refreshes on incoming
  signalling. Media flow / connected state is not asserted in
  tests (it needs a live peer and working UDP).
- **Custom user-run relay**: the relay URL from settings is used at
  startup — the node binds through it with
  `bind_with_relay_and_key` (same endpoint id as local mode), and
  falls back to the opt-in n0 relay if the custom relay fails.
  Changing the URL takes effect on the next launch.
- **Identity restore**: the full identity (secrets included) is
  persisted encrypted in `identity.bin` and restored on launch,
  so signing and decapsulation work after a restart; backups store
  the same full identity. A legacy version-1 file (public keys
  only) is replaced with a full identity on first load, and its
  fingerprint changes once.
- **mDNS / DHT discovery**: manual invite exchange + known-peer
  cache work, and the P2P layer has real mDNS discovery
  (`MdnsDiscovery` via `mdns-sd`). The app does not start an mDNS
  browser yet, and Pkarr/DNS lookup (opt-in only) is not built.
- **No audit**: the crypto is real, tested code, but it has not been
  independently audited. Do not rely on it for life-or-death
  communications yet.

## Quick start

```bash
# Rust 1.80+ (stable toolchain recommended)
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p yzchat-app
```

### Data directory and passphrase

Data lives in the OS data directory by default
(`~/.local/share/yzchat` on Linux, the equivalent on macOS /
Windows). Override with `YZCHAT_DATA_DIR`:

```bash
YZCHAT_DATA_DIR=$HOME/.yzchat cargo run -p yzchat-app
```

The store key is derived from your passphrase with Argon2id.
Set it with `YZCHAT_PASSPHRASE`, or enter it once on the first
interactive run (it is kept only in memory afterwards):

```bash
YZCHAT_DATA_DIR=$HOME/.yzchat YZCHAT_PASSPHRASE='correct horse battery staple' cargo run -p yzchat-app
```

With no passphrase available on a non-interactive first run, a
random 32-byte key is generated and stored in the OS keychain
(`yzchat` / `store-key`); if no keychain is available it is stored
in `store-key.bin` with owner-only (0600) permissions and the app
logs a clear warning that this is a local-only fallback. There is
no hard-coded passphrase. Lose the passphrase (and the keychain /
key file) and the store cannot be opened.

The identity is stored encrypted in `identity.bin` in the same
data directory, and the P2P endpoint id is stable across launches
in local mode because the node secret is derived from the store
key. Your invite text is shown in Settings — share it with a peer
so they can add you.

### Backup

Settings has Export backup / Import backup. A backup is a
versioned JSON payload (identity, settings, contacts,
conversations, messages) encrypted with ChaCha20-Poly1305 under a
key derived from the backup passphrase with Argon2id. Import
validates the version, decrypts, restores every record, and saves
the restored identity; restart after an import to use the
restored identity.

### Limits

- Text messages: 64 KiB maximum (rejected in the UI with an error).
- Files: 100 MiB maximum, sent in 64 KiB chunks.

Android cross-check (no Gradle / Kotlin / Java — pure Rust, `cargo check`
only). The `ring` and `opus` crates compile C code, so the Android NDK
clang is required:

```bash
rustup target add aarch64-linux-android
# with NDK 27.x installed, point cc-rs at its clang:
export CC_aarch64_linux_android="$ANDROID_HOME/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android33-clang"
export AR_aarch64_linux_android="$ANDROID_HOME/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar"
cargo check -p yzchat-crypto -p yzchat-p2p -p yzchat-store -p yzchat-messaging -p yzchat-media --target aarch64-linux-android
```

CI installs the NDK itself for this job (see `.github/workflows/ci.yml`).
The Slint app binary is desktop-first; Android UI packaging is
future work.

## Project structure

```text
yzchat-rewrite/
├── Cargo.toml                  # workspace (resolver 2)
├── crates/
│   ├── yzchat-crypto/          # hybrid PQC, ratchet, Noise IK, AEAD
│   ├── yzchat-p2p/             # iroh QUIC, frames, discovery
│   ├── yzchat-store/           # encrypted redb store
│   ├── yzchat-messaging/       # messages, groups, receipts, queue
│   ├── yzchat-media/           # WebRTC, Opus, video, calls
│   └── yzchat-app/             # Slint UI binary (ui/app.slint, assets/)
├── .github/workflows/ci.yml
├── ARCHITECTURE.md
└── LICENSE                     # GPL-3.0-or-later
```

## Security

- Safety numbers: compare them out of band with a peer before
  trusting a conversation. If they change, stop and re-verify.
- The relay (if you enable it) forwards encrypted packets only.
- Report security issues privately; do not open a public issue
  with exploit details.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
