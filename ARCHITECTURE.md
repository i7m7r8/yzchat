# yzchat architecture (Rust rewrite)

## Principles

1. **No central server.** No accounts, no phone numbers, no message
   store, no call server. Peers dial each other by public key.
2. **Pure Rust.** Backend, frontend and API are all Rust. UI is Slint.
   No Kotlin, no Gradle, no Java, no UniFFI.
3. **Quantum-resistant by default.** Hybrid classical + post-quantum
   everywhere it matters, not PQC as an optional flag.
4. **Local-first.** All data lives encrypted on the device. The
   network is a transport, not a database.
5. **Honest about limits.** Anything not yet built is stated in the
   README; nothing is faked.

## Layers

```text
┌─────────────────────────────────────────────────────────────┐
│ yzchat-app (Slint UI)                                       │
│  chat list · chat view · calls · contacts · settings        │
│  identity persistence · backup · limits · chunked media     │
└──────────────┬──────────────────────┬───────────────────────┘
               │                      │
┌──────────────▼────────┐  ┌────────────▼──────────────┐
│ yzchat-messaging      │  │ yzchat-media              │
│  messages · groups ·  │  │  WebRTC · Opus · video ·  │
│  receipts · queue     │  │  calls · capture traits   │
└──────┬────────────────┘  └────────────┬──────────────┘
       │                                │
┌──────▼────────────────────────────────▼───────────────┐
│ yzchat-p2p (iroh QUIC)                                 │
│  direct connections · frames · discovery · relay (opt) │
└──────┬────────────────────────────────────────────────┘
       │
┌──────▼────────────────┐  ┌───────────────────────────┐
│ yzchat-crypto         │  │ yzchat-store (redb)       │
│  ML-KEM + X25519 ·    │  │  encrypted records ·      │
│  ML-DSA + Ed25519 ·   │  │  contacts · messages ·    │
│  Ratchet · Noise IK · │  │  groups · settings · media│
│  ChaCha20-Poly1305    │  │                           │
└───────────────────────┘  └───────────────────────────┘
```

Dependencies flow one way: `app -> messaging/media -> p2p/store -> crypto`.
`crypto` depends on nothing in the workspace. `p2p` and `store`
depend only on `crypto`. This keeps the security-critical layer
small and testable.

## Identity and trust

- Identity = hybrid signing public key + hybrid KEM public key.
- Fingerprint = `BLAKE3(signing_public || kem_public)`, hex.
- Safety number = 60 digits derived from both peers' fingerprints.
  Compare out of band. A change means re-verify before continuing.
- Peer address = iroh endpoint id (an Ed25519 public key) + direct
  addresses. An invite is an `EndpointAddr` as text / QR code.
- The app persists the full identity (secrets included, via
  `Identity::to_bytes` / `from_bytes`) in an encrypted
  `identity.bin` (ChaCha20-Poly1305, key derived from the store
  key), so the fingerprint and safety numbers are stable across
  launches and the restored identity can sign and decapsulate.
  A legacy version-1 file (public keys only) is replaced with a
  full identity on first load. The P2P node secret is derived
  from the store key, so the endpoint id — and therefore the
  invite — is stable too in local mode. The app derives its
  long-term X25519 secret from that node seed (Ed25519 -> X25519
  conversion) and the peer's Montgomery public key from its
  endpoint id, which is how ratchet sessions are established
  without a handshake message.
- A safety number needs both peers' identity fingerprints, but an
  invite carries only the endpoint id, not the identity
  fingerprint, so the app cannot compute a safety number from an
  invite alone: it shows the stored number when one was exchanged
  and explains the gap otherwise.

## Message flow (1:1)

1. First contact: exchange invites. The app establishes a Double
   Ratchet session for the peer from a static Diffie-Hellman
   exchange over the peers' endpoint keys (shared secret + opposite
   initiator roles decided by comparing endpoint ids). That is an
   adapter, not a full handshake: a real KEM + Noise handshake
   exchanging fresh DH keys is the step that replaces it.
2. The session is keyed by endpoint id, which is also the
   `MessagingSession` local peer id, so envelopes verify against
   the sender's endpoint id.
3. Message -> JSON envelope with a plaintext header
   (`conversation_id || sender_len || sender`) -> ratchet AEAD
   (AAD includes conversation_id + sender) -> P2P frame (length
   prefixed, max 16 MiB) -> QUIC stream to the peer.
4. A background node task owns the P2P node: it polls for incoming
   frames and serves send requests from the UI over a channel, so
   the node is never borrowed twice at once. Incoming frames are
   dispatched by `handle_incoming_frame`: `CallSignaling` JSON is
   handled first (offer / answer / ICE / hangup), then media chunk
   and file-header frames, then `handle_frame` (ratchet-decrypt,
   verify sender, persist, show a receipt when read receipts are
   on); a frame for a peer with no session establishes one first
   and retries once.
5. Peer decrypts, verifies sender, persists, shows a receipt.
6. Peer offline? The message stays in the offline queue (store,
   status `Queued`) and is retried when the peer is reachable.
7. Files are split by the messaging layer's `FileTransfer` into
   64 KiB chunks: a JSON `file-header` frame first, then one JSON
   `Chunk` frame per chunk. The receiver buffers out-of-order
   chunks (they can arrive before the header), reassembles them,
   verifies the BLAKE3 hash, saves the file under
   `downloads/` and persists media + message records. Text is
   limited to 64 KiB and files to 100 MiB, enforced in the app
   layer. Media frames travel in clear over the QUIC transport
   (QUIC TLS): unlike text, they are not ratchet-encrypted,
   because the messaging layer has no media envelope type yet.

## Group flow

- A group is a conversation with N members. One shared group key
  encrypts group messages (AEAD, AAD binds the group id); the key
  is distributed to each member ratchet-encrypted under that
  member's 1:1 Double Ratchet (`MessagingSession::create_group` /
  `distribute_group_key` / `receive_group_key` /
  `encrypt_group_message` / `decrypt_group_message`). Membership
  changes rotate the key (`add_group_member` / `remove_group_member`
  bump the epoch; receivers reject messages from a stale epoch).
- This is correct for small groups and simple to reason about.
  Tested size: small groups (2–3 members in tests).
- It does **not** scale to thousands of members. A group ratchet
  (MLS-style tree) is future work; see README.
- Group creation from the app UI is not wired yet, so groups are
  used through the messaging layer today.

## Call flow

1. Caller creates a WebRTC peer connection and an SDP offer (both
   real, in the app's call start path).
2. Offer is sent as a `CallSignaling::Offer` message over P2P
   (the messaging layer — no signalling server). Gathered ICE
   candidates are forwarded over P2P the same way, by a forwarder
   task fed by the peer connection.
3. Callee answers from the receive path (`handle_call_signaling`):
   creates a peer connection with audio and video tracks, sends
   `CallSignaling::Answer`, forwards its own ICE candidates, and
   moves the call to Connecting. Incoming answers and ICE
   candidates are applied to the stored peer connection; a hangup
   clears the call and the connection, and the call screen
   refreshes on incoming signalling.
4. ICE candidates are exchanged the same way.
5. Media flows directly peer to peer (Opus audio, video up to 4K).
6. No STUN/TURN server is contacted by default. A user may
   configure their own; the app never contacts a third-party
   STUN server on its own.

## Media

- Audio: Opus, 48 kHz, stereo, VoIP application.
- Video: presets 720p / 1080p / 4K30 / 4K60. The preset is a
  configuration ceiling; actual capture depends on hardware.
- Screen share: a video call with a screen-capture source instead
  of a camera source (trait in `yzchat-media::capture`).
- Capture backends are platform traits. The desktop capture path
  returns an error where a backend is absent; no fake frames are
  ever returned.

## Storage

- `redb` database, one file per device.
- Every value is ChaCha20-Poly1305 encrypted with a database key
  before being written; AAD is `table:key`.
- The database key is derived from a passphrase with Argon2id
  (salt persisted in `key-salt.bin`). With no passphrase, a random
  key is generated and kept in the OS keychain, with a 0600 file
  fallback that the app logs as a local-only fallback.
- The identity file and backup files use the same pattern:
  Argon2id-derived key + ChaCha20-Poly1305, versioned payloads.
- Tables: contacts, conversations, messages, groups, settings, media.
- Settings the store record does not yet carry (notifications,
  custom relay URL) are kept by the app in `app-settings.json` in
  the data directory until the record gains those fields.

## Backup

- Export writes `salt (16 bytes) || ciphertext` to a user-chosen
  file. The payload is versioned JSON: identity, settings,
  contacts, conversations, messages.
- Import validates the version, decrypts with the
  passphrase-derived key, restores every record, and saves the
  restored identity. A wrong passphrase or tampered file fails
  authentication and restores nothing.

## Threat model (summary)

| Threat | Mitigation |
|---|---|
| Passive eavesdropping | Hybrid KEM + Double Ratchet + QUIC/TLS |
| Active MITM | Hybrid signatures + Noise IK + safety numbers |
| Quantum computer | ML-KEM-768 + ML-DSA-65 (NIST PQC) |
| Key compromise | Double Ratchet (forward secrecy + post-compromise) |
| Metadata collection | No server, no account, no phone number |
| Device compromise | Encrypted local store (key in OS keychain, 0600 file fallback) |
| Relay compromise | Relay sees only encrypted QUIC packets |

## What is NOT in scope

- Large-group fan-out, message history sync, multi-device sync.
- Push notifications (there is no server to push from).
- Phone-number / SMS onboarding (there is no phone number).
- Moderation / abuse reporting infrastructure (there is no server).
