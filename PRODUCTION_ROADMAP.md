# yzchat Production-Grade Roadmap

**Status**: Early prototype → Production-ready secure messenger  
**Target**: Serverless P2P, E2EE, post-quantum ready, cross-platform  
**Philosophy**: Fail-closed, defense-in-depth, zero-trust, auditable  

---

## 1. Current State Analysis

### What Works (Compiles, Not Tested End-to-End)
| Component | Status | Notes |
|-----------|--------|-------|
| Hybrid KEM (ML-KEM-768 + X25519) | ✅ Implemented | Unit tests pass, not integrated |
| Hybrid Signatures (ML-DSA-65 + Ed25519) | ✅ Implemented | Unit tests pass, not integrated |
| Noise IK Handshake | ✅ Implemented | `snow` crate, loopback only |
| Double Ratchet | ⚠️ Stubs only | All ops return `RatchetUnavailable` |
| Opus Audio Codec | ✅ Implemented | Encode/decode works |
| Video Encoder (rav1e) | ❌ Stub only | Stores width/height only |
| P2P Transport | ❌ Stub only | `connect`/`send` always error |
| FFI (UniFFI) | ⚠️ Minimal | Version + KEM gen (fails silently) |
| Android UI | ✅ Complete | Screens, nav, DB, DI — no backend |
| Room Database | ✅ Schema ready | Entities for messages, keys, contacts |

### Critical Gaps
1. **No network transport** — Cannot send/receive anything
2. **No media pipeline** — Capture → encode → transport → decode → render missing
3. **No message encryption** — Double Ratchet disabled
4. **No FFI surface** — Android cannot call Rust for any real operation
5. **No key management integration** — Identity/pre-keys generated but not used
6. **No call signaling** — WebRTC-style negotiation over P2P missing
7. **No observability** — No structured logging, metrics, crash reporting
8. **No integration tests** — No device-to-device validation

---

## 2. Architecture Target (Production)

```
┌─────────────────────────────────────────────────────────────────┐
│                        Android App (Kotlin)                     │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐           │
│  │   Chat   │ │  Calls   │ │ Contacts │ │ Settings │  Compose  │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘ └────┬─────┘           │
│       │            │            │            │                  │
│       ▼            ▼            ▼            ▼                  │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │                    ViewModels / Repositories              │  │
│  └──────────────────────────┬────────────────────────────────┘  │
│                             │                                    │
│              ┌──────────────┴──────────────┐                   │
│              ▼                             ▼                   │
│  ┌─────────────────────┐   ┌────────────────────────────┐    │
│  │   Room Database     │   │      UniFFI (JNI)          │    │
│  │  (messages, keys,   │   │  ─────────────────────     │    │
│  │   contacts, state)  │   │  yzchat_ffi.so (Rust)      │    │
│  └─────────────────────┘   └──────────────┬──────────────┘    │
│                                            │                   │
│                    ┌───────────────────────┼───────────────┐  │
│                    ▼                       ▼               ▼  │
│           ┌──────────────┐        ┌───────────────┐  ┌────────┐│
│           │ yzchat-p2p   │        │ yzchat-media  │  │crypto  ││
│           │  (iroh)      │        │ (opus, rav1e) │  │(ratchet)││
│           └──────┬───────┘        └───────┬───────┘  └────┬────┘│
│                  │                        │               │    │
│                  ▼                        ▼               ▼    │
│           ┌──────────────────────────────────────────────┐   │
│           │            QUIC Transport (iroh)             │   │
│           │  DHT │ mDNS │ NAT traversal │ Relay fallback │   │
│           └──────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

---

## 3. Implementation Phases

### Phase 0: Foundation (Week 1-2) — **CRITICAL PATH**
- [ ] **Rust workspace**: Enable `lto = "fat"`, `panic = "abort"`, strip symbols
- [ ] **CI/CD**: Add `cargo audit`, `cargo deny`, `clippy::pedantic`, `clippy::nursery`
- [ ] **Dependencies**: Pin all deps, audit licenses (`cargo deny check licenses`)
- [ ] **Error handling**: Replace `anyhow` with typed errors in public APIs
- [ ] **Logging**: `tracing` + `tracing-subscriber` with Android logcat bridge
- [ ] **FFI scaffold**: Define complete UniFFI API surface (`.udl` files)

### Phase 1: P2P Transport (Week 2-4) — **CRITICAL PATH**
- [ ] **iroh integration**: Replace `yzchat-p2p` stub with iroh node
- [ ] **Node identity**: Ed25519 keypair → NodeId, persist in Android Keystore
- [ ] **QUIC transport**: ALPN `yzchat/1`, stream multiplexing
- [ ] **DHT discovery**: Kademlia over iroh for peer lookup
- [ ] **mDNS local discovery**: LAN peer announcement
- [ ] **NAT traversal**: STUN/TURN/ICE via iroh's built-in relay
- [ ] **Connection lifecycle**: Connect, handshake, rekey, disconnect, retry
- [ ] **Backpressure**: Flow control on streams, bounded buffers

### Phase 2: Message Encryption (Week 3-4) — **PARALLEL WITH P2P**
- [ ] **Double Ratchet**: Complete implementation with hybrid KEM DH
- [ ] **Session establishment**: X3DH-style with hybrid pre-keys
- [ ] **Message format**: Header + ciphertext + MAC, serialized
- [ ] **Out-of-order delivery**: Skipped message keys, max skip limit
- [ ] **Group messaging**: Sender Keys + MLS-style epoch ratchets (later)
- [ ] **Key rotation**: Periodic DH ratchet, pre-key refresh
- [ ] **Storage encryption**: Ratchet state encrypted at rest

### Phase 3: Media Pipeline (Week 4-6)
- [ ] **Audio capture**: Android `AudioRecord` → Opus encoder → QUIC stream
- [ ] **Audio playback**: QUIC stream → Opus decoder → `AudioTrack`
- [ ] **Video capture**: `CameraX` → `ImageAnalysis` → `rav1e` encoder → QUIC
- [ ] **Video playback**: QUIC → `rav1e` decoder → `SurfaceView`/`TextureView`
- [ ] **Screenshare**: `MediaProjection` → same video pipeline
- [ ] **Media encryption**: DTLS-SRTP or Noise + frame-level AEAD
- [ ] **Adaptive bitrate**: REMB/NACK/PLI feedback, quality scaling
- [ ] **Jitter buffer**: Configurable, stats exposed to UI

### Phase 4: Call Signaling (Week 5-6)
- [ ] **Signaling protocol**: Offer/Answer over P2P streams (JSON/SDP-like)
- [ ] **ICE candidates**: Gather via iroh relay, exchange via signaling
- [ ] **Call states**: Idle → Ringing → Connecting → Connected → Ended
- [ ] **Media negotiation**: Codec selection, resolution, bandwidth
- [ ] **Renegotiation**: Hold/resume, camera flip, screen share add/remove
- [ ] **PiP support**: Android Picture-in-Picture for video calls

### Phase 5: Android ↔ Rust Integration (Week 6-8)
- [ ] **Complete UniFFI bindings**: All public APIs from crypto/p2p/media
- [ ] **Async bridging**: Kotlin coroutines ↔ Rust `async` via `uniffi`
- [ ] **Lifecycle management**: `P2PManager`, `MediaManager`, `CryptoManager` as singletons
- [ ] **Repository impl**: Wire `MessageRepository` → Rust send/recv
- [ ] **Contact sync**: Key bundles via P2P, capabilities exchange
- [ ] **Push notifications**: FCM/WebPush for offline message delivery (later)

### Phase 6: Hardening & Production (Week 8-12)
- [ ] **Security audit**: Crypto review, side-channel analysis, fuzzing
- [ ] **Fuzz targets**: `cargo fuzz` on parsers, ratchet, noise, signaling
- [ ] **Property tests**: `proptest` for ratchet state machines
- [ ] **Integration tests**: Device-to-device in CI (emulator farm)
- [ ] **Performance**: Battery, CPU, memory profiling on low-end devices
- [ ] **Reproducible builds**: `cargo build --locked`, pinned SDK/NDK
- [ ] **F-Droid compliance**: No proprietary blobs, reproducible, license check
- [ ] **Release process**: Signed AAB, Play Console / F-Droid metadata

---

## 4. Detailed Technical Specifications

### 4.1 P2P Transport (iroh)

```rust
// crates/yzchat-p2p/src/lib.rs (target)
use iroh::{Endpoint, NodeId, SecretKey};
use iroh::protocol::Router;
use iroh::net::relay::RelayMap;
use iroh::net::magic_endpoint::MagicEndpoint;
use std::sync::Arc;

pub struct P2PManager {
    endpoint: Endpoint,
    router: Router,
    node_id: NodeId,
    peers: Arc<DashMap<NodeId, PeerConnection>>,
    event_tx: mpsc::Sender<P2PEvent>,
}

pub enum P2PEvent {
    PeerConnected(NodeId),
    PeerDisconnected(NodeId),
    IncomingStream(NodeId, Stream),
    IncomingMessage(NodeId, Vec<u8>),
    Error(anyhow::Error),
}

// Capabilities: voice, video, screen, file, groups
// Discovery: DHT (global), mDNS (local), relay fallback
// Transport: QUIC streams, bidirectional, ordered, reliable
```

### 4.2 Double Ratchet (Complete)

```rust
// crates/yzchat-crypto/src/ratchet.rs (target)
impl DoubleRatchet {
    /// Initialize from X3DH shared secret
    pub fn initialize(shared_secret: &HybridKemSharedSecret, is_initiator: bool) -> Result<Self>;

    /// DH ratchet step (new ephemeral keypair)
    pub fn ratchet_dh(&mut self, their_dh_pub: &HybridKemPublicKey) -> Result<()>;

    /// Encrypt plaintext → (header, ciphertext)
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<RatchetMessage>;

    /// Decrypt (header, ciphertext) → plaintext
    pub fn decrypt(&mut self, msg: &RatchetMessage, aad: &[u8]) -> Result<Vec<u8>>;

    /// Serialize state for persistence (encrypted)
    pub fn serialize(&self) -> Result<Vec<u8>>;

    /// Deserialize and verify integrity
    pub fn deserialize(data: &[u8]) -> Result<Self>;
}
```

### 4.3 UniFFI API Surface (`.udl`)

```idl
// crates/yzchat-ffi/src/yzchat.udl
namespace yzchat;

interface CryptoManager {
    // Identity
    generateIdentity(): IdentityKeypair;
    exportIdentityPublic(key: IdentityKeypair): Uint8Array;
    exportIdentitySecret(key: IdentityKeypair): Uint8Array;
    importIdentity(pub: Uint8Array, sec: Uint8Array): IdentityKeypair;

    // Pre-keys
    generatePreKeys(count: number): PreKeyBundle;
    signPreKey(identity: IdentityKeypair, prekey: PreKey): SignedPreKey;

    // X3DH
    createSession(ourIdentity: IdentityKeypair, theirBundle: KeyBundle): SessionState;
    // ... Double Ratchet ops
}

interface P2PManager {
    start(): Result<void>;
    stop(): Result<void>;
    nodeId(): Uint8Array;
    connect(peerId: Uint8Array): Result<void>;
    send(peerId: Uint8Array, data: Uint8Array): Result<void>;
    onEvent(callback: P2PEventCallback): void;
}

interface MediaManager {
    startCall(callId: string, config: CallConfig): Result<void>;
    endCall(callId: string): Result<void>;
    muteAudio(callId: string, muted: boolean): void;
    muteVideo(callId: string, muted: boolean): void;
    switchCamera(callId: string): void;
    onMediaEvent(callback: MediaEventCallback): void;
}

interface CallManager {
    initiateCall(peerId: Uint8Array, type: CallType): Result<CallId>;
    acceptCall(callId: CallId): Result<void>;
    rejectCall(callId: CallId): Result<void>;
    endCall(callId: CallId): Result<void>;
    onCallEvent(callback: CallEventCallback): void;
}
```

---

## 5. Security Requirements

| Requirement | Implementation |
|-------------|----------------|
| **Post-quantum KEM** | ML-KEM-768 + X25519 (hybrid) |
| **Post-quantum Sig** | ML-DSA-65 + Ed25519 (hybrid) |
| **Forward secrecy** | Double Ratchet + X3DH pre-keys |
| **Post-compromise** | DH ratchet step on each recv/send |
| **Authentication** | Noise IK + hybrid signatures |
| **Metadata protection** | Fixed-size packets, padding, timing obfuscation |
| **Key storage** | Android Keystore (HSM-backed) + encrypted Room |
| **Secure erase** | `zeroize` on all secret material |
| **Side-channels** | Constant-time ops, `subtle` crate |

---

## 6. Testing Strategy

| Level | Tools | Target |
|-------|-------|--------|
| Unit | `cargo test`, `proptest` | All pure functions, state machines |
| Fuzz | `cargo fuzz` (libFuzzer) | Parsers, ratchet, noise, signaling |
| Integration | Android `InstrumentedTest` + emulator farm | Device-to-device messaging, calls |
| Property | `proptest` | Ratchet invariants, session consistency |
| Security | `cargo audit`, `cargo deny`, manual review | Supply chain, crypto usage |
| Performance | `criterion`, Android Profiler | Encode/decode latency, battery |

---

## 7. CI/CD Pipeline (Enhanced)

```yaml
# .github/workflows/ci.yml additions
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - cargo audit
      - cargo deny check licenses
      - cargo deny check advisories

  fuzz:
    runs-on: ubuntu-latest
    timeout-minutes: 60
    steps:
      - cargo fuzz run parse_ratchet_message -- -max_total_time=300
      - cargo fuzz run noise_handshake -- -max_total_time=300

  integration:
    runs-on: macos-latest  # for Android emulator
    steps:
      - name: Start emulator
      - name: Build debug APK
      - name: Run instrumented tests
        run: ./gradlew connectedAndroidTest

  release:
    needs: [security, fuzz, integration]
    runs-on: ubuntu-latest
    steps:
      - cargo build --release --locked
      - ./gradlew bundleRelease
      - sign-apk
      - upload-to-play-store
```

---

## 8. Immediate Next Steps (This Session)

1. **Define complete UniFFI API** (`.udl` files) — blocks Android integration
2. **Implement P2P transport with iroh** — blocks everything networked
3. **Complete Double Ratchet** — blocks message encryption
4. **Wire Android repositories to FFI** — makes UI functional

---

## 9. Risk Register

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| iroh API instability | Medium | High | Pin version, vendor if needed |
| rav1e encoding too slow on mobile | High | Medium | Fallback to VP9/VP8 via libvpx |
| Double Ratchet correctness | Medium | Critical | Property tests, formal spec review |
| Android Keystore unavailable | Low | High | Fallback to encrypted prefs (warn) |
| Battery drain from P2P | High | Medium | Aggressive connection scheduling, doze mode |
| App store rejection (E2EE) | Low | High | Transparency, no backdoors, export compliance |

---

## 10. Definition of Done (Production Release)

- [ ] All Phase 0-6 items complete
- [ ] Independent security audit passed
- [ ] Device-to-device tests passing on 3+ device configs
- [ ] Battery drain < 5%/hour idle, < 15%/hour active call
- [ ] APK size < 50 MB (strip, LTO, dynamic delivery)
- [ ] Crash-free rate > 99.9% in beta
- [ ] F-Droid reproducible build verified
- [ ] Documentation: user guide, security model, API reference
- [ ] Incident response plan for key compromise

---

**This roadmap is a living document. Update as implementation reveals new constraints.**
