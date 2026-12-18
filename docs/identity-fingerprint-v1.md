# Identity fingerprint v1 (experimental)

**Status:** Experimental and unverified. This is a cross-platform display-hash specification for the current Kotlin prototype, not a stable protocol commitment. It does not authenticate a key, prove possession, establish trust, or implement peer binding. It makes no post-quantum security claim.

## Input encoding

The fingerprint input is exactly one canonical hybrid signing **public** key, as raw bytes:

1. 1,952 bytes of the `pqcrypto-dilithium` Dilithium3 public-key encoding (called `dilithium_pk` / `DILITHIUM3_PUBLIC` in the current Rust code), then
2. 32 bytes of the Ed25519 public key encoding.

The total is exactly 1,984 bytes. This is the Rust `HybridSign::verify_key_to_bytes` / `HybridSignKeypair::verify_key_bytes` concatenation order (`dilithium_pk || ed25519_pk`). It has no length prefixes, separator, metadata, textual hex, or contact alias. Reject any input whose length is not exactly 1,984 bytes. Length checking does not validate key structure or prove who owns the key. When starting from stored hexadecimal, decode hex to these raw bytes first; hex letter case does not affect the result.

## Algorithm and display

Let `K` be those 1,984 raw bytes. Compute:

```text
D = SHA-256(ASCII("yzchat identity fingerprint v1") || 0x00 || K)
```

The NUL byte is exactly one zero byte. Render the 32-byte digest as 64 uppercase hexadecimal characters, then split left-to-right into sixteen 4-character groups joined by one ASCII space. Do not hash the displayed key text or formatted digest.

## Shared deterministic vector

Vector input: `K[i] = i mod 256` for `i = 0..1983` (equivalently, `bytes(i & 0xff for i in range(1984))`). The 256-byte sequence `00 01 ... FE FF` repeats seven times, followed by `00 01 02 03 04 05 06 07`.

- Input length: `1984` bytes
- Domain-separator bytes, hex (including final NUL): `797a63686174206964656e746974792066696e6765727072696e7420763100`
- SHA-256 digest, uppercase ungrouped: `38A77B01AF466C465F67B25C9B03BF9AF7AE8DC5435CC5A258EE380DBD3C0B7E`
- Display fingerprint: `38A7 7B01 AF46 6C46 5F67 B25C 9B03 BF9A F7AE 8DC5 435C C5A2 58EE 380D BD3C 0B7E`

Independent reproduction using only Python standard-library `hashlib`:

```python
import hashlib

key = bytes(i & 0xff for i in range(1984))
assert len(key) == 1984
preimage = b"yzchat identity fingerprint v1\x00" + key
digest = hashlib.sha256(preimage).hexdigest().upper()
fingerprint = " ".join(digest[i:i + 4] for i in range(0, 64, 4))
print(digest)
print(fingerprint)
```

Expected output is the digest and display value above. This vector is deterministic test data, not a valid generated keypair and not evidence of cryptographic validity.

## Implementation correspondence

The current Android implementation is `yzchat-android/app/src/main/java/org/yzchat/security/IdentityFingerprint.kt`; Rust encoding is in `crates/yzchat-crypto/src/hybrid_sign.rs`. This document and vector describe the current prototype only. Revisit the version/domain and encoding together before treating them as a stable interoperable format.
