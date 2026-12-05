package org.yzchat.security

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

// Rust's HybridVerifyKey encoding is Dilithium3 public bytes followed by Ed25519.
private const val DILITHIUM3_PUBLIC_KEY_BYTES = 1_952
private const val ED25519_PUBLIC_KEY_BYTES = 32
private const val HYBRID_SIGN_PUBLIC_KEY_BYTES =
    DILITHIUM3_PUBLIC_KEY_BYTES + ED25519_PUBLIC_KEY_BYTES
private const val HYBRID_SIGN_PUBLIC_KEY_HEX_CHARS = HYBRID_SIGN_PUBLIC_KEY_BYTES * 2

/**
 * Computes the display fingerprint for the canonical hybrid signing public key.
 *
 * Algorithm v1: uppercase hexadecimal SHA-256 of the ASCII domain separator
 * `yzchat identity fingerprint v1` followed by one NUL byte, then the raw
 * identity-public-key bytes. Display output is uppercase hex grouped into
 * four-character chunks separated by single ASCII spaces. The input is the
 * 1,952-byte pqcrypto-dilithium Dilithium3 key followed by the 32-byte Ed25519
 * key, never its stored hex representation or a contact alias. Length checking
 * alone does not establish that a key is valid or belongs to a contact.
 */
internal fun fingerprintIdentityKey(identityKeyBytes: ByteArray): String {
    require(identityKeyBytes.size == HYBRID_SIGN_PUBLIC_KEY_BYTES) {
        "Identity public key must be exactly $HYBRID_SIGN_PUBLIC_KEY_BYTES bytes"
    }

    val digest = MessageDigest.getInstance("SHA-256")
    digest.update("yzchat identity fingerprint v1\u0000".toByteArray(StandardCharsets.US_ASCII))
    digest.update(identityKeyBytes)
    return digest.digest()
        .joinToString("") { byte -> "%02X".format(byte) }
        .chunked(4)
        .joinToString(" ")
}

/**
 * Parses the contact table's unseparated hex encoding. Hex digits may be either
 * case; callers get bytes, and fingerprint display always uses canonical
 * uppercase groups. Only the exact canonical key length is accepted, and
 * malformed or non-ASCII hex encodings fail closed.
 */
internal fun parseIdentityPublicKeyHex(encoded: String): ByteArray {
    require(encoded.length == HYBRID_SIGN_PUBLIC_KEY_HEX_CHARS) {
        "Identity public key hex must be exactly $HYBRID_SIGN_PUBLIC_KEY_HEX_CHARS characters"
    }
    require(encoded.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
        "Identity public key hex contains non-hex characters"
    }
    return encoded.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
