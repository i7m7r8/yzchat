package org.yzchat.data.security

import org.junit.Assert.assertEquals
import org.junit.Test

class PeerIdentityBindingPolicyTest {
    private val key = ByteArray(CANONICAL_IDENTITY_KEY_BYTES) { (it and 0xff).toByte() }

    @Test
    fun missingConversationIsRejected() {
        assertEquals(
            PeerIdentityBindingOutcome.CONVERSATION_NOT_FOUND,
            decidePeerIdentityBinding(false, false, null, key)
        )
    }

    @Test
    fun groupConversationIsRejected() {
        assertEquals(
            PeerIdentityBindingOutcome.NOT_DIRECT_CONVERSATION,
            decidePeerIdentityBinding(true, false, null, key)
        )
    }

    @Test
    fun keyMustHaveCanonicalFullLength() {
        try {
            decidePeerIdentityBinding(true, true, null, ByteArray(CANONICAL_IDENTITY_KEY_BYTES - 1))
            throw AssertionError("Malformed key should be rejected")
        } catch (_: IllegalArgumentException) {
            // Expected: only the full encoded hybrid signing public key is accepted.
        }
    }

    @Test
    fun firstExplicitKeyCanBeBound() {
        assertEquals(
            PeerIdentityBindingOutcome.BOUND,
            decidePeerIdentityBinding(true, true, null, key)
        )
    }

    @Test
    fun exactKeyIsIdempotentAndDifferentKeyConflicts() {
        assertEquals(
            PeerIdentityBindingOutcome.ALREADY_BOUND,
            decidePeerIdentityBinding(true, true, key.copyOf(), key)
        )
        val otherKey = key.copyOf().also { it[0] = (it[0] + 1).toByte() }
        assertEquals(
            PeerIdentityBindingOutcome.CONFLICT,
            decidePeerIdentityBinding(true, true, key, otherKey)
        )
    }
}
