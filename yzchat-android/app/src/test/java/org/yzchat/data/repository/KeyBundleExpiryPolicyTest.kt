package org.yzchat.data.repository

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyBundleExpiryPolicyTest {
    @Test
    fun nullExpiryIsUnbounded() {
        assertFalse(isKeyBundleExpired(null, 100L))
    }

    @Test
    fun futureExpiryIsStillUsable() {
        assertFalse(isKeyBundleExpired(101L, 100L))
    }

    @Test
    fun expiryBoundaryAndPastAreExpired() {
        assertTrue(isKeyBundleExpired(100L, 100L))
        assertTrue(isKeyBundleExpired(99L, 100L))
    }
}
