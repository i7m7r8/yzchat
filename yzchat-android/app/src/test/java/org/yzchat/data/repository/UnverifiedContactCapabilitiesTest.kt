package org.yzchat.data.repository

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.yzchat.data.entity.ContactEntity

class UnverifiedContactCapabilitiesTest {
    @Test
    fun legacyCachedCapabilitiesAreNotPresentedAsPeerVerified() {
        val oldFabricatedCapabilities = """{"supportsVoice":true,"supportsVideo":true,"supportsScreenShare":true,"supportsFileTransfer":true,"supportsGroups":true,"maxVideoResolution":"P4K","supportedCodecs":["AV1","VP9","OPUS"]}"""
        val contact = ContactEntity(
            identityKey = "00",
            alias = "Legacy contact",
            capabilities = oldFabricatedCapabilities
        ).toContact()

        assertFalse(contact.capabilities.supportsVoice)
        assertFalse(contact.capabilities.supportsVideo)
        assertFalse(contact.capabilities.supportsScreenShare)
        assertFalse(contact.capabilities.supportsFileTransfer)
        assertFalse(contact.capabilities.supportsGroups)
        assertEquals("", contact.capabilities.maxVideoResolution)
        assertEquals(emptyList<String>(), contact.capabilities.supportedCodecs)
    }
}
