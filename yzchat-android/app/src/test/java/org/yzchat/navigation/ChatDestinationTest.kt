package org.yzchat.navigation

import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ChatDestinationTest {
    @Test
    fun routeEncodesOnlyOpaqueConversationId() {
        val conversationId = "local/conversation %2F?tab=chat#draft"
        val route = requireNotNull(ChatDestination.routeFor(conversationId))

        assertEquals("chat", route.substringBefore('/'))
        val encodedId = route.substringAfter("chat/")
        assertFalse(encodedId.contains('/'))
        assertTrue(encodedId.contains("%2F"))
        assertFalse(route.contains("displayName"))
        assertEquals(conversationId, decode(encodedId))
    }

    @Test
    fun missingConversationIdDoesNotProduceDestination() {
        assertNull(ChatDestination.routeFor(""))
        assertNull(ChatDestination.routeFor("   "))
    }

    private fun decode(value: String): String =
        URLDecoder.decode(value, StandardCharsets.UTF_8.name())
}
