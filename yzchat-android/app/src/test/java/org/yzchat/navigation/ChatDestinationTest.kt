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
    fun routeKeepsIdInPathAndDisplayNameInSeparateEncodedQuery() {
        val conversationId = "local/conversation %2F?tab=chat#draft"
        val displayName = "Alice /? #1"
        val route = ChatDestination.routeFor(conversationId, displayName)

        assertEquals("chat", route?.substringBefore('/'))
        val encodedId = requireNotNull(route).substringAfter("chat/").substringBefore('?')
        val encodedDisplayName = route.substringAfter("displayName=")
        assertFalse(encodedId.contains('/'))
        assertFalse(encodedDisplayName.contains('/'))
        assertTrue(encodedId.contains("%2F"))
        assertTrue(encodedDisplayName.contains("%2F"))
        assertEquals(conversationId, decode(encodedId))
        assertEquals(displayName, decode(encodedDisplayName))
    }

    @Test
    fun missingConversationIdDoesNotProduceDestination() {
        assertNull(ChatDestination.routeFor("", "Alice"))
        assertNull(ChatDestination.routeFor("   ", "Alice"))
    }

    private fun decode(value: String): String =
        URLDecoder.decode(value, StandardCharsets.UTF_8.name())
}
