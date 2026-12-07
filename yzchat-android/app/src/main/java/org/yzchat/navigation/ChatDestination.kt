package org.yzchat.navigation

import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/** Builds navigation paths from a local conversation key, never from a contact name. */
internal object ChatDestination {
    const val ROUTE = "chat/{conversationId}?displayName={displayName}"
    const val ARGUMENT = "conversationId"
    const val DISPLAY_NAME_ARGUMENT = "displayName"

    /** Keeps the ID in the path and the presentation-only label in a separately encoded query. */
    fun routeFor(conversationId: String, displayName: String): String? {
        if (conversationId.isBlank()) return null

        val encodedId = encode(conversationId)
        val safeDisplayName = displayName.takeIf { it.isNotBlank() } ?: "Conversation"
        val encodedDisplayName = encode(safeDisplayName)
        return "chat/$encodedId?$DISPLAY_NAME_ARGUMENT=$encodedDisplayName"
    }

    private fun encode(value: String): String =
        URLEncoder.encode(value, StandardCharsets.UTF_8.name()).replace("+", "%20")
}
