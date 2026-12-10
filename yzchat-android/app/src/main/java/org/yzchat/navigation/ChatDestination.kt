package org.yzchat.navigation

import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/** Builds navigation paths from a local conversation key, never from a contact name. */
internal object ChatDestination {
    const val ROUTE = "chat/{conversationId}"
    const val ARGUMENT = "conversationId"

    /** Route only the opaque local key; display names never belong in navigation arguments. */
    fun routeFor(conversationId: String): String? {
        if (conversationId.isBlank()) return null
        return "chat/${encode(conversationId)}"
    }

    private fun encode(value: String): String =
        URLEncoder.encode(value, StandardCharsets.UTF_8.name()).replace("+", "%20")
}
