package org.yzchat.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ChatDraftPolicyTest {
    @Test
    fun unavailableTransportKeepsDraftAndDoesNotCallSender() {
        val draft = "A message that must not disappear"
        var called = false

        val result = attemptMessageSend(draft, canSendMessage = false) {
            called = true
            true
        }

        assertEquals(false, called)
        assertEquals(draft, result.draft)
        assertEquals("Sending isn't connected yet. Your draft is still here.", result.status)
    }

    @Test
    fun rejectedSendKeepsDraftAndReportsFailure() {
        val draft = "A message that must not disappear"
        var attempted = ""

        val result = attemptMessageSend(draft, canSendMessage = true) {
            attempted = it
            false
        }

        assertEquals(draft, attempted)
        assertEquals(draft, result.draft)
        assertEquals("Message not sent. Your draft is still here.", result.status)
    }

    @Test
    fun acceptedSendClearsDraft() {
        val result = attemptMessageSend("Queued message", canSendMessage = true) { true }

        assertEquals("", result.draft)
        assertNull(result.status)
    }

    @Test
    fun blankDraftDoesNotCallSender() {
        var called = false

        val result = attemptMessageSend("  \n", canSendMessage = true) {
            called = true
            true
        }

        assertEquals(false, called)
        assertEquals("  \n", result.draft)
        assertNull(result.status)
    }

    @Test
    fun senderExceptionKeepsDraft() {
        val draft = "Keep me"

        val result = attemptMessageSend(draft, canSendMessage = true) {
            throw IllegalStateException("sender unavailable")
        }

        assertEquals(draft, result.draft)
        assertEquals("Message not sent. Your draft is still here.", result.status)
    }
}
