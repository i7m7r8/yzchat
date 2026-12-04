package org.yzchat.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ChatDraftPolicyTest {
    @Test
    fun rejectedSendKeepsDraftAndReportsFailure() {
        val draft = "A message that must not disappear"
        var attempted = ""

        val result = attemptMessageSend(draft) {
            attempted = it
            false
        }

        assertEquals(draft, attempted)
        assertEquals(draft, result.draft)
        assertEquals("Message not sent. Your draft is still here.", result.status)
    }

    @Test
    fun acceptedSendClearsDraft() {
        val result = attemptMessageSend("Queued message") { true }

        assertEquals("", result.draft)
        assertNull(result.status)
    }

    @Test
    fun blankDraftDoesNotCallSender() {
        var called = false

        val result = attemptMessageSend("  \n") {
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

        val result = attemptMessageSend(draft) {
            throw IllegalStateException("sender unavailable")
        }

        assertEquals(draft, result.draft)
        assertEquals("Message not sent. Your draft is still here.", result.status)
    }
}
