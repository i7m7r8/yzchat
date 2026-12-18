package org.yzchat.ui.main

import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.and
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNode
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ChatsTabNavigationTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun clickingChatEmitsStableLocalIdAndSeparateDisplayName() {
        val conversation = ChatItem(
            id = "local-conversation-7",
            name = "Alice",
            preview = "Preview only",
            timeLabel = "Today"
        )
        var clicked: Pair<String, String>? = null

        composeRule.setContent {
            MaterialTheme {
                ChatsTab(
                    chats = listOf(conversation),
                    searchVisible = false,
                    onChatClick = { id, name -> clicked = id to name }
                )
            }
        }

        composeRule
            .onNode(hasText("Alice", substring = true) and hasClickAction())
            .performClick()

        assertEquals(conversation.id to conversation.name, clicked)
    }
}
