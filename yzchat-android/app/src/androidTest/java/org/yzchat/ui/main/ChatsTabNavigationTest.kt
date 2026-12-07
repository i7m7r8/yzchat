package org.yzchat.ui.main

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.and
import androidx.compose.ui.test.assertDoesNotExist
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodes
import androidx.compose.ui.test.onNode
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.yzchat.data.repository.SavedConversation

@RunWith(AndroidJUnit4::class)
class ChatsTabNavigationTest {
    @get:Rule val composeRule = createComposeRule()

    @Test fun hidingSearchRestoresRowsFilteredByNonmatchingQuery() {
        val searchVisible = mutableStateOf(true)
        val conversation = SavedConversation("visible-after-search", "Real conversation")
        composeRule.setContent {
            MaterialTheme {
                ChatsTab(
                    state = SavedConversationInboxState.Content(listOf(conversation)),
                    searchVisible = searchVisible.value,
                    onChatClick = {},
                    onRetry = {}
                )
            }
        }

        composeRule.onNodeWithText("Real conversation").assertIsDisplayed()
        composeRule.onNode(hasSetTextAction()).performTextInput("no matching conversation")
        composeRule.onNodeWithText("Real conversation").assertDoesNotExist()
        composeRule.onNodeWithText("No saved conversations match your search.").assertIsDisplayed()

        composeRule.runOnIdle { searchVisible.value = false }

        composeRule.onNodeWithText("Real conversation").assertIsDisplayed()
    }

    @Test fun duplicateLocalTitlesRemainDistinctAndNavigateWithExactIds() {
        val conversations = listOf(
            SavedConversation("local-id-a", "Same local title"),
            SavedConversation("local-id-b", "Same local title")
        )
        val clickedIds = mutableListOf<String>()
        composeRule.setContent {
            MaterialTheme {
                ChatsTab(
                    state = SavedConversationInboxState.Content(conversations),
                    searchVisible = false,
                    onChatClick = clickedIds::add,
                    onRetry = {}
                )
            }
        }
        composeRule.waitForIdle()
        val titleRows = composeRule.onAllNodes(hasText("Same local title") and hasClickAction())
        assertEquals(2, titleRows.fetchSemanticsNodes().size)
        titleRows[0].performClick()
        titleRows[1].performClick()
        assertTrue(clickedIds.containsAll(listOf("local-id-a", "local-id-b")))
        assertEquals(2, clickedIds.size)
    }
}
