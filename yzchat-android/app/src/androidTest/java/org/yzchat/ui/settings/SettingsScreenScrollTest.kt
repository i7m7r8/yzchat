package org.yzchat.ui.settings

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotDisplayed
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNode
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.yzchat.ui.theme.YzchatTheme

@RunWith(AndroidJUnit4::class)
class SettingsScreenScrollTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun appearanceAndLanguageControlsAreAvailable() {
        composeRule.setContent {
            YzchatTheme {
                SettingsScreen(
                    onBackClick = {},
                    themeMode = "dark",
                    onThemeModeChange = {},
                    language = "en",
                    onLanguageChange = {},
                    onNotificationSettingsClick = {}
                )
            }
        }

        composeRule.onNodeWithText("Theme").assertIsDisplayed().performClick()
        composeRule.onNodeWithText("System default").assertIsDisplayed()
        composeRule.onNodeWithText("Done").performClick()
        composeRule.onNodeWithText("Settings language").assertIsDisplayed().performClick()
        composeRule.onNodeWithText("বাংলা").assertIsDisplayed()
    }

    @Test
    fun lowerSettingsSectionIsReachedByScrollGestures() {
        composeRule.setContent {
            YzchatTheme {
                Box(modifier = Modifier.fillMaxWidth().height(320.dp)) {
                    SettingsScreen(
                        onBackClick = {},
                        themeMode = "dark",
                        onThemeModeChange = {},
                        language = "en",
                        onLanguageChange = {},
                        onNotificationSettingsClick = {}
                    )
                }
            }
        }

        val lowerSection = composeRule.onNodeWithText("Not implemented yet")
        lowerSection.assertIsNotDisplayed()

        composeRule.onNode(hasScrollAction()).performTouchInput {
            swipeUp()
            swipeUp()
        }

        lowerSection.assertIsDisplayed()
    }
}
