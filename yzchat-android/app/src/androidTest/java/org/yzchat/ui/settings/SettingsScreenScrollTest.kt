package org.yzchat.ui.settings

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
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
    fun finalSettingsItemCanBeScrolledIntoView() {
        composeRule.setContent {
            YzchatTheme {
                SettingsScreen(onBackClick = {})
            }
        }

        composeRule.onNodeWithText("Delete Account")
            .performScrollTo()
            .assertIsDisplayed()
    }
}
