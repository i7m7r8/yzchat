package org.yzchat.ui.settings

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.yzchat.ui.theme.YzchatTheme

@RunWith(AndroidJUnit4::class)
class NotificationSettingsScreenTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun showsBengaliPermissionTitleAndHonestDeliveryDisclosure() {
        composeRule.setContent {
            YzchatTheme {
                NotificationSettingsScreen(onBackClick = {}, language = "bn")
            }
        }

        composeRule.onNodeWithText("নোটিফিকেশনের অনুমতি").assertIsDisplayed()
        composeRule.onNodeWithText(
            "এটি শুধু সিস্টেমের অনুমতি। yzchat এখনও আসা মেসেজের নোটিফিকেশন দেখায় না, তাই অনুমতি দিলেও কোনো সতর্কবার্তা আসবে না।"
        ).assertIsDisplayed()
    }
}
