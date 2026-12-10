package org.yzchat.navigation

import androidx.compose.runtime.Composable
import org.yzchat.ui.call.CallType
import org.yzchat.ui.call.CallState
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import org.yzchat.ui.call.CallScreen
import org.yzchat.ui.chat.ChatScreen
import org.yzchat.ui.main.MainScreen
import org.yzchat.ui.settings.SettingsScreen
import org.yzchat.ui.settings.NotificationSettingsScreen
import org.yzchat.ui.onboarding.OnboardingScreen
import org.yzchat.ui.onboarding.WelcomeScreen

@Composable
fun AppNavHost(
    themeMode: String,
    onThemeModeChange: (String) -> Unit,
    language: String,
    onLanguageChange: (String) -> Unit
) {
    val navController = rememberNavController()

    androidx.navigation.compose.NavHost(navController, startDestination = "onboarding") {
        composable("onboarding") {
            OnboardingScreen(onFinish = { navController.navigate("welcome") })
        }

        composable("welcome") {
            WelcomeScreen(onGetStarted = { navController.navigate("main") })
        }

        composable("main") {
            MainScreen(
                onChatClick = { conversationId, displayName ->
                    ChatDestination.routeFor(conversationId, displayName)?.let { route ->
                        navController.navigate(route)
                    }
                },
                onSettingsClick = { navController.navigate("settings") }
            )
        }

        composable(
            route = ChatDestination.ROUTE,
            arguments = listOf(
                androidx.navigation.navArgument(ChatDestination.ARGUMENT) {
                    type = androidx.navigation.NavType.StringType
                },
                androidx.navigation.navArgument(ChatDestination.DISPLAY_NAME_ARGUMENT) {
                    type = androidx.navigation.NavType.StringType
                    defaultValue = "Conversation"
                }
            )
        ) { backStackEntry ->
            val conversationId = backStackEntry.arguments
                ?.getString(ChatDestination.ARGUMENT)
                ?.takeIf { it.isNotBlank() }
            if (conversationId != null) {
                val displayName = backStackEntry.arguments
                    ?.getString(ChatDestination.DISPLAY_NAME_ARGUMENT)
                    ?.takeIf { it.isNotBlank() }
                    ?: "Conversation"
                ChatScreen(
                    conversationId = conversationId,
                    conversationTitle = displayName,
                    onBackClick = { navController.popBackStack() },
                    onSendMessage = { _ -> false },
                    canSendMessage = false
                )
            } else {
                androidx.compose.material3.AlertDialog(
                    onDismissRequest = { navController.popBackStack() },
                    title = { androidx.compose.material3.Text("Conversation unavailable") },
                    text = { androidx.compose.material3.Text("This conversation has no valid local ID.") },
                    confirmButton = {
                        androidx.compose.material3.TextButton(onClick = { navController.popBackStack() }) {
                            androidx.compose.material3.Text("Back")
                        }
                    }
                )
            }
        }

        composable(
            route = "call/{contactName}/{callType}",
            arguments = listOf(
                androidx.navigation.navArgument("contactName") { type = androidx.navigation.NavType.StringType },
                androidx.navigation.navArgument("callType") { type = androidx.navigation.NavType.StringType }
            )
        ) { backStackEntry ->
            val contactName = backStackEntry.arguments?.getString("contactName") ?: ""
            val callTypeStr = backStackEntry.arguments?.getString("callType") ?: "voice"
            val callType = if (callTypeStr == "video") CallType.Video else CallType.Voice
            CallScreen(
                contactName = contactName,
                callType = callType,
                isIncoming = false,
                onAccept = { /* Answer */ },
                onDecline = { navController.popBackStack() },
                onEndCall = { navController.popBackStack() },
                onMuteToggle = { /* Mute */ },
                onSpeakerToggle = { /* Speaker */ },
                onCameraToggle = { /* Camera */ },
                onFlipCamera = { /* Flip */ },
                onPipToggle = { /* PiP */ },
                callState = CallState.Failed,
                callAvailable = false
            )
        }

        composable("settings") {
            SettingsScreen(
                onBackClick = { navController.popBackStack() },
                themeMode = themeMode,
                onThemeModeChange = onThemeModeChange,
                language = language,
                onLanguageChange = onLanguageChange,
                onNotificationSettingsClick = { navController.navigate("notification-settings") }
            )
        }
        composable("notification-settings") {
            NotificationSettingsScreen(
                onBackClick = { navController.popBackStack() },
                language = language
            )
        }
    }
}
