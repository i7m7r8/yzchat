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
                onChatClick = { name -> navController.navigate("chat/$name") },
                onSettingsClick = { navController.navigate("settings") }
            )
        }

        composable(
            route = "chat/{contactName}",
            arguments = listOf(androidx.navigation.navArgument("contactName") { type = androidx.navigation.NavType.StringType })
        ) { backStackEntry ->
            val contactName = backStackEntry.arguments?.getString("contactName") ?: ""
            ChatScreen(
                contactName = contactName,
                onBackClick = { navController.popBackStack() },
                onSendMessage = { _ -> false },
                canSendMessage = false
            )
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
