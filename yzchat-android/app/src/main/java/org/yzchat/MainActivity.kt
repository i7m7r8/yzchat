package org.yzchat

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsControllerCompat
import dagger.hilt.android.AndroidEntryPoint
import org.yzchat.navigation.AppNavHost
import org.yzchat.ui.theme.YzchatTheme

@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)

        setContent {
            val preferences = remember { getSharedPreferences(PREFERENCES, MODE_PRIVATE) }
            var themeMode by remember { mutableStateOf(preferences.getString(THEME_KEY, "dark") ?: "dark") }
            var language by remember { mutableStateOf(preferences.getString(LANGUAGE_KEY, "en") ?: "en") }
            val darkTheme = when (themeMode) {
                "light" -> false
                "system" -> isSystemInDarkTheme()
                else -> true
            }
            SideEffect {
                WindowInsetsControllerCompat(window, window.decorView).isAppearanceLightStatusBars = !darkTheme
                WindowInsetsControllerCompat(window, window.decorView).isAppearanceLightNavigationBars = !darkTheme
            }
            YzchatTheme(themeMode = themeMode) {
                Surface(
                    modifier = androidx.compose.ui.Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    AppNavHost(
                        themeMode = themeMode,
                        onThemeModeChange = { selected ->
                            preferences.edit().putString(THEME_KEY, selected).apply()
                            themeMode = selected
                        },
                        language = language,
                        onLanguageChange = { selected ->
                            preferences.edit().putString(LANGUAGE_KEY, selected).apply()
                            language = selected
                        }
                    )
                }
            }
        }
    }

    private companion object {
        const val PREFERENCES = "yzchat_preferences"
        const val THEME_KEY = "appearance.theme"
        const val LANGUAGE_KEY = "appearance.language"
    }
}
