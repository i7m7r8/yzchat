package org.yzchat.ui.settings

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Divider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    onBackClick: () -> Unit,
    themeMode: String,
    onThemeModeChange: (String) -> Unit,
    language: String,
    onLanguageChange: (String) -> Unit,
    onNotificationSettingsClick: () -> Unit
) {
    var showThemePicker by remember { mutableStateOf(false) }
    var showLanguagePicker by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(tr(language, "Settings", "সেটিংস"), fontWeight = FontWeight.Medium, fontSize = 20.sp) },
                navigationIcon = {
                    IconButton(onClick = onBackClick) {
                        Icon(Icons.Default.ArrowBack, contentDescription = tr(language, "Back", "ফিরে যান"))
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface)
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier.fillMaxSize().padding(innerPadding).verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            SettingsSection(tr(language, "Appearance", "দেখতে কেমন হবে")) {
                PreferenceRow(
                    icon = Icons.Default.Palette,
                    title = tr(language, "Theme", "থিম"),
                    subtitle = tr(language, "Current: ${themeLabel(themeMode, language)}", "বর্তমান: ${themeLabel(themeMode, language)}"),
                    onClick = { showThemePicker = true }
                )
            }
            SettingsSection(tr(language, "Language", "ভাষা")) {
                PreferenceRow(
                    icon = Icons.Default.Language,
                    title = tr(language, "Settings language", "সেটিংসের ভাষা"),
                    subtitle = tr(language, if (language == "bn") "বাংলা" else "English", if (language == "bn") "বাংলা" else "ইংরেজি"),
                    onClick = { showLanguagePicker = true }
                )
            }
            SettingsSection(tr(language, "Notifications", "নোটিফিকেশন")) {
                PreferenceRow(
                    icon = Icons.Default.Notifications,
                    title = tr(language, "Android notification permission", "অ্যান্ড্রয়েড নোটিফিকেশনের অনুমতি"),
                    subtitle = tr(language, "Message notifications are not implemented", "মেসেজ নোটিফিকেশন এখনও তৈরি হয়নি"),
                    onClick = onNotificationSettingsClick
                )
            }
            SettingsSection(tr(language, "Not implemented yet", "এখনও তৈরি হয়নি")) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Icon(Icons.Default.Info, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(
                        tr(
                            language,
                            "Account, privacy, message notifications, storage, calls, and other settings are not available yet.",
                            "অ্যাকাউন্ট, গোপনীয়তা, মেসেজ নোটিফিকেশন, স্টোরেজ, কল এবং অন্যান্য সেটিংস এখনও উপলভ্য নয়।"
                        ),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }
    }

    if (showThemePicker) {
        ChoiceDialog(
            title = tr(language, "Choose theme", "থিম বেছে নিন"),
            choices = listOf(
                "system" to tr(language, "System default", "সিস্টেমের ডিফল্ট"),
                "light" to tr(language, "Light", "লাইট"),
                "dark" to tr(language, "Dark", "ডার্ক")
            ),
            selected = themeMode,
            onChoose = { onThemeModeChange(it); showThemePicker = false },
            onDismiss = { showThemePicker = false },
            language = language
        )
    }
    if (showLanguagePicker) {
        ChoiceDialog(
            title = tr(language, "Settings language", "সেটিংসের ভাষা"),
            choices = listOf("en" to "English", "bn" to "বাংলা"),
            selected = language,
            onChoose = { onLanguageChange(it); showLanguagePicker = false },
            onDismiss = { showLanguagePicker = false },
            language = language
        )
    }
}

@Composable
private fun SettingsSection(title: String, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(title, fontSize = 13.sp, fontWeight = FontWeight.Medium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Surface(color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.3f), shape = MaterialTheme.shapes.medium) {
            Column { content() }
        }
    }
}

@Composable
private fun PreferenceRow(icon: ImageVector, title: String, subtitle: String, onClick: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Column {
            Text(title, fontWeight = FontWeight.Medium, color = MaterialTheme.colorScheme.onSurface)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun ChoiceDialog(
    title: String,
    choices: List<Pair<String, String>>,
    selected: String,
    onChoose: (String) -> Unit,
    onDismiss: () -> Unit,
    language: String
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                choices.forEachIndexed { index, (value, label) ->
                    Row(
                        modifier = Modifier.fillMaxWidth().clickable { onChoose(value) }.padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(selected = selected == value, onClick = { onChoose(value) })
                        Text(label, modifier = Modifier.padding(start = 8.dp))
                    }
                    if (index < choices.lastIndex) Divider()
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(tr(language, "Done", "সম্পন্ন")) } }
    )
}

private fun themeLabel(mode: String, language: String): String = when (mode) {
    "system" -> tr(language, "System default", "সিস্টেমের ডিফল্ট")
    "light" -> tr(language, "Light", "লাইট")
    else -> tr(language, "Dark", "ডার্ক")
}

private fun tr(language: String, english: String, bengali: String): String =
    if (language == "bn") bengali else english
