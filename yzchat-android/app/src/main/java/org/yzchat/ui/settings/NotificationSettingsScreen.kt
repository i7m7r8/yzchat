package org.yzchat.ui.settings

import android.Manifest
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
fun NotificationSettingsScreen(onBackClick: () -> Unit, language: String) {
    val context = LocalContext.current
    var notificationsAllowed by remember { mutableStateOf(areNotificationsAllowed(context)) }
    val shouldRequestPermission = shouldRequestNotificationPermission(
        Build.VERSION.SDK_INT,
        hasNotificationRuntimePermission(context)
    )
    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { notificationsAllowed = areNotificationsAllowed(context) }
    val settingsLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { notificationsAllowed = areNotificationsAllowed(context) }

    val openSystemSettings = {
        val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
        } else {
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                .setData(Uri.parse("package:${context.packageName}"))
        }
        settingsLauncher.launch(intent)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(notificationText(language, "Notification permission", "নোটিফিকেশনের অনুমতি")) },
                navigationIcon = {
                    IconButton(onClick = onBackClick) {
                        Icon(Icons.Default.ArrowBack, contentDescription = notificationText(language, "Back", "ফিরে যান"))
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors()
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        if (notificationsAllowed) {
                            notificationText(language, "Android allows yzchat notifications", "অ্যান্ড্রয়েড yzchat-এর নোটিফিকেশন অনুমোদন করেছে")
                        } else {
                            notificationText(language, "yzchat notifications are blocked by Android", "অ্যান্ড্রয়েড yzchat-এর নোটিফিকেশন বন্ধ রেখেছে")
                        }
                    )
                    Text(
                        notificationText(
                            language,
                            "This is the system permission only. yzchat does not yet post incoming-message notifications, so enabling it will not create alerts.",
                            "এটি শুধু সিস্টেমের অনুমতি। yzchat এখনও আসা মেসেজের নোটিফিকেশন দেখায় না, তাই অনুমতি দিলেও কোনো সতর্কবার্তা আসবে না।"
                        )
                    )
                }
            }

            Button(
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    if (shouldRequestPermission) {
                        permissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    } else {
                        openSystemSettings()
                    }
                }
            ) {
                Icon(Icons.Default.Notifications, contentDescription = null)
                Text(
                    if (shouldRequestPermission) {
                        notificationText(language, "  Request notification permission", "  নোটিফিকেশনের অনুমতি দিন")
                    } else {
                        notificationText(language, "  Open Android notification settings", "  অ্যান্ড্রয়েড নোটিফিকেশন সেটিংস খুলুন")
                    }
                )
            }
            if (shouldRequestPermission && !notificationsAllowed) {
                Button(modifier = Modifier.fillMaxWidth(), onClick = openSystemSettings) {
                    Text(notificationText(language, "Open Android notification settings", "অ্যান্ড্রয়েড নোটিফিকেশন সেটিংস খুলুন"))
                }
            }
        }
    }
}

internal fun shouldRequestNotificationPermission(sdkInt: Int, runtimePermissionGranted: Boolean): Boolean =
    sdkInt >= Build.VERSION_CODES.TIRAMISU && !runtimePermissionGranted

private fun hasNotificationRuntimePermission(context: Context): Boolean =
    Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
        ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED

private fun areNotificationsAllowed(context: Context): Boolean =
    NotificationManagerCompat.from(context).areNotificationsEnabled() &&
        hasNotificationRuntimePermission(context)

private fun notificationText(language: String, english: String, bengali: String): String =
    if (language == "bn") bengali else english
