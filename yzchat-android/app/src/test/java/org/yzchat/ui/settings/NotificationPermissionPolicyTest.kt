package org.yzchat.ui.settings

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NotificationPermissionPolicyTest {
    @Test
    fun requestsRuntimePermissionOnlyOnAndroid13AndLaterWhenMissing() {
        assertFalse(shouldRequestNotificationPermission(sdkInt = 32, runtimePermissionGranted = false))
        assertTrue(shouldRequestNotificationPermission(sdkInt = 33, runtimePermissionGranted = false))
        assertTrue(shouldRequestNotificationPermission(sdkInt = 34, runtimePermissionGranted = false))
    }

    @Test
    fun doesNotRequestAgainWhenRuntimePermissionIsGranted() {
        assertFalse(shouldRequestNotificationPermission(sdkInt = 33, runtimePermissionGranted = true))
    }
}
