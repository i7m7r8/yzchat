package org.yzchat

import android.app.Application
import android.content.Context
import dagger.hilt.android.HiltAndroidApp

@HiltAndroidApp
class YzchatApplication : Application() {
    companion object {
        @Suppress("UNUSED_PARAMETER")
        fun getInstance(context: Context): YzchatApplication =
            context.applicationContext as YzchatApplication
    }
}
