package org.yzchat.di

import android.content.Context
import androidx.room.Room
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.Module
import dagger.Provides
import javax.inject.Singleton
import org.yzchat.data.YzchatDatabase
import org.yzchat.data.dao.*

@Module
@InstallIn(SingletonComponent::class)
object DatabaseModule {

    @Provides
    @Singleton
    fun provideDatabase(@ApplicationContext context: Context): YzchatDatabase {
        return Room.databaseBuilder(
            context,
            YzchatDatabase::class.java,
            "yzchat.db"
        ).fallbackToDestructiveMigration().build()
    }

    @Provides
    fun provideContactDao(database: YzchatDatabase) = database.contactDao()

    @Provides
    fun provideConversationDao(database: YzchatDatabase) = database.conversationDao()

    @Provides
    fun provideMessageDao(database: YzchatDatabase) = database.messageDao()

    @Provides
    fun provideGroupDao(database: YzchatDatabase) = database.groupDao()

    @Provides
    fun provideGroupMemberDao(database: YzchatDatabase) = database.groupMemberDao()

    @Provides
    fun provideSettingsDao(database: YzchatDatabase) = database.settingsDao()

    @Provides
    fun provideKeyBundleDao(database: YzchatDatabase) = database.keyBundleDao()

    @Provides
    fun providePreKeyDao(database: YzchatDatabase) = database.preKeyDao()

    @Provides
    fun provideIdentityDao(database: YzchatDatabase) = database.identityDao()

    @Provides
    fun provideEncryptionKeyPairDao(database: YzchatDatabase) = database.encryptionKeyPairDao()
}