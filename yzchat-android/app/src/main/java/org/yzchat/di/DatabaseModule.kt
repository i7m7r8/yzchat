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
import org.yzchat.data.security.AndroidKeystoreSecretStringCipher
import org.yzchat.data.security.SecretStorageMigration
import org.yzchat.data.security.PeerIdentityBindingMigration
import org.yzchat.data.security.PeerIdentityBindingGuard
import org.yzchat.data.security.SecretStringCipher

@Module
@InstallIn(SingletonComponent::class)
object DatabaseModule {

    @Provides
    @Singleton
    fun provideSecretStringCipher(cipher: AndroidKeystoreSecretStringCipher): SecretStringCipher = cipher

    @Provides
    @Singleton
    fun provideDatabase(@ApplicationContext context: Context): YzchatDatabase {
        return Room.databaseBuilder(
            context,
            YzchatDatabase::class.java,
            "yzchat.db"
        ).addMigrations(SecretStorageMigration, PeerIdentityBindingMigration)
            .addCallback(PeerIdentityBindingGuard).build()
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
    fun provideSettingsDao(database: YzchatDatabase) = database.settingsDao()




}