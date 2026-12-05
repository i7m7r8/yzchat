package org.yzchat.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.TypeConverters
import org.yzchat.data.dao.*
import org.yzchat.data.entity.*
import org.yzchat.data.converter.Converters
import org.yzchat.data.security.SecretStorageMigration
import org.yzchat.data.security.PeerIdentityBindingMigration
import org.yzchat.data.security.PeerIdentityBindingGuard

@Database(
    entities = [
        ContactEntity::class,
        ConversationEntity::class,
        MessageEntity::class,
        GroupEntity::class,
        GroupMemberEntity::class,
        SettingsEntity::class,
        KeyBundleEntity::class,
        PreKeyEntity::class,
        IdentityEntity::class,
        EncryptionKeyPairEntity::class,
        PeerIdentityBindingEntity::class,
    ],
    version = 3,
    exportSchema = false
)
@TypeConverters(Converters::class)
abstract class YzchatDatabase : RoomDatabase() {

    abstract fun contactDao(): ContactDao
    abstract fun conversationDao(): ConversationDao
    abstract fun messageDao(): MessageDao
    abstract fun groupDao(): GroupDao
    abstract fun settingsDao(): SettingsDao
    abstract fun peerIdentityBindingDao(): PeerIdentityBindingDao

    companion object {
        @Suppress("UNUSED_PARAMETER")
        @Volatile private var INSTANCE: YzchatDatabase? = null

        fun getDatabase(context: Context): YzchatDatabase {
            return INSTANCE ?: synchronized(this) {
                val instance = Room.databaseBuilder(
                    context.applicationContext,
                    YzchatDatabase::class.java,
                    "yzchat.db"
                ).addMigrations(SecretStorageMigration, PeerIdentityBindingMigration)
                    .addCallback(PeerIdentityBindingGuard).build()
                INSTANCE = instance
                instance
            }
        }
    }
}