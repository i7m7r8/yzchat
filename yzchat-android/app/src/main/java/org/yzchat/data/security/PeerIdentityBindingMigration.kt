package org.yzchat.data.security

import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

/** Installs the same guard for fresh databases and migrated databases. */
private fun installPeerBindingGuard(database: SupportSQLiteDatabase) {
    database.execSQL(
        """
        CREATE TRIGGER IF NOT EXISTS `protect_bound_conversation_identity`
        BEFORE UPDATE OF `participantKeys`, `isGroup`, `groupId` ON `conversations`
        WHEN EXISTS (SELECT 1 FROM `peer_identity_bindings` WHERE `conversationId` = OLD.`id`)
          AND (NEW.`participantKeys` IS NOT OLD.`participantKeys`
            OR NEW.`isGroup` IS NOT OLD.`isGroup`
            OR NEW.`groupId` IS NOT OLD.`groupId`)
        BEGIN
          SELECT RAISE(ABORT, 'Cannot change identity fields of a bound conversation');
        END
        """.trimIndent()
    )
}

/** Register on every database builder, including in-memory test builders. */
object PeerIdentityBindingGuard : RoomDatabase.Callback() {
    override fun onCreate(db: SupportSQLiteDatabase) {
        installPeerBindingGuard(db)
    }
}

/** Additive v2 -> v3 migration; existing contacts and conversations are left untouched. */
object PeerIdentityBindingMigration : Migration(2, 3) {
    override fun migrate(database: SupportSQLiteDatabase) {
        database.execSQL(
            """
            CREATE TABLE `peer_identity_bindings` (
                `conversationId` TEXT NOT NULL,
                `identityKey` BLOB NOT NULL,
                PRIMARY KEY(`conversationId`),
                FOREIGN KEY(`conversationId`) REFERENCES `conversations`(`id`)
                    ON UPDATE NO ACTION ON DELETE RESTRICT
            )
            """.trimIndent()
        )
        installPeerBindingGuard(database)
    }
}
