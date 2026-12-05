package org.yzchat.data.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import org.yzchat.data.entity.PeerIdentityBindingEntity

@Dao
interface PeerIdentityBindingDao {
    @Query("SELECT identityKey FROM peer_identity_bindings WHERE conversationId = :conversationId")
    suspend fun getKey(conversationId: String): ByteArray?

    /** INSERT OR IGNORE is intentional: REPLACE could delete and recreate the pinned row. */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertIfAbsent(binding: PeerIdentityBindingEntity): Long
}
