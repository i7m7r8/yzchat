package org.yzchat.data.repository

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.datetime.Instant
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toInstant
import kotlinx.datetime.toLocalDateTime
import org.yzchat.data.dao.GroupDao
import org.yzchat.data.entity.GroupEntity
import org.yzchat.data.entity.GroupMemberEntity
import org.yzchat.model.Group
import org.yzchat.model.GroupMember
import org.yzchat.model.GroupRole
import org.yzchat.model.IdentityPublicKey
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class GroupRepository @Inject constructor(
    private val groupDao: GroupDao
) {

    suspend fun createGroup(group: Group) {
        val entity = group.toEntity()
        groupDao.insert(entity)
        groupDao.insertMembers(group.members.map { it.toEntity(group.id) })
    }

    suspend fun joinGroup(groupId: String, member: GroupMember) {
        groupDao.insertMember(member.toEntity(groupId))
    }

    suspend fun leaveGroup(groupId: String, identity: IdentityPublicKey) {
        groupDao.removeMember(groupId, identity.toHexString())
    }

    fun getGroups(): Flow<List<Group>> = groupDao.getAll().map { entities ->
        entities.map { it.toGroup() }
    }

    fun getOwnedGroups(creatorKey: IdentityPublicKey): Flow<List<Group>> = groupDao.getOwned(creatorKey.toHexString()).map { entities ->
        entities.map { it.toGroup() }
    }

    suspend fun getGroupMembers(groupId: String): List<GroupMember> {
        return groupDao.getMembers(groupId).map { it.toGroupMember() }
    }

    suspend fun updateMemberRole(groupId: String, identity: IdentityPublicKey, role: GroupRole) {
        groupDao.updateMemberRole(groupId, identity.toHexString(), role.name)
    }
}

private fun GroupEntity.toGroup(): Group {
    return Group(
        id = id,
        name = name,
        creator = identityPublicKeyFromHexString(creatorKey),
        members = emptyList(), // Loaded separately
        createdAt = createdAt.toInstant(TimeZone.UTC).toEpochMilliseconds(),
        updatedAt = updatedAt.toInstant(TimeZone.UTC).toEpochMilliseconds()
    )
}

private fun GroupMemberEntity.toGroupMember(): GroupMember {
    return GroupMember(
        identity = identityPublicKeyFromHexString(identityKey),
        alias = alias,
        role = when (role) {
            GroupRole.Owner -> GroupRole.Owner
            GroupRole.Admin -> GroupRole.Admin
            GroupRole.Member -> GroupRole.Member
        },
        joinedAt = joinedAt.toInstant(TimeZone.UTC).toEpochMilliseconds()
    )
}

private fun Group.toEntity(): GroupEntity {
    return GroupEntity(
        id = id,
        name = name,
        creatorKey = creator.toHexString(),
        createdAt = Instant.fromEpochMilliseconds(createdAt).toLocalDateTime(TimeZone.UTC),
        updatedAt = Instant.fromEpochMilliseconds(updatedAt).toLocalDateTime(TimeZone.UTC)
    )
}

private fun GroupMember.toEntity(groupId: String): GroupMemberEntity {
    return GroupMemberEntity(
        groupId = groupId,
        identityKey = identity.toHexString(),
        alias = alias,
        role = when (role) {
            GroupRole.Owner -> GroupRole.Owner
            GroupRole.Admin -> GroupRole.Admin
            GroupRole.Member -> GroupRole.Member
        },
        joinedAt = Instant.fromEpochMilliseconds(joinedAt).toLocalDateTime(TimeZone.UTC)
    )
}

private fun IdentityPublicKey.toHexString(): String {
    return bytes.joinToString("") { "%02X".format(it) }
}

private fun identityPublicKeyFromHexString(hex: String): IdentityPublicKey {
    require(hex.length % 2 == 0) { "Identity public key hex must have an even length" }
    return IdentityPublicKey(hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
}