package org.yzchat.data.repository

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toInstant
import org.yzchat.data.dao.ContactDao
import org.yzchat.data.entity.ContactEntity
import org.yzchat.model.Contact
import org.yzchat.model.IdentityPublicKey
import org.yzchat.model.PeerCapabilities
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class ContactRepository @Inject constructor(
    private val contactDao: ContactDao
) {

    suspend fun addContact(identity: IdentityPublicKey, alias: String) {
        val entity = ContactEntity(
            identityKey = identity.toHexString(),
            alias = alias,
            isOnline = false,
            capabilities = PeerCapabilities(
                supportsVoice = true,
                supportsVideo = true,
                supportsScreenShare = true,
                supportsFileTransfer = true,
                supportsGroups = true,
                maxVideoResolution = "P4K",
                supportedCodecs = listOf("AV1", "VP9", "OPUS")
            ).toJsonString()
        )
        contactDao.insert(entity)
    }

    suspend fun removeContact(identity: IdentityPublicKey) {
        contactDao.delete(identity.toHexString())
    }

    fun getContacts(): Flow<List<Contact>> = contactDao.getAll().map { entities ->
        entities.map { it.toContact() }
    }

    fun getOnlineContacts(): Flow<List<Contact>> = contactDao.getOnlineContacts().map { entities ->
        entities.map { it.toContact() }
    }

    fun searchContacts(query: String): Flow<List<Contact>> = contactDao.search("%$query%").map { entities ->
        entities.map { it.toContact() }
    }

    suspend fun updateContactAlias(identity: IdentityPublicKey, alias: String) {
        contactDao.get(identity.toHexString())?.let { entity ->
            contactDao.update(entity.copy(alias = alias))
        }
    }

    suspend fun updateOnlineStatus(identity: IdentityPublicKey, isOnline: Boolean) {
        contactDao.get(identity.toHexString())?.let { entity ->
            contactDao.update(entity.copy(isOnline = isOnline))
        }
    }
}

private fun ContactEntity.toContact(): Contact {
    return Contact(
        identity = identityPublicKeyFromHexString(identityKey),
        alias = alias,
        isOnline = isOnline,
        lastSeen = lastSeen?.toInstant(TimeZone.UTC)?.toEpochMilliseconds(),
        capabilities = capabilities?.let { peerCapabilitiesFromJsonString(it) } ?: PeerCapabilities(
            supportsVoice = true,
            supportsVideo = true,
            supportsScreenShare = true,
            supportsFileTransfer = true,
            supportsGroups = true,
            maxVideoResolution = "P4K",
            supportedCodecs = listOf("AV1", "VP9", "OPUS")
        )
    )
}

private fun IdentityPublicKey.toHexString(): String {
    return bytes.joinToString("") { "%02X".format(it) }
}

private fun identityPublicKeyFromHexString(hex: String): IdentityPublicKey {
    require(hex.length % 2 == 0) { "Identity public key hex must have an even length" }
    return IdentityPublicKey(hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
}

private fun PeerCapabilities.toJsonString(): String {
    return kotlinx.serialization.json.Json.encodeToString(this)
}

private fun peerCapabilitiesFromJsonString(json: String): PeerCapabilities {
    return kotlinx.serialization.json.Json.decodeFromString(json)
}