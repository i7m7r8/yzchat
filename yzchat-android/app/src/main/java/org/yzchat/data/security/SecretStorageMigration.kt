package org.yzchat.data.security

import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

/**
 * Protects every v1 Room column whose serialized model can contain private key bytes. Room runs
 * migrations transactionally; without a migration path, the database must fail rather than drop.
 */
object SecretStorageMigration : Migration(1, 2) {
    override fun migrate(database: SupportSQLiteDatabase) {
        val cipher = AndroidKeystoreSecretStringCipher()
        protectColumn(database, "identity", "id", "secretKeyJson", { SecretStorageScopes.identity(it.toInt()) }, cipher)
        protectColumn(database, "encryption_key_pair", "id", "keypairJson", { SecretStorageScopes.encryptionKeyPair(it.toInt()) }, cipher)
        protectColumn(database, "pre_keys", "keyId", "keyJson", { SecretStorageScopes.preKey(it.toLong()) }, cipher)
        // KeyBundle embeds PreKey records in this model, so protect the entire serialized bundle.
        protectColumn(database, "key_bundles", "identityKey", "bundleJson", SecretStorageScopes::keyBundle, cipher)
    }

    private fun protectColumn(
        database: SupportSQLiteDatabase,
        table: String,
        idColumn: String,
        valueColumn: String,
        scopeForId: (String) -> String,
        cipher: SecretStringCipher
    ) {
        val legacyRows = mutableListOf<Pair<String, String>>()
        database.query("SELECT `$idColumn`, `$valueColumn` FROM `$table`").use { cursor ->
            while (cursor.moveToNext()) {
                check(!cursor.isNull(0) && !cursor.isNull(1)) {
                    "Cannot migrate a null private-key value from $table"
                }
                legacyRows += cursor.getString(0) to cursor.getString(1)
            }
        }

        val updateSql = "UPDATE `$table` SET `$valueColumn` = ? WHERE `$idColumn` = ?"
        for ((id, storedValue) in legacyRows) {
            val protectedValue = cipher.protectLegacyValue(scopeForId(id), storedValue)
            if (protectedValue != storedValue) {
                val bindId: Any = id.toLongOrNull() ?: id
                database.execSQL(updateSql, arrayOf(protectedValue, bindId))
            }
        }
    }
}

internal object SecretStorageScopes {
    fun identity(id: Int): String = "identity:$id"
    fun encryptionKeyPair(id: Int): String = "encryption-key-pair:$id"
    fun preKey(id: Long): String = "pre-key:$id"
    fun keyBundle(identityHex: String): String = "key-bundle:$identityHex"
}
