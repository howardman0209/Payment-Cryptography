package com.hsmemulator.shared.storage

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.PrimaryKey
import androidx.room.Query

/**
 * A pending asymmetric import token from GetParametersForImport: the emulator's
 * RSA wrapping key pair (private key wrapped by the vault) and the certificates
 * handed to the caller. Keyed by the opaque import token.
 */
@Entity(tableName = "import_tokens")
data class ImportTokenEntity(
    @PrimaryKey val token: String,
    val keyMaterialType: String,
    val wrappingKeyAlgorithm: String,
    val wrappedPrivateKey: ByteArray,
    val certificatePem: String,
    val certificateChainPem: String,
    val validUntil: Long,
)

@Dao
interface ImportTokenDao {

    @Insert
    suspend fun insert(token: ImportTokenEntity)

    @Query("SELECT * FROM import_tokens WHERE token = :token")
    suspend fun find(token: String): ImportTokenEntity?

    @Query("DELETE FROM import_tokens WHERE validUntil < :now")
    suspend fun deleteExpired(now: Long)
}
