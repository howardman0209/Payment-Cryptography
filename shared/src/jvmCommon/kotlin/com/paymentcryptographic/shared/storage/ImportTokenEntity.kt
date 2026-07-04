package com.paymentcryptographic.shared.storage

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

    @Query(
        "SELECT * FROM import_tokens " +
            "WHERE keyMaterialType = :keyMaterialType AND wrappingKeyAlgorithm = :wrappingKeyAlgorithm " +
            "AND validUntil >= :minimumValidUntil ORDER BY validUntil DESC LIMIT 1"
    )
    suspend fun findReusable(
        keyMaterialType: String,
        wrappingKeyAlgorithm: String,
        minimumValidUntil: Long,
    ): ImportTokenEntity?

    @Query("DELETE FROM import_tokens WHERE validUntil < :now")
    suspend fun deleteExpired(now: Long)
}

/** A pending TR-34 export token and its vault-wrapped signing private key. */
@Entity(tableName = "export_tokens")
data class ExportTokenEntity(
    @PrimaryKey val token: String,
    val keyMaterialType: String,
    val signingKeyAlgorithm: String,
    val wrappedPrivateKey: ByteArray,
    val certificatePem: String,
    val certificateChainPem: String,
    val validUntil: Long,
)

@Dao
interface ExportTokenDao {

    @Insert
    suspend fun insert(token: ExportTokenEntity)

    @Query("SELECT * FROM export_tokens WHERE token = :token")
    suspend fun find(token: String): ExportTokenEntity?

    @Query(
        "SELECT * FROM export_tokens " +
            "WHERE keyMaterialType = :keyMaterialType AND signingKeyAlgorithm = :signingKeyAlgorithm " +
            "AND validUntil >= :minimumValidUntil ORDER BY validUntil DESC LIMIT 1"
    )
    suspend fun findReusable(
        keyMaterialType: String,
        signingKeyAlgorithm: String,
        minimumValidUntil: Long,
    ): ExportTokenEntity?

    @Query("DELETE FROM export_tokens WHERE validUntil < :now")
    suspend fun deleteExpired(now: Long)
}
