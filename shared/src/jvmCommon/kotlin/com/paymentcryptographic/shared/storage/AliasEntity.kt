package com.paymentcryptographic.shared.storage

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Update

@Entity(tableName = "aliases")
data class AliasEntity(
    @PrimaryKey val aliasName: String,
    val keyArn: String?,
)

@Dao
interface AliasDao {

    @Insert
    suspend fun insert(alias: AliasEntity)

    @Update
    suspend fun update(alias: AliasEntity)

    @Query("SELECT * FROM aliases WHERE aliasName = :name")
    suspend fun find(name: String): AliasEntity?

    @Query("SELECT * FROM aliases ORDER BY aliasName")
    suspend fun listAll(): List<AliasEntity>

    @Query("DELETE FROM aliases WHERE aliasName = :name")
    suspend fun delete(name: String)
}
