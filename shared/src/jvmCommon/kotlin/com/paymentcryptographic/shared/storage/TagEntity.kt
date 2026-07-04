package com.paymentcryptographic.shared.storage

import androidx.room.Dao
import androidx.room.Entity
import androidx.room.Query
import androidx.room.Upsert

@Entity(tableName = "tags", primaryKeys = ["keyArn", "tagKey"])
data class TagEntity(
    val keyArn: String,
    val tagKey: String,
    val tagValue: String,
)

@Dao
interface TagDao {

    @Upsert
    suspend fun upsert(tag: TagEntity)

    @Query("SELECT * FROM tags WHERE keyArn = :keyArn ORDER BY tagKey")
    suspend fun listForKey(keyArn: String): List<TagEntity>

    @Query("DELETE FROM tags WHERE keyArn = :keyArn AND tagKey = :tagKey")
    suspend fun delete(keyArn: String, tagKey: String)

    @Query("DELETE FROM tags WHERE keyArn = :keyArn")
    suspend fun deleteAllForKey(keyArn: String)
}
