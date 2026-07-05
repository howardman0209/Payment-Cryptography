package com.paymentcryptography.shared.storage

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query

@Dao
interface RequestRecordDao {

    @Insert
    suspend fun insert(record: RequestRecordEntity)

    @Query("SELECT * FROM request_records ORDER BY timestampMillis DESC LIMIT :limit")
    suspend fun listRecent(limit: Int): List<RequestRecordEntity>

    @Query("SELECT * FROM request_records WHERE requestId = :requestId")
    suspend fun find(requestId: String): RequestRecordEntity?

    @Query("DELETE FROM request_records")
    suspend fun clear()

    @Query(
        "DELETE FROM request_records WHERE requestId IN " +
            "(SELECT requestId FROM request_records ORDER BY timestampMillis DESC LIMIT -1 OFFSET :limit)"
    )
    suspend fun deleteBeyondLimit(limit: Int)
}
