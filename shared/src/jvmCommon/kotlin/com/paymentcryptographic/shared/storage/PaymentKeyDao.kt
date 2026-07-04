package com.paymentcryptographic.shared.storage

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import androidx.room.Update

@Dao
interface PaymentKeyDao {

    @Insert
    suspend fun insert(key: PaymentKeyEntity)

    @Update
    suspend fun update(key: PaymentKeyEntity)

    @Query("SELECT * FROM payment_keys WHERE keyArn = :arn")
    suspend fun findByArn(arn: String): PaymentKeyEntity?

    @Query("SELECT * FROM payment_keys ORDER BY createTimestamp")
    suspend fun listAll(): List<PaymentKeyEntity>

    @Query("DELETE FROM payment_keys WHERE keyArn = :arn")
    suspend fun deleteByArn(arn: String)
}
