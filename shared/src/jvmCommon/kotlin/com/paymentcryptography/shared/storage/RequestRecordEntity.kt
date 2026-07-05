package com.paymentcryptography.shared.storage

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "request_records",
    indices = [Index(value = ["timestampMillis"])],
)
data class RequestRecordEntity(
    @PrimaryKey val requestId: String,
    val timestampMillis: Long,
    val plane: String,
    val operation: String,
    val method: String,
    val path: String,
    val amzTarget: String?,
    val statusCode: Int,
    val durationMillis: Long,
    val errorType: String?,
    val clientType: String,
    val keyIdentifiers: String?,
    val wrappedRequestHeaders: ByteArray?,
    val wrappedRequestBody: ByteArray?,
    val wrappedResponseBody: ByteArray?,
    val wrappedTrace: ByteArray?,
    val requestTruncated: Boolean,
    val responseTruncated: Boolean,
)
