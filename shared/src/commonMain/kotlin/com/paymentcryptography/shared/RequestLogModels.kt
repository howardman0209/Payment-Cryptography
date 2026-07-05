package com.paymentcryptography.shared

import kotlinx.serialization.Serializable

@Serializable
enum class RequestPlane {
    CONTROL,
    DATA,
}

@Serializable
enum class RequestClientType {
    UI,
    EXTERNAL,
}

@Serializable
data class RequestLogSummary(
    val requestId: String,
    val timestampMillis: Long,
    val plane: RequestPlane,
    val operation: String,
    val method: String,
    val path: String,
    val amzTarget: String? = null,
    val statusCode: Int,
    val durationMillis: Long,
    val errorType: String? = null,
    val clientType: RequestClientType,
    val keyIdentifiers: List<String> = emptyList(),
    val requestTruncated: Boolean = false,
    val responseTruncated: Boolean = false,
)

@Serializable
data class RequestLogList(val requests: List<RequestLogSummary>)

@Serializable
data class RequestLogDetail(
    val summary: RequestLogSummary,
    val requestHeaders: Map<String, String> = emptyMap(),
    val requestBody: String? = null,
    val responseBody: String? = null,
    val revealed: Boolean = false,
)

@Serializable
data class ClearRequestLogResponse(val deleted: Boolean)
