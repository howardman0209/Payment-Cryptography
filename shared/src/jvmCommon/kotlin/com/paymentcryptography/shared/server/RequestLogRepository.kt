package com.paymentcryptography.shared.server

import com.paymentcryptography.shared.RequestClientType
import com.paymentcryptography.shared.RequestLogDetail
import com.paymentcryptography.shared.RequestLogSummary
import com.paymentcryptography.shared.RequestPlane
import com.paymentcryptography.shared.controlplane.AwsJson
import com.paymentcryptography.shared.storage.HsmDatabase
import com.paymentcryptography.shared.storage.HsmKeyStore
import com.paymentcryptography.shared.storage.RequestRecordEntity
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.security.MessageDigest

class RequestLogRepository(
    database: HsmDatabase,
    private val keyStore: HsmKeyStore,
) {
    private val dao = database.requestRecordDao()

    suspend fun record(record: CapturedRequest) {
        val requestBody = record.requestBody.truncatePayload()
        val responseBody = record.responseBody.truncatePayload()
        dao.insert(
            RequestRecordEntity(
                requestId = record.requestId,
                timestampMillis = record.timestampMillis,
                plane = record.plane.name,
                operation = record.operation,
                method = record.method,
                path = record.path,
                amzTarget = record.amzTarget,
                statusCode = record.statusCode,
                durationMillis = record.durationMillis,
                errorType = record.errorType,
                clientType = record.clientType.name,
                keyIdentifiers = record.keyIdentifiers.joinToString(KEY_SEPARATOR).ifEmpty { null },
                wrappedRequestHeaders = protect(AwsJson.encodeToString(record.requestHeaders).encodeToByteArray()),
                wrappedRequestBody = protect(requestBody.bytes),
                wrappedResponseBody = protect(responseBody.bytes),
                wrappedTrace = null,
                requestTruncated = requestBody.truncated,
                responseTruncated = responseBody.truncated,
            )
        )
        dao.deleteBeyondLimit(MAX_RECORDS)
    }

    suspend fun list(limit: Int = MAX_RECORDS): List<RequestLogSummary> =
        dao.listRecent(limit.coerceIn(1, MAX_RECORDS)).map { it.toSummary() }

    suspend fun detail(requestId: String, reveal: Boolean): RequestLogDetail? = dao.find(requestId)?.let { record ->
        val requestBody = reveal(record.wrappedRequestBody)?.decodeToString()
        val responseBody = reveal(record.wrappedResponseBody)?.decodeToString()
        RequestLogDetail(
            summary = record.toSummary(),
            requestHeaders = reveal(record.wrappedRequestHeaders)?.decodeToString()?.let(::decodeHeaders).orEmpty()
                .let { headers -> if (reveal) headers else RequestBodyMasker.maskHeaders(headers) },
            requestBody = requestBody?.let { if (reveal) it else RequestBodyMasker.mask(it) },
            responseBody = responseBody?.let { if (reveal) it else RequestBodyMasker.mask(it) },
            revealed = reveal,
        )
    }

    suspend fun clear() = dao.clear()

    private fun protect(bytes: ByteArray?): ByteArray? = bytes?.takeIf(ByteArray::isNotEmpty)?.let(keyStore::protect)

    private fun reveal(bytes: ByteArray?): ByteArray? = bytes?.let(keyStore::reveal)

    private fun decodeHeaders(value: String): Map<String, String> =
        runCatching { AwsJson.decodeFromString<Map<String, String>>(value) }.getOrDefault(emptyMap())

    private fun ByteArray?.truncatePayload(): TruncatedPayload {
        if (this == null) return TruncatedPayload(null, false)
        return TruncatedPayload(copyOf(minOf(size, MAX_PAYLOAD_BYTES)), size > MAX_PAYLOAD_BYTES)
    }

    private fun RequestRecordEntity.toSummary() = RequestLogSummary(
        requestId = requestId,
        timestampMillis = timestampMillis,
        plane = RequestPlane.valueOf(plane),
        operation = operation,
        method = method,
        path = path,
        amzTarget = amzTarget,
        statusCode = statusCode,
        durationMillis = durationMillis,
        errorType = errorType,
        clientType = RequestClientType.valueOf(clientType),
        keyIdentifiers = keyIdentifiers?.split(KEY_SEPARATOR).orEmpty(),
        requestTruncated = requestTruncated,
        responseTruncated = responseTruncated,
    )

    private data class TruncatedPayload(val bytes: ByteArray?, val truncated: Boolean)

    private companion object {
        const val MAX_RECORDS = 500
        const val MAX_PAYLOAD_BYTES = 64 * 1024
        const val KEY_SEPARATOR = "\u001F"
    }
}

data class CapturedRequest(
    val requestId: String,
    val timestampMillis: Long,
    val plane: RequestPlane,
    val operation: String,
    val method: String,
    val path: String,
    val amzTarget: String?,
    val statusCode: Int,
    val durationMillis: Long,
    val errorType: String?,
    val clientType: RequestClientType,
    val keyIdentifiers: List<String>,
    val requestHeaders: Map<String, String>,
    val requestBody: ByteArray?,
    val responseBody: ByteArray?,
)

object RequestBodyMasker {
    private val json = Json { prettyPrint = true }

    fun mask(raw: String): String = runCatching {
        json.encodeToString(maskElement(AwsJson.parseToJsonElement(raw), null))
    }.getOrElse {
        maskedValue(raw)
    }

    fun maskHeaders(headers: Map<String, String>): Map<String, String> = headers.mapValues { (name, value) ->
        if (name.lowercase() in SAFE_HEADER_NAMES) value else maskedValue(value)
    }

    private fun maskElement(element: JsonElement, fieldName: String?): JsonElement = when (element) {
        is JsonObject -> JsonObject(element.mapValues { (name, value) -> maskElement(value, name) })
        is JsonArray -> JsonArray(element.map { maskElement(it, fieldName) })
        is JsonPrimitive -> when {
            !element.isString -> element
            fieldName in SAFE_STRING_FIELDS -> element
            element.contentOrNull == null -> element
            else -> JsonPrimitive(maskedValue(element.content))
        }
    }

    private fun maskedValue(value: String): String {
        val bytes = value.encodeToByteArray()
        val fingerprint = MessageDigest.getInstance("SHA-256").digest(bytes)
            .take(6).joinToString("") { "%02X".format(it) }
        return "<masked: ${bytes.size} bytes; sha256 $fingerprint>"
    }

    private val SAFE_STRING_FIELDS = setOf(
        "KeyArn", "KeyAlgorithm", "KeyClass", "KeyUsage", "KeyOrigin", "KeyState",
        "KeyCheckValue", "KeyCheckValueAlgorithm", "Mode", "PaddingType", "DukptKeyDerivationType",
        "DukptKeyVariant", "MajorKeyDerivationMode", "WrappingKeyAlgorithm", "KeyMaterialType",
        "CertificateAuthorityPublicKeyIdentifier", "SigningKeyIdentifier", "__type",
    )
    private val SAFE_HEADER_NAMES = setOf(
        "accept", "accept-encoding", "content-length", "content-type", "host", "user-agent",
        "x-amz-target", "x-hsm-client",
    )
}
